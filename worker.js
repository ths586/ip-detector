/**
 * my-ip-panel — 完整 Cloudflare Worker
 * Version: 2026.12.13-APPLE-LIQUID-GLASS
 *
 * 双栈识别：无论开不开魔法（VPN/代理），都能精准识别你的出口 IPv4 / IPv6。
 * 10 项隐私指标：VPN、代理 Proxy、Tor、机房 Hosting、中继 Relay、卫星网络、
 *              WebRTC、双栈出口、真实 IP 风险评估、权威 DNS 解析器检测。
 * 下载测速：10MB / 25MB / 50MB / 100MB / 500MB / 1GB / 2GB
 * 上传测速：1MB / 5MB / 10MB
 * IP 数据源：Cloudflare request.cf、ipwho.is、ipapi.co、ipapi.is、IP2Location.io、RDAP
 * 可选 AbuseIPDB：ABUSEIPDB_API_KEY；IP2Location：IP2LOCATION_API_KEY；DNS Analytics：CF_DNS_ANALYTICS_TOKEN + CF_DNS_ZONE_ID
 *
 * 部署：Workers & Pages → my-ip-panel → Edit code → 全选替换 → Deploy。生产环境 Secret/变量需保留。
 */

const VERSION = "2026.12.13-APPLE-LIQUID-GLASS";
const MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024 * 1024;
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
const DOWNLOAD_CHUNK = 1024 * 1024;

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, HEAD, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Access-Control-Max-Age": "86400"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...CORS,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      "X-Content-Type-Options": "nosniff"
    }
  });
}

function isValidIPv4(ip) {
  if (typeof ip !== "string" || !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) return false;
  return ip.split(".").every(part => part.length <= 3 && Number(part) >= 0 && Number(part) <= 255);
}

function isValidIPv6(ip) {
  if (typeof ip !== "string" || !ip.includes(":")) return false;
  if (!/^[0-9a-fA-F:.]+$/.test(ip)) return false;
  if ((ip.match(/::/g) || []).length > 1) return false;

  let value = ip;
  let ipv4Words = 0;
  if (value.includes(".")) {
    const lastColon = value.lastIndexOf(":");
    const embedded = value.slice(lastColon + 1);
    if (!isValidIPv4(embedded)) return false;
    value = value.slice(0, lastColon) + ":v4:v4";
    ipv4Words = 2;
  }

  const compressed = value.includes("::");
  const halves = compressed ? value.split("::") : [value];
  if (halves.length > 2) return false;
  const countSide = side => {
    if (!side) return 0;
    const parts = side.split(":");
    if (parts.some(part => !part)) return -100;
    let count = 0;
    for (const part of parts) {
      if (part === "v4") count += 1;
      else if (/^[0-9a-fA-F]{1,4}$/.test(part)) count += 1;
      else return -100;
    }
    return count;
  };
  const count = countSide(halves[0]) + (halves.length === 2 ? countSide(halves[1]) : 0);
  if (count < 0) return false;
  return compressed ? count < 8 : count === 8;
}

function isValidIP(ip) {
  if (typeof ip !== "string" || ip.length > 64) return false;
  return isValidIPv4(ip) || isValidIPv6(ip);
}

function fuseBoolean(entries) {
  const usable = entries.filter(entry => typeof entry.value === "boolean");
  const yes = usable.filter(entry => entry.value === true);
  const no = usable.filter(entry => entry.value === false);
  const conflict = yes.length > 0 && no.length > 0;
  const uniqueSources = [...new Set(usable.map(entry => entry.source))];
  let value = null;
  if (!conflict && yes.length) value = true;
  else if (!conflict && no.length) value = false;
  return {
    value,
    conflict,
    trueVotes: yes.length,
    falseVotes: no.length,
    sources: uniqueSources,
    confidence: !usable.length ? "none" : conflict ? "conflicting" : uniqueSources.length > 1 ? "cross-source" : usable.length > 1 ? "same-source-fields" : "single-source"
  };
}

function fuseText(entries) {
  const usable = entries.filter(entry => entry.value !== null && entry.value !== undefined && String(entry.value).trim() !== "");
  if (!usable.length) return { value: null, conflict: false, sources: [] };
  const groups = new Map();
  for (const entry of usable) {
    const key = String(entry.value).trim().toLowerCase();
    const current = groups.get(key) || { value: String(entry.value).trim(), votes: 0, sources: [] };
    current.votes++;
    current.sources.push(entry.source);
    groups.set(key, current);
  }
  const ranked = [...groups.values()].sort((a, b) => b.votes - a.votes);
  return {
    value: ranked[0].value,
    conflict: ranked.length > 1,
    sources: ranked[0].sources,
    candidates: ranked.map(item => ({ value: item.value, votes: item.votes, sources: item.sources }))
  };
}

// 返回第一个可用的布尔信号；null 表示数据源未提供该字段。
function firstBool(values) {
  for (const value of values) {
    if (typeof value === "boolean") return value;
  }
  return null;
}

async function fetchJSON(url, timeoutMs = 7000, headers = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      headers: { Accept: "application/json", ...headers },
      signal: controller.signal,
      redirect: "follow"
    });
    if (!response.ok) throw new Error("HTTP " + response.status);
    return await response.json();
  } finally {
    clearTimeout(timer);
  }
}

function sourceResult(source, data, error = null) {
  return {
    source,
    status: error ? "unavailable" : "success",
    data: error ? null : data,
    error: error ? String(error.message || error) : null
  };
}

async function fetchIP2LocationCached(ip, apiKey) {
  const cacheKey = new Request("https://my-ip-panel-ip2location-cache.invalid/" + encodeURIComponent(ip));
  const cache = typeof caches !== "undefined" && caches.default ? caches.default : null;
  if (cache) {
    try {
      const cached = await cache.match(cacheKey);
      if (cached) return await cached.json();
    } catch { /* Cache is best-effort. */ }
  }

  const data = await fetchJSON(
    "https://api.ip2location.io/?ip=" + encodeURIComponent(ip) + "&format=json",
    8000,
    { Authorization: "Bearer " + apiKey }
  );
  if (data && data.error) {
    const detail = data.error.error_message || data.error.message || "IP2Location API error";
    throw new Error(detail);
  }
  if (cache) {
    try {
      await cache.put(cacheKey, new Response(JSON.stringify(data), {
        headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=600" }
      }));
    } catch { /* Cache is best-effort. */ }
  }
  return data;
}

async function lookupIP(ip, request, env) {
  const cf = request.cf || {};
  const tasks = [
    fetchJSON("https://ipwho.is/" + encodeURIComponent(ip), 8000)
      .then(data => {
        if (data && data.success === false) throw new Error(data.message || "Lookup failed");
        return sourceResult("ipwho.is", data);
      }).catch(error => sourceResult("ipwho.is", null, error)),
    fetchJSON("https://ipapi.co/" + encodeURIComponent(ip) + "/json/", 8000)
      .then(data => {
        if (data && data.error) throw new Error(data.reason || "Lookup failed");
        return sourceResult("ipapi.co", data);
      }).catch(error => sourceResult("ipapi.co", null, error)),
    fetchJSON("https://ipapi.is/json/?ip=" + encodeURIComponent(ip), 8000)
      .then(data => {
        if (data && (data.error || data.success === false)) throw new Error(data.message || data.error || "Lookup failed");
        return sourceResult("ipapi.is", data);
      }).catch(error => sourceResult("ipapi.is", null, error))
  ];

  if (env && env.IP2LOCATION_API_KEY) {
    tasks.push(fetchIP2LocationCached(ip, env.IP2LOCATION_API_KEY)
      .then(data => sourceResult("IP2Location.io", data))
      .catch(error => sourceResult("IP2Location.io", null, error)));
  }

  if (env && env.ABUSEIPDB_API_KEY) {
    tasks.push(fetchJSON(
      "https://api.abuseipdb.com/api/v2/check?ipAddress=" + encodeURIComponent(ip) + "&maxAgeInDays=90",
      8000,
      { Key: env.ABUSEIPDB_API_KEY, Accept: "application/json" }
    ).then(data => sourceResult("AbuseIPDB", data))
      .catch(error => sourceResult("AbuseIPDB", null, error)));
  }

  const sources = await Promise.all(tasks);
  const dataOf = name => (sources.find(item => item.source === name) || {}).data || {};
  const whoData = dataOf("ipwho.is");
  const apiData = dataOf("ipapi.co");
  const ipisData = dataOf("ipapi.is");
  const ip2Data = dataOf("IP2Location.io");
  const connection = whoData.connection || {};
  const security = whoData.security || {};

  const cloudflare = {
    country: cf.country || null,
    region: cf.region || null,
    city: cf.city || null,
    postalCode: cf.postalCode || null,
    timezone: cf.timezone || null,
    latitude: cf.latitude ?? null,
    longitude: cf.longitude ?? null,
    colo: cf.colo || null,
    asn: cf.asn ?? null,
    asOrganization: cf.asOrganization || null,
    httpProtocol: cf.httpProtocol || null,
    tlsVersion: cf.tlsVersion || null,
    tlsCipher: cf.tlsCipher || null,
    clientTcpRtt: cf.clientTcpRtt ?? null,
    requestPriority: cf.requestPriority || null
  };

  const locationFields = {
    country: fuseText([
      { source: "ipwho.is", value: whoData.country },
      { source: "ipapi.co", value: apiData.country_name },
      { source: "ipapi.is", value: ipisData.location && (ipisData.location.country || ipisData.location.country_name) },
      { source: "IP2Location.io", value: ip2Data.country_name },
      { source: "Cloudflare", value: cloudflare.country }
    ]),
    countryCode: fuseText([
      { source: "ipwho.is", value: whoData.country_code },
      { source: "ipapi.co", value: apiData.country_code },
      { source: "ipapi.is", value: ipisData.location && ipisData.location.country_code },
      { source: "IP2Location.io", value: ip2Data.country_code }
    ]),
    region: fuseText([
      { source: "ipwho.is", value: whoData.region },
      { source: "ipapi.co", value: apiData.region },
      { source: "ipapi.is", value: ipisData.location && (ipisData.location.state || ipisData.location.region) },
      { source: "IP2Location.io", value: ip2Data.region_name },
      { source: "Cloudflare", value: cloudflare.region }
    ]),
    city: fuseText([
      { source: "ipwho.is", value: whoData.city },
      { source: "ipapi.co", value: apiData.city },
      { source: "ipapi.is", value: ipisData.location && ipisData.location.city },
      { source: "IP2Location.io", value: ip2Data.city_name },
      { source: "Cloudflare", value: cloudflare.city }
    ]),
    postal: fuseText([
      { source: "ipwho.is", value: whoData.postal },
      { source: "ipapi.co", value: apiData.postal },
      { source: "IP2Location.io", value: ip2Data.zip_code },
      { source: "Cloudflare", value: cloudflare.postalCode }
    ]),
    timezone: fuseText([
      { source: "ipwho.is", value: whoData.timezone && whoData.timezone.id },
      { source: "ipapi.co", value: apiData.timezone },
      { source: "IP2Location.io", value: ip2Data.time_zone },
      { source: "Cloudflare", value: cloudflare.timezone }
    ])
  };
  const numericField = entries => {
    const usable = entries.filter(entry => Number.isFinite(Number(entry.value)) && entry.value !== null && entry.value !== undefined);
    if (!usable.length) return null;
    return Number(usable[0].value);
  };
  const location = {
    country: locationFields.country.value,
    countryCode: locationFields.countryCode.value,
    region: locationFields.region.value,
    city: locationFields.city.value,
    postal: locationFields.postal.value,
    timezone: locationFields.timezone.value,
    latitude: numericField([
      { source: "ipwho.is", value: whoData.latitude },
      { source: "ipapi.co", value: apiData.latitude },
      { source: "IP2Location.io", value: ip2Data.latitude },
      { source: "Cloudflare", value: cloudflare.latitude }
    ]),
    longitude: numericField([
      { source: "ipwho.is", value: whoData.longitude },
      { source: "ipapi.co", value: apiData.longitude },
      { source: "IP2Location.io", value: ip2Data.longitude },
      { source: "Cloudflare", value: cloudflare.longitude }
    ])
  };

  const networkFields = {
    asn: fuseText([
      { source: "ipwho.is", value: connection.asn },
      { source: "ipapi.co", value: apiData.asn },
      { source: "ipapi.is", value: ipisData.asn && (ipisData.asn.asn || ipisData.asn) },
      { source: "IP2Location.io", value: ip2Data.asn },
      { source: "Cloudflare", value: cloudflare.asn }
    ]),
    org: fuseText([
      { source: "ipwho.is", value: connection.org },
      { source: "ipapi.co", value: apiData.org },
      { source: "ipapi.is", value: ipisData.asn && (ipisData.asn.org || ipisData.asn.name) },
      { source: "IP2Location.io", value: ip2Data.as },
      { source: "Cloudflare", value: cloudflare.asOrganization }
    ]),
    isp: fuseText([
      { source: "ipwho.is", value: connection.isp },
      { source: "ipapi.co", value: apiData.org },
      { source: "ipapi.is", value: ipisData.company && ipisData.company.name },
      { source: "IP2Location.io", value: ip2Data.isp }
    ])
  };
  const network = {
    asn: networkFields.asn.value,
    org: networkFields.org.value,
    isp: networkFields.isp.value,
    domain: connection.domain || (ipisData.company && ipisData.company.domain) || ip2Data.domain || null,
    type: connection.type || (ipisData.company && ipisData.company.type) || ip2Data.usage_type || null
  };

  const privacySignals = {
    vpn: fuseBoolean([
      { source: "ipwho.is", value: typeof security.vpn === "boolean" ? security.vpn : null },
      { source: "ipapi.is", value: typeof ipisData.is_vpn === "boolean" ? ipisData.is_vpn : null }
    ]),
    proxy: fuseBoolean([
      { source: "ipwho.is", value: typeof security.proxy === "boolean" ? security.proxy : null },
      { source: "ipapi.is", value: typeof ipisData.is_proxy === "boolean" ? ipisData.is_proxy : null },
      { source: "IP2Location.io (Open Proxy)", value: typeof ip2Data.is_proxy === "boolean" ? ip2Data.is_proxy : null }
    ]),
    tor: fuseBoolean([
      { source: "ipwho.is", value: typeof security.tor === "boolean" ? security.tor : null },
      { source: "ipapi.is", value: typeof ipisData.is_tor === "boolean" ? ipisData.is_tor : null }
    ]),
    hosting: fuseBoolean([
      { source: "ipwho.is", value: typeof security.hosting === "boolean" ? security.hosting : null },
      { source: "ipapi.is", value: typeof ipisData.is_datacenter === "boolean" ? ipisData.is_datacenter : null }
    ]),
    relay: fuseBoolean([
      { source: "ipapi.is", value: typeof ipisData.is_relay === "boolean" ? ipisData.is_relay : null },
      { source: "ipapi.is", value: typeof ipisData.is_tor_relay === "boolean" ? ipisData.is_tor_relay : null }
    ]),
    satellite: fuseBoolean([
      { source: "ipapi.is", value: typeof ipisData.is_satellite === "boolean" ? ipisData.is_satellite : null },
      { source: "ipapi.is", value: typeof ipisData.satellite === "boolean" ? ipisData.satellite : null }
    ])
  };
  const privacy = {
    vpn: privacySignals.vpn.value,
    proxy: privacySignals.proxy.value,
    tor: privacySignals.tor.value,
    hosting: privacySignals.hosting.value,
    relay: privacySignals.relay.value,
    satellite: privacySignals.satellite.value,
    abuseConfidenceScore: null,
    reports: null
  };
  const abuse = sources.find(item => item.source === "AbuseIPDB");
  if (abuse && abuse.data && abuse.data.data) {
    privacy.abuseConfidenceScore = abuse.data.data.abuseConfidenceScore ?? null;
    privacy.reports = abuse.data.data.totalReports ?? null;
  }

  const signalValues = [privacy.vpn, privacy.proxy, privacy.tor, privacy.hosting, privacy.relay, privacy.satellite];
  const positiveSignals = signalValues.filter(value => value === true).length;
  const knownSignals = signalValues.filter(value => value !== null).length;
  const unknownSignals = signalValues.length - knownSignals;
  let riskScore = knownSignals ? Math.min(100, positiveSignals * 17) : null;
  if (typeof privacy.abuseConfidenceScore === "number") {
    riskScore = riskScore === null ? Math.round(privacy.abuseConfidenceScore * 0.7) :
      Math.max(riskScore, Math.round(privacy.abuseConfidenceScore * 0.7));
  }

  const locationValues = [locationFields.country, locationFields.region, locationFields.city, locationFields.timezone];
  const conflictFields = Object.entries(locationFields).filter(([, item]) => item.conflict).map(([name]) => name);
  const sourceLocations = [
    whoData.city && whoData.country ? whoData.city + ", " + whoData.country : null,
    apiData.city && apiData.country_name ? apiData.city + ", " + apiData.country_name : null,
    ip2Data.city_name && ip2Data.country_name ? ip2Data.city_name + ", " + ip2Data.country_name : null,
    cloudflare.city && cloudflare.country ? cloudflare.city + ", " + cloudflare.country : null
  ].filter(Boolean);
  const distinctLocations = [...new Set(sourceLocations)];
  const successfulSources = sources.filter(item => item.status === "success").map(item => item.source);

  return {
    version: VERSION,
    timestamp: new Date().toISOString(),
    ip,
    ipFamily: ip.includes(":") ? "IPv6" : "IPv4",
    cloudflare,
    location,
    network,
    privacy,
    privacySignalDetails: privacySignals,
    risk: {
      score: riskScore,
      label: riskScore === null ? "无法评估" : riskScore >= 60 ? "较高" : riskScore >= 25 ? "中等" : "较低",
      positiveSignals,
      knownSignals,
      unknownSignals,
      coverage: Math.round(knownSignals / signalValues.length * 100),
      note: "启发式参考评分；仅统计可用信号。未知或冲突项不按安全/危险直接处理。"
    },
    dataQuality: {
      locationConflict: conflictFields.length > 0 || distinctLocations.length > 1,
      conflictFields,
      sourceLocations: distinctLocations,
      locationConsensus: Object.fromEntries(Object.entries(locationFields).map(([key, item]) => [key, item])),
      networkConsensus: networkFields,
      successfulSources,
      note: conflictFields.length || distinctLocations.length > 1
        ? "部分数据源存在字段差异，页面展示融合值及候选来源，请以原始来源和运营商信息交叉判断。"
        : "未发现明显位置冲突；数据库定位仍可能存在误差。"
    },
    sources
  };
}

function isValidDomainName(domain) {
  if (typeof domain !== "string") return false;
  const value = domain.trim().toLowerCase().replace(/\.$/, "");
  if (!value || value.length > 253 || !value.includes(".")) return false;
  return value.split(".").every(label => label.length >= 1 && label.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label));
}

async function handleIP2Whois(url, env) {
  const key = env && env.IP2LOCATION_API_KEY;
  if (!key) return json({ configured: false, error: "请先配置 Worker Secret：IP2LOCATION_API_KEY。" }, 200);
  const domain = (url.searchParams.get("domain") || "").trim().toLowerCase().replace(/\.$/, "");
  if (!isValidDomainName(domain)) return json({ error: "请输入有效域名，例如 example.com。" }, 400);
  try {
    const data = await fetchJSON("https://api.ip2whois.com/v2/?domain=" + encodeURIComponent(domain), 12000,
      { Authorization: "Bearer " + key });
    if (data && data.error) throw new Error(data.error.error_message || data.error.message || "WHOIS 查询失败");
    return json({ success: true, provider: "IP2WHOIS", domain, data });
  } catch (error) {
    return json({ success: false, provider: "IP2WHOIS", error: String(error.message || error) }, 502);
  }
}

async function handleIP2HostedDomains(url, env) {
  const key = env && env.IP2LOCATION_API_KEY;
  if (!key) return json({ configured: false, error: "IP2Location 扩展服务尚未启用。" }, 200);
  const ip = url.searchParams.get("ip") || "";
  if (!isValidIP(ip)) return json({ error: "无效 IP 地址。" }, 400);
  const page = Number(url.searchParams.get("page") || 1);
  if (!Number.isSafeInteger(page) || page < 1 || page > 100) return json({ error: "页码必须为 1–100 的整数。" }, 400);
  try {
    const data = await fetchJSON("https://domains.ip2whois.com/domains?ip=" + encodeURIComponent(ip) + "&page=" + page, 12000,
      { Authorization: "Bearer " + key });
    if (data && data.error) throw new Error(data.error.error_message || data.error.message || "托管域名查询失败");
    return json({ success: true, provider: "IP2WHOIS Hosted Domain", ip, page, data });
  } catch (error) {
    return json({ success: false, provider: "IP2WHOIS Hosted Domain", error: String(error.message || error) }, 502);
  }
}

async function lookupRDAP(ip) {
  // 并行尝试引导服务及各 RIR，避免顺序等待多个 9 秒超时。
  // 只接受包含 IP 网络对象关键字段的有效 RDAP 响应。
  const endpoints = [
    "https://rdap.org/ip/" + encodeURIComponent(ip),
    "https://rdap.arin.net/registry/ip/" + encodeURIComponent(ip),
    "https://rdap.apnic.net/ip/" + encodeURIComponent(ip),
    "https://rdap.db.ripe.net/ip/" + encodeURIComponent(ip)
  ];
  const failures = [];
  const attempts = endpoints.map(async endpoint => {
    try {
      const data = await fetchJSON(endpoint, 11000, { Accept: "application/rdap+json, application/json" });
      const isNetwork = data && (
        data.objectClassName === "ip network" ||
        (data.startAddress && data.endAddress) ||
        (data.ipVersion && (data.handle || data.name))
      );
      if (!isNetwork) throw new Error("响应不是有效的 IP 网络注册对象");
      return { data, source: new URL(endpoint).hostname };
    } catch (error) {
      failures.push(new URL(endpoint).hostname + ": " + String(error.message || error));
      throw error;
    }
  });
  let result;
  try {
    result = await Promise.any(attempts);
  } catch {
    throw new Error("所有 RDAP 服务均未返回有效注册信息。" + failures.join("；"));
  }
  const data = result.data;
  return {
    success: true,
    queriedIP: ip,
    source: result.source,
    objectClassName: data.objectClassName || "ip network",
    handle: data.handle || null,
    name: data.name || null,
    type: data.type || null,
    country: data.country || null,
    startAddress: data.startAddress || null,
    endAddress: data.endAddress || null,
    ipVersion: data.ipVersion || null,
    parentHandle: data.parentHandle || null,
    entities: (data.entities || []).slice(0, 12).map(entity => ({
      handle: entity.handle || null,
      roles: entity.roles || [],
      vcardArray: entity.vcardArray || null
    })),
    events: (data.events || []).slice(0, 12).map(event => ({
      action: event.eventAction || null,
      date: event.eventDate || null
    })),
    links: (data.links || []).slice(0, 8).map(link => ({
      rel: link.rel || null,
      href: link.href || null
    }))
  };
}

function getDNSConfig(env) {
  const token = env && (env.CF_DNS_ANALYTICS_TOKEN || env.CF_API_TOKEN);
  const zoneId = env && env.CF_DNS_ZONE_ID;
  const zoneName = String((env && env.DNS_TEST_DOMAIN) || "liuvideostar.cc.cd").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
  const validDomain = zoneName.length <= 253 && zoneName.includes(".") &&
    zoneName.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
  return { token, zoneId, zoneName, validDomain };
}

function bytesToHex(bytes) {
  return [...bytes].map(value => value.toString(16).padStart(2, "0")).join("");
}

function base64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function signDNSChallenge(message, secret) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return base64Url(new Uint8Array(signature));
}

function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return mismatch === 0;
}

async function dnsRateLimited(request, route, seconds) {
  try {
    if (typeof caches === "undefined" || !caches.default) return false;
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(route + "|" + ip));
    const key = "https://my-ip-panel-rate-limit.invalid/" + bytesToHex(new Uint8Array(digest));
    const cacheKey = new Request(key);
    const cache = caches.default;
    if (await cache.match(cacheKey)) return true;
    await cache.put(cacheKey, new Response("1", { headers: { "Cache-Control": "public, max-age=" + seconds } }));
  } catch { /* cache is best-effort; the DNS flow remains available */ }
  return false;
}

async function handleDNSStart(env) {
  const cfg = getDNSConfig(env);
  if (!cfg.token || !cfg.zoneId || !cfg.validDomain) {
    return json({
      configured: false,
      status: "not_configured",
      message: "DNS Analytics 尚未配置。请添加 CF_DNS_ANALYTICS_TOKEN、CF_DNS_ZONE_ID；DNS_TEST_DOMAIN 可选，默认 liuvideostar.cc.cd。"
    }, 200);
  }

  const issuedAt = Date.now();
  const random = new Uint8Array(16);
  crypto.getRandomValues(random);
  const nonce = bytesToHex(random);
  const message = cfg.zoneId + "|" + cfg.zoneName + "|" + nonce + "|" + issuedAt;
  const signature = await signDNSChallenge(message, cfg.token);
  const probes = [0, 1, 2].map(index => nonce.slice(0, 12) + "-" + index + "." + cfg.zoneName);

  return json({
    configured: true,
    status: "started",
    nonce,
    issuedAt,
    signature,
    domain: cfg.zoneName,
    probes,
    expiresInSeconds: 300,
    note: "将由浏览器请求三个一次性随机子域名，再从该 Zone 的 DNS Analytics 查询权威 DNS 收到的递归解析器来源。"
  });
}

async function handleDNSResult(url, env) {
  const cfg = getDNSConfig(env);
  if (!cfg.token || !cfg.zoneId || !cfg.validDomain) {
    return json({ configured: false, status: "not_configured", message: "DNS Analytics 未配置。" }, 200);
  }

  const nonce = url.searchParams.get("nonce") || "";
  const issuedAt = Number(url.searchParams.get("issuedAt"));
  const signature = url.searchParams.get("signature") || "";
  if (!/^[a-f0-9]{32}$/.test(nonce) || !Number.isSafeInteger(issuedAt) || !signature) {
    return json({ error: "Invalid DNS test challenge" }, 400);
  }
  const age = Date.now() - issuedAt;
  if (age < -30000 || age > 300000) {
    return json({ configured: true, status: "expired", message: "本次 DNS 检测挑战已过期，请重新开始。" }, 410);
  }
  const message = cfg.zoneId + "|" + cfg.zoneName + "|" + nonce + "|" + issuedAt;
  const expected = await signDNSChallenge(message, cfg.token);
  if (!constantTimeEqual(signature, expected)) return json({ error: "Invalid DNS test signature" }, 403);

  const probes = [0, 1, 2].map(index => nonce.slice(0, 12) + "-" + index + "." + cfg.zoneName);
  const dates = [...new Set([new Date(issuedAt).toISOString().slice(0, 10), new Date().toISOString().slice(0, 10)])];
  const fields = probes.map((probe, index) => {
    const safeName = JSON.stringify(probe);
    return "probe" + index + ": dnsAnalyticsAdaptive(filter: { date_geq: \"" + dates[0] + "\", date_leq: \"" + dates[dates.length - 1] + "\", queryName: " + safeName + " }, limit: 20, orderBy: [datetime_DESC]) { queryName sourceIp datetime queryType responseCode sampleInterval }";
  }).join("\n");
  const query = "query DNSLeakProbe($zoneTag: String!) { viewer { zones(filter: { zoneTag: $zoneTag }) { " + fields + " } } }";

  let response;
  try {
    response = await fetch("https://api.cloudflare.com/client/v4/graphql", {
      method: "POST",
      headers: {
        "Authorization": "Bearer " + cfg.token,
        "Content-Type": "application/json",
        "Accept": "application/json"
      },
      body: JSON.stringify({ query, variables: { zoneTag: cfg.zoneId } }),
      signal: AbortSignal.timeout(12000)
    });
  } catch (error) {
    return json({ configured: true, status: "unavailable", message: "Cloudflare DNS Analytics 请求失败。", detail: String(error.message || error) }, 502);
  }

  let payload;
  try { payload = await response.json(); }
  catch { return json({ configured: true, status: "unavailable", message: "Cloudflare DNS Analytics 返回了无法解析的响应。" }, 502); }

  if (!response.ok || (payload.errors && payload.errors.length)) {
    const messages = (payload.errors || []).map(item => item.message).filter(Boolean);
    return json({
      configured: true,
      status: "unavailable",
      httpStatus: response.status,
      message: messages.join("; ") || "Cloudflare DNS Analytics 查询失败。请检查 Token 权限、Zone ID 和套餐数据集可用性。"
    }, response.status >= 500 ? 502 : 200);
  }

  const zone = payload && payload.data && payload.data.viewer && payload.data.viewer.zones && payload.data.viewer.zones[0];
  if (!zone) return json({ configured: true, status: "unavailable", message: "Cloudflare 没有返回该 Zone 的 DNS Analytics 数据。请检查 CF_DNS_ZONE_ID。" }, 200);

  const rows = [];
  for (let index = 0; index < probes.length; index++) {
    const list = zone["probe" + index] || [];
    for (const item of list) {
      if (item && item.queryName && item.queryName.toLowerCase() === probes[index].toLowerCase()) {
        rows.push({
          queryName: item.queryName,
          sourceIp: item.sourceIp || null,
          datetime: item.datetime || null,
          queryType: item.queryType || null,
          responseCode: item.responseCode || null,
          sampleInterval: item.sampleInterval ?? null
        });
      }
    }
  }
  rows.sort((a, b) => String(a.datetime).localeCompare(String(b.datetime)));
  const resolverMap = new Map();
  for (const row of rows) {
    const key = row.sourceIp || "REDACTED_OR_UNAVAILABLE";
    const current = resolverMap.get(key) || { ip: row.sourceIp, count: 0, lastSeen: row.datetime };
    current.count++;
    if (row.datetime && (!current.lastSeen || row.datetime > current.lastSeen)) current.lastSeen = row.datetime;
    resolverMap.set(key, current);
  }

  if (rows.length) {
    return json({
      configured: true,
      status: "found",
      checkedAt: new Date().toISOString(),
      domain: cfg.zoneName,
      queryCount: rows.length,
      resolvers: [...resolverMap.values()],
      records: rows,
      sampled: rows.some(row => Number(row.sampleInterval) > 1),
      note: "sourceIp 是向 Cloudflare 权威 DNS 发起查询的递归解析器出口地址；它通常不是设备公网 IP。公共 DNS、转发 DNS、缓存和 VPN DNS 策略会影响判断。"
    });
  }

  return json({
    configured: true,
    status: age > 120000 ? "not_found_yet" : "pending",
    checkedAt: new Date().toISOString(),
    elapsedSeconds: Math.round(age / 1000),
    domain: cfg.zoneName,
    queryCount: 0,
    resolvers: [],
    note: "尚未在 DNS Analytics 中看到本次随机查询。PROMAX4 已修正 GraphQL 查询变量类型；若仍无记录，请查看接口返回的诊断信息，并确认域名 DNS 确实由此 Cloudflare Zone 托管。分析数据可能延迟或受自适应采样影响；这不是“没有 DNS 泄漏”的证明。"
  });
}

function makeDownloadStream(totalBytes) {
  // 固定 1 MiB 缓冲区按块输出；不会预先分配 500MB/1GB/2GB。
  const chunk = new Uint8Array(DOWNLOAD_CHUNK);
  let seed = 0x12345678;
  for (let i = 0; i < chunk.length; i++) {
    seed ^= seed << 13;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    chunk[i] = seed & 255;
  }

  let sent = 0;
  return new ReadableStream({
    pull(controller) {
      if (sent >= totalBytes) {
        controller.close();
        return;
      }
      const length = Math.min(DOWNLOAD_CHUNK, totalBytes - sent);
      controller.enqueue(chunk.subarray(0, length));
      sent += length;
    }
  });
}

async function handleUpload(request) {
  if (request.method !== "POST") {
    return json({ error: "POST required" }, 405);
  }

  const declaredLength = Number(request.headers.get("Content-Length") || 0);
  if (declaredLength > MAX_UPLOAD_BYTES) {
    return json({
      error: "上传大小超过 10MB 限制",
      maxBytes: MAX_UPLOAD_BYTES
    }, 413);
  }

  if (!request.body) return json({ error: "Missing request body" }, 400);

  const reader = request.body.getReader();
  let received = 0;

  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      received += part.value.byteLength;
      if (received > MAX_UPLOAD_BYTES) {
        await reader.cancel();
        return json({
          error: "上传大小超过 10MB 限制",
          maxBytes: MAX_UPLOAD_BYTES
        }, 413);
      }
    }
  } catch (error) {
    return json({ error: "Upload stream failed", detail: String(error) }, 400);
  }

  return json({
    success: true,
    receivedBytes: received,
    receivedMB: Number((received / 1024 / 1024).toFixed(2)),
    timestamp: new Date().toISOString()
  });
}

function htmlResponse() {
  return new Response(PAGE, {
    headers: {
      ...CORS,
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "strict-origin-when-cross-origin"
    }
  });
}

const PAGE = String.raw`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">
<meta name="theme-color" content="#f5f5f7">
<meta name="color-scheme" content="light dark">
<title>My IP Panel · Network Intelligence</title>
<style>
/* Apple-inspired adaptive glass design */
:root{color-scheme:light;--bg:#f5f5f7;--surface:rgba(255,255,255,.72);--surface-strong:rgba(255,255,255,.9);--line:rgba(20,28,45,.09);--text:#1d1d1f;--muted:#6e6e73;--blue:#0071e3;--blue2:#2997ff;--green:#16834a;--red:#d92d45;--yellow:#a66a00;--shadow:0 18px 55px rgba(25,35,55,.075);--blur:24px}
:root[data-theme="dark"]{color-scheme:dark;--bg:#090a0d;--surface:rgba(35,37,43,.72);--surface-strong:rgba(40,42,49,.9);--line:rgba(255,255,255,.11);--text:#f5f5f7;--muted:#a1a1a6;--blue:#2997ff;--blue2:#64b5ff;--green:#30d158;--red:#ff453a;--yellow:#ffd60a;--shadow:0 20px 60px rgba(0,0,0,.28)}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:22px}body{margin:0;min-height:100vh;color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;background:radial-gradient(ellipse at 8% 0%,rgba(0,113,227,.09),transparent 34%),radial-gradient(ellipse at 92% 18%,rgba(128,120,255,.075),transparent 30%),var(--bg);background-attachment:fixed;transition:background .25s,color .25s}
button,select,input{font:inherit}button{color:#fff;border:0;background:var(--blue);border-radius:999px;padding:11px 18px;cursor:pointer;font-size:13px;font-weight:600;letter-spacing:.01em;box-shadow:0 4px 14px rgba(0,113,227,.15);transition:transform .2s,filter .2s,box-shadow .2s}button:hover{filter:brightness(1.06);transform:translateY(-1px);box-shadow:0 8px 22px rgba(0,113,227,.2)}button:active{transform:scale(.98)}button:disabled{opacity:.42;cursor:not-allowed;transform:none;box-shadow:none}button:not(.primary){color:var(--blue);background:rgba(0,113,227,.08);box-shadow:none;border:1px solid rgba(0,113,227,.12)}select,input{color:var(--text);background:var(--surface-strong);border:1px solid var(--line);border-radius:12px;padding:10px 12px;outline:none}input:focus,select:focus{border-color:var(--blue);box-shadow:0 0 0 3px rgba(0,113,227,.12)}option{background:var(--bg);color:var(--text)}a{color:var(--blue)}
.shell{width:min(1120px,calc(100% - 36px));margin:auto;padding:30px 0 72px}header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:24px}.brand{display:flex;align-items:center;gap:12px}.logo{width:42px;height:42px;border-radius:13px;display:grid;place-items:center;font-size:23px;color:white;background:linear-gradient(145deg,#2997ff,#0066cc);box-shadow:0 7px 20px rgba(0,113,227,.22)}.brand h1{font-size:16px;letter-spacing:.09em;margin:0;font-weight:750}.brand p{color:var(--muted);font-size:10px;letter-spacing:.13em;margin:5px 0 0}.header-right{display:flex;align-items:center;gap:9px}.status-pill{border:1px solid var(--line);background:var(--surface);padding:8px 12px;border-radius:999px;color:var(--green);font-size:11px;backdrop-filter:blur(var(--blur));-webkit-backdrop-filter:blur(var(--blur))}.theme-btn{width:36px;height:36px;padding:0;border-radius:50%;font-size:16px;color:var(--text)!important;background:var(--surface)!important;border:1px solid var(--line)!important}
.hero{position:relative;overflow:hidden;border:1px solid var(--line);border-radius:28px;padding:34px;background:linear-gradient(135deg,rgba(255,255,255,.82),rgba(245,248,255,.54));background:var(--surface);box-shadow:var(--shadow);backdrop-filter:blur(var(--blur));-webkit-backdrop-filter:blur(var(--blur))}.hero:after{content:"";position:absolute;width:300px;height:300px;border-radius:50%;right:-130px;top:-190px;background:rgba(41,151,255,.13);filter:blur(45px);pointer-events:none}.eyebrow{color:var(--blue);font-size:10px;font-weight:700;letter-spacing:2.2px}.hero h2{font-size:clamp(28px,5vw,46px);letter-spacing:-.045em;margin:14px 0 10px;font-weight:750}.hero p{color:var(--muted);margin:0;line-height:1.8;max-width:740px;font-size:14px}.hero-actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:24px}.primary{background:var(--blue);color:#fff!important}
.nav{display:grid;grid-template-columns:repeat(5,1fr);gap:9px;margin:18px 0 22px}.nav a{text-decoration:none;color:var(--muted);text-align:center;border:1px solid var(--line);background:var(--surface);border-radius:15px;padding:13px 5px;font-size:11px;font-weight:600;backdrop-filter:blur(var(--blur));-webkit-backdrop-filter:blur(var(--blur));transition:.2s}.nav a:hover{color:var(--blue);border-color:rgba(0,113,227,.22);transform:translateY(-2px)}.nav b{display:block;color:var(--blue);font-size:10px;margin-bottom:5px;letter-spacing:.08em}
.section{margin-top:18px;padding:24px;border:1px solid var(--line);border-radius:24px;background:var(--surface);box-shadow:var(--shadow);backdrop-filter:blur(var(--blur));-webkit-backdrop-filter:blur(var(--blur));scroll-margin-top:18px;position:relative;overflow:hidden}.section-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}.section-head h3{margin:0;font-size:18px;letter-spacing:-.025em;font-weight:720}.section-head small{color:var(--muted);font-size:11px}.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}.privacy-grid{grid-template-columns:repeat(5,minmax(0,1fr));gap:9px}.privacy-grid .metric{padding:12px 10px;min-height:76px}.privacy-grid .metric label{font-size:10px;line-height:1.35;min-height:27px;margin-bottom:7px}.privacy-grid .metric strong{font-size:13px;line-height:1.35;overflow-wrap:anywhere}.metric{min-width:0;padding:16px;border:1px solid var(--line);border-radius:17px;background:var(--surface-strong);box-shadow:0 3px 14px rgba(20,30,50,.025)}.metric label{display:block;color:var(--muted);font-size:11px;margin-bottom:9px}.metric strong{display:block;font-size:15px;overflow-wrap:anywhere;font-weight:650;letter-spacing:-.015em}.metric .sub{color:var(--muted);font-size:11px;margin-top:6px}.big-ip{font-size:clamp(24px,5vw,38px)!important;color:var(--blue)}.two{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.panel{border:1px solid var(--line);background:var(--surface-strong);border-radius:18px;padding:17px;min-width:0}.panel h4{margin:0 0 13px;font-size:13px;font-weight:700}.kv{display:flex;justify-content:space-between;gap:12px;padding:10px 0;border-bottom:1px solid var(--line);font-size:12px}.kv:last-child{border-bottom:0}.kv span:first-child{color:var(--muted)}.kv span:last-child{text-align:right;overflow-wrap:anywhere}.good{color:var(--green)!important}.warn{color:var(--yellow)!important}.bad{color:var(--red)!important}.muted{color:var(--muted)!important}.note{color:var(--muted);font-size:11px;line-height:1.8;margin-top:12px}.actions{display:flex;gap:9px;flex-wrap:wrap;margin:13px 0}.result-box{padding:14px;border:1px solid var(--line);border-radius:14px;background:var(--surface-strong);font-size:12px;line-height:1.8;overflow-wrap:anywhere;white-space:pre-wrap;max-height:280px;overflow:auto}.progress{height:7px;border-radius:20px;background:rgba(120,130,150,.17);overflow:hidden;margin:14px 0}.progress span{display:block;height:100%;width:0%;background:linear-gradient(90deg,#0071e3,#64b5ff);border-radius:20px;transition:width .12s}.speed-number{font-size:clamp(27px,6vw,44px);font-weight:750;letter-spacing:-.04em}.speed-unit{color:var(--muted);font-size:12px;font-weight:500}#speedChart{display:block;width:100%;height:112px;border:1px solid var(--line);border-radius:13px;background:var(--surface);margin:12px 0}.source{padding:12px;border:1px solid var(--line);background:var(--surface-strong);border-radius:13px;margin-top:9px}.source strong{font-size:12px}.source p{color:var(--muted);font-size:11px;overflow-wrap:anywhere}footer{color:var(--muted);text-align:center;font-size:10px;line-height:1.9;padding:26px 0}#topBtn{position:fixed;right:20px;bottom:22px;width:46px;height:46px;border-radius:50%;display:none;z-index:20;font-size:19px;padding:0;background:rgba(0,113,227,.9);backdrop-filter:blur(15px);box-shadow:0 8px 25px rgba(0,0,0,.16)}
@media(prefers-color-scheme:dark){:root:not([data-theme="light"]){color-scheme:dark;--bg:#090a0d;--surface:rgba(35,37,43,.76);--surface-strong:rgba(40,42,49,.92);--line:rgba(255,255,255,.11);--text:#f5f5f7;--muted:#a1a1a6;--blue:#2997ff;--blue2:#64b5ff;--green:#30d158;--red:#ff453a;--yellow:#ffd60a;--shadow:0 20px 60px rgba(0,0,0,.28)}}
:root[data-theme="dark"] .hero{background:var(--surface)}
@media(max-width:760px){.shell{width:min(100% - 24px,680px);padding-top:18px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.privacy-grid{grid-template-columns:repeat(5,minmax(0,1fr));gap:6px}.privacy-grid .metric{padding:9px 6px;min-height:72px}.privacy-grid .metric label{font-size:9px;min-height:29px;margin-bottom:5px}.privacy-grid .metric strong{font-size:11px}.nav{gap:5px}.nav a{font-size:10px;padding:11px 2px}.hero,.section{padding:19px;border-radius:21px}.hero h2{font-size:32px}}
@media(max-width:460px){.privacy-grid{gap:5px}.privacy-grid .metric{padding:8px 4px;min-height:70px}.privacy-grid .metric label{font-size:8px;min-height:28px}.privacy-grid .metric strong{font-size:10px}.two{grid-template-columns:1fr}.brand h1{font-size:14px}.brand p{font-size:9px}.status-pill{font-size:10px;padding:7px 9px}.header-right{gap:6px}.hero p{font-size:13px}.section-head h3{font-size:16px}.metric{padding:13px}.metric strong{font-size:14px}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition:none!important;animation:none!important}}

/* Apple Liquid Glass — layered translucency, specular highlights and ambient light */
:root{--glass-blur:30px;--glass-saturate:180%;--glass-edge:rgba(255,255,255,.72);--glass-glow:rgba(105,175,255,.20)}
:root[data-theme="dark"]{--glass-edge:rgba(255,255,255,.22);--glass-glow:rgba(70,145,255,.16)}
body{background:radial-gradient(ellipse at 12% 7%,rgba(84,166,255,.22),transparent 34%),radial-gradient(ellipse at 88% 22%,rgba(177,139,255,.19),transparent 32%),radial-gradient(ellipse at 48% 92%,rgba(90,210,190,.12),transparent 36%),var(--bg);background-attachment:fixed}
body:before{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;background:linear-gradient(125deg,rgba(255,255,255,.18),transparent 32%,rgba(125,175,255,.07) 68%,transparent);}
.hero,.section,.nav a,.status-pill,.theme-btn,.metric,.panel,.result-box,.source,#speedChart{backdrop-filter:blur(var(--glass-blur)) saturate(var(--glass-saturate));-webkit-backdrop-filter:blur(var(--glass-blur)) saturate(var(--glass-saturate));}
.hero,.section{background:linear-gradient(145deg,rgba(255,255,255,.62),rgba(255,255,255,.22) 48%,rgba(255,255,255,.34));border:1px solid var(--glass-edge);box-shadow:0 22px 70px rgba(35,65,110,.12),inset 0 1px 0 rgba(255,255,255,.78),inset 0 -1px 0 rgba(255,255,255,.16);}
.hero:before,.section:before,.metric:before,.panel:before{content:"";position:absolute;inset:0 0 auto;height:1px;background:linear-gradient(90deg,transparent,rgba(255,255,255,.95),transparent);pointer-events:none;opacity:.9}
.hero:after{width:390px;height:390px;right:-150px;top:-245px;background:radial-gradient(circle,rgba(100,175,255,.28),rgba(160,140,255,.12) 42%,transparent 70%);filter:blur(18px)}
.section{isolation:isolate}
.nav a{background:linear-gradient(145deg,rgba(255,255,255,.58),rgba(255,255,255,.20));border-color:rgba(255,255,255,.62);box-shadow:inset 0 1px 0 rgba(255,255,255,.75),0 8px 24px rgba(45,75,120,.07)}
.metric,.panel,.result-box,.source,#speedChart{position:relative;background:linear-gradient(145deg,rgba(255,255,255,.55),rgba(255,255,255,.19));border:1px solid rgba(255,255,255,.62);box-shadow:inset 0 1px 0 rgba(255,255,255,.72),0 8px 24px rgba(40,65,100,.055)}
.metric,.panel{overflow:hidden}
.status-pill,.theme-btn{background:linear-gradient(145deg,rgba(255,255,255,.68),rgba(255,255,255,.28));border:1px solid rgba(255,255,255,.72);box-shadow:inset 0 1px 0 rgba(255,255,255,.8),0 5px 18px rgba(40,65,100,.07)}
button:not(.primary){backdrop-filter:blur(18px) saturate(170%);-webkit-backdrop-filter:blur(18px) saturate(170%)}
:root[data-theme="dark"] .hero,:root[data-theme="dark"] .section{background:linear-gradient(145deg,rgba(54,62,78,.72),rgba(26,30,41,.52) 55%,rgba(43,48,62,.48));border-color:rgba(255,255,255,.19);box-shadow:0 24px 75px rgba(0,0,0,.34),inset 0 1px 0 rgba(255,255,255,.20),inset 0 -1px 0 rgba(255,255,255,.06)}
:root[data-theme="dark"] .nav a,:root[data-theme="dark"] .metric,:root[data-theme="dark"] .panel,:root[data-theme="dark"] .result-box,:root[data-theme="dark"] .source,:root[data-theme="dark"] #speedChart,:root[data-theme="dark"] .status-pill,:root[data-theme="dark"] .theme-btn{background:linear-gradient(145deg,rgba(70,78,96,.58),rgba(30,34,45,.50));border-color:rgba(255,255,255,.17);box-shadow:inset 0 1px 0 rgba(255,255,255,.16),0 9px 28px rgba(0,0,0,.16)}
@media(hover:hover){.section,.metric,.panel,.nav a{transition:transform .28s ease,box-shadow .28s ease,border-color .28s ease}.metric:hover,.panel:hover{transform:translateY(-2px);box-shadow:inset 0 1px 0 rgba(255,255,255,.8),0 14px 34px rgba(40,75,125,.10);border-color:rgba(255,255,255,.9)}}
@media(prefers-reduced-transparency:reduce){.hero,.section,.nav a,.metric,.panel,.result-box,.source,#speedChart{backdrop-filter:none;-webkit-backdrop-filter:none}}


/* Unified Liquid Glass theme layer: all surfaces derive from the active theme. */
:root{
  --glass-main:linear-gradient(145deg,rgba(255,255,255,.72),rgba(255,255,255,.38) 52%,rgba(255,255,255,.50));
  --glass-card:linear-gradient(145deg,rgba(255,255,255,.68),rgba(255,255,255,.30));
  --glass-control:rgba(255,255,255,.62);
  --input-surface:rgba(255,255,255,.72);
  --glass-border:rgba(255,255,255,.78);
  --glass-inset:rgba(255,255,255,.82);
  --glass-shadow:0 12px 34px rgba(35,65,110,.09);
}
:root[data-theme="dark"]{
  --glass-main:linear-gradient(145deg,rgba(54,62,78,.78),rgba(26,30,41,.68) 52%,rgba(43,48,62,.66));
  --glass-card:linear-gradient(145deg,rgba(70,78,96,.66),rgba(30,34,45,.62));
  --glass-control:rgba(48,54,68,.72);
  --input-surface:rgba(30,34,45,.78);
  --glass-border:rgba(255,255,255,.18);
  --glass-inset:rgba(255,255,255,.18);
  --glass-shadow:0 14px 38px rgba(0,0,0,.24);
}
@media(prefers-color-scheme:dark){
  :root:not([data-theme="light"]){
    --glass-main:linear-gradient(145deg,rgba(54,62,78,.78),rgba(26,30,41,.68) 52%,rgba(43,48,62,.66));
    --glass-card:linear-gradient(145deg,rgba(70,78,96,.66),rgba(30,34,45,.62));
    --glass-control:rgba(48,54,68,.72);
    --input-surface:rgba(30,34,45,.78);
    --glass-border:rgba(255,255,255,.18);
    --glass-inset:rgba(255,255,255,.18);
    --glass-shadow:0 14px 38px rgba(0,0,0,.24);
  }
}
.hero,.section{background:var(--glass-main)!important;border:1px solid var(--glass-border)!important;box-shadow:var(--glass-shadow),inset 0 1px 0 var(--glass-inset)!important;}
.nav a,.status-pill,.theme-btn{background:var(--glass-control)!important;border:1px solid var(--glass-border)!important;box-shadow:inset 0 1px 0 var(--glass-inset),var(--glass-shadow)!important;}
.metric,.panel,.result-box,.source,#speedChart{background:var(--glass-card)!important;border:1px solid var(--glass-border)!important;box-shadow:inset 0 1px 0 var(--glass-inset),var(--glass-shadow)!important;}
input,select,textarea{background:var(--input-surface)!important;color:var(--text)!important;border-color:var(--line)!important;}
input::placeholder,textarea::placeholder{color:var(--muted)!important;opacity:.82;}
option{background:var(--bg)!important;color:var(--text)!important;}


/* Apple-inspired dynamic Liquid Glass: live specular light, depth and motion */
:root{--lgx:50%;--lgy:35%;--lg-glow:rgba(255,255,255,.34)}
body{isolation:isolate}
body::before,body::after{content:"";position:fixed;z-index:-1;pointer-events:none;border-radius:50%;filter:blur(70px);opacity:.34;transform:translate3d(0,0,0);animation:lgAmbient 18s ease-in-out infinite alternate}
body::before{width:42vw;height:42vw;min-width:260px;min-height:260px;left:-14vw;top:8vh;background:radial-gradient(circle,rgba(91,157,255,.48),transparent 68%)}
body::after{width:38vw;height:38vw;min-width:240px;min-height:240px;right:-12vw;bottom:4vh;background:radial-gradient(circle,rgba(174,125,255,.38),transparent 68%);animation-delay:-8s}
@keyframes lgAmbient{0%{transform:translate3d(-2%,0,0) scale(.94)}50%{transform:translate3d(3%,4%,0) scale(1.08)}100%{transform:translate3d(0,-3%,0) scale(1)}}
.hero,.section,.metric,.panel,.result-box,.source,#speedChart,.nav a,.status-pill,.theme-btn{
 position:relative;isolation:isolate;overflow:hidden;backdrop-filter:blur(28px) saturate(1.65);-webkit-backdrop-filter:blur(28px) saturate(1.65);
 transition:transform .38s cubic-bezier(.2,.75,.25,1),box-shadow .38s ease,border-color .38s ease,background .38s ease;
}
.hero,.section,.metric,.panel,.result-box,.source,#speedChart{--mx:50%;--my:28%;}
.hero::before,.section::before,.metric::before,.panel::before,.result-box::before,.source::before,#speedChart::before{
 content:"";position:absolute;inset:0;z-index:0;pointer-events:none;border-radius:inherit;
 background:radial-gradient(440px circle at var(--mx) var(--my),var(--lg-glow),transparent 62%),linear-gradient(118deg,rgba(255,255,255,.17),transparent 28%,transparent 70%,rgba(255,255,255,.08));
 opacity:.72;transition:opacity .35s ease;
}
.hero::after,.section::after,.metric::after,.panel::after,.result-box::after,.source::after{
 content:"";position:absolute;z-index:0;pointer-events:none;top:-130%;left:-65%;width:42%;height:360%;transform:rotate(24deg);background:linear-gradient(90deg,transparent,rgba(255,255,255,.15),rgba(255,255,255,.34),rgba(255,255,255,.12),transparent);opacity:0;
}
.hero:hover::after,.section:hover::after,.metric:hover::after,.panel:hover::after,.result-box:hover::after,.source:hover::after{opacity:1;animation:lgSweep 1.25s ease-out}
@keyframes lgSweep{from{left:-65%}to{left:145%}}
.hero>* ,.section>* ,.metric>* ,.panel>* ,.result-box>* ,.source>*{position:relative;z-index:1}
.hero{box-shadow:var(--glass-shadow),inset 0 1px 0 rgba(255,255,255,.42),inset 0 -1px 0 rgba(255,255,255,.08),0 0 34px rgba(116,166,255,.08)!important}
.panel,.metric,.result-box,.source{box-shadow:var(--glass-shadow),inset 0 1px 0 rgba(255,255,255,.32),inset 0 -1px 0 rgba(255,255,255,.07)!important}
.nav a,.status-pill,.theme-btn{backdrop-filter:blur(22px) saturate(1.7);-webkit-backdrop-filter:blur(22px) saturate(1.7);}
button,.nav a{transition:transform .22s ease,filter .22s ease,box-shadow .22s ease}
button:hover,.nav a:hover{transform:translateY(-2px);filter:brightness(1.06);box-shadow:0 8px 24px rgba(90,130,210,.18)}
button:active,.nav a:active{transform:scale(.975)}
.logo{position:relative;overflow:hidden}
.logo::after{content:"";position:absolute;inset:-80% -30%;background:linear-gradient(110deg,transparent 42%,rgba(255,255,255,.8) 50%,transparent 58%);transform:translateX(-100%);animation:lgLogoShine 5.5s ease-in-out infinite}
@keyframes lgLogoShine{0%,65%{transform:translateX(-100%)}85%,100%{transform:translateX(100%)}}
input,select,textarea{backdrop-filter:blur(18px) saturate(1.35);-webkit-backdrop-filter:blur(18px) saturate(1.35);transition:box-shadow .25s ease,border-color .25s ease,background .25s ease}
input:focus,select:focus,textarea:focus{outline:none;box-shadow:0 0 0 3px rgba(100,155,255,.2),inset 0 1px 0 rgba(255,255,255,.24)!important}
@media(hover:hover) and (pointer:fine){.hero,.section,.metric,.panel,.result-box,.source{transform:perspective(1100px) rotateX(var(--rx,0deg)) rotateY(var(--ry,0deg)) translateY(var(--lift,0px));transform-style:preserve-3d}.hero:hover,.section:hover,.metric:hover,.panel:hover,.result-box:hover,.source:hover{--lift:-2px;border-color:rgba(255,255,255,.34)!important}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;scroll-behavior:auto!important;transition-duration:.01ms!important}body::before,body::after{display:none}}


/* Layout refinement: consistent rhythm, balanced grids and mobile-safe glass */
:root{--layout-gap:14px;--card-radius:18px}
.shell{max-width:1120px;width:min(1120px,calc(100% - 40px))}
header{min-height:46px;align-items:center}
.hero,.section{width:100%;min-width:0}
.section{margin-top:20px;padding:clamp(18px,2.4vw,26px)}
.section-head{min-width:0;flex-wrap:wrap;align-items:center;row-gap:8px}
.section-head h3,.section-head h4{min-width:0;overflow-wrap:anywhere}
.section-head>small{margin-left:auto;white-space:nowrap}
.section-head .actions{margin:0 0 0 auto;justify-content:flex-end}
.grid,.two{align-items:stretch;min-width:0}
.grid{gap:var(--layout-gap)}
.metric,.panel{height:100%;min-width:0;border-radius:var(--card-radius)}
.metric{display:flex;flex-direction:column;justify-content:flex-start;overflow-wrap:anywhere}
.metric label{line-height:1.45;min-height:1.45em}
.metric strong{line-height:1.4;max-width:100%;overflow-wrap:anywhere;word-break:normal}
.metric .sub{line-height:1.5;overflow-wrap:anywhere}
.panel h4{line-height:1.45}
.kv{align-items:flex-start;min-width:0;line-height:1.55}
.kv span:first-child{flex:0 0 34%;min-width:0}
.kv span:last-child{flex:1 1 0;min-width:0;max-width:66%;text-align:right;overflow-wrap:anywhere;word-break:break-word}
.actions{align-items:center}
.actions button,.hero-actions button{min-height:40px;white-space:normal;line-height:1.35}
.result-box{min-width:0;overflow-wrap:anywhere;word-break:break-word}
.source{min-width:0;overflow-wrap:anywhere}
.nav{grid-template-columns:repeat(5,minmax(0,1fr));align-items:stretch;gap:10px}
.nav a{display:flex;flex-direction:column;justify-content:center;align-items:center;min-width:0;min-height:62px;line-height:1.35;overflow-wrap:anywhere}
.nav b{line-height:1.2}
.status-pill{white-space:nowrap}
#speedChart{max-width:100%;overflow:hidden}
/* Keep large containers stable; reserve 3D motion for individual cards. */
@media(hover:hover) and (pointer:fine){
 .hero,.section{transform:none!important}
 .metric,.panel{transform:perspective(1000px) rotateX(var(--rx,0deg)) rotateY(var(--ry,0deg)) translateY(var(--lift,0px));transform-style:preserve-3d}
 .metric:hover,.panel:hover{--lift:-2px}
}
@media(max-width:900px){
 .shell{width:calc(100% - 30px)}
 .privacy-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
 .privacy-grid .metric{padding:12px;min-height:82px}
 .privacy-grid .metric label{font-size:10px;min-height:0}
 .privacy-grid .metric strong{font-size:13px}
}
@media(max-width:620px){
 .shell{width:calc(100% - 24px);padding-top:14px;padding-bottom:48px}
 header{gap:9px;margin-bottom:18px;flex-wrap:wrap}
 .brand{gap:9px;min-width:0}
 .brand h1{font-size:14px;letter-spacing:.07em}
 .brand p{font-size:9px;letter-spacing:.08em}
 .header-right{margin-left:auto}
 .status-pill{font-size:10px;padding:7px 9px}
 .hero{padding:22px 19px;border-radius:22px}
 .hero h2{font-size:clamp(27px,7vw,34px);line-height:1.2}
 .hero p{font-size:13px;line-height:1.75}
 .hero-actions{gap:8px;margin-top:18px}
 .hero-actions button{flex:1 1 130px}
 .nav{grid-template-columns:repeat(6,minmax(0,1fr));gap:7px;margin:14px 0 18px}
 .nav a:nth-child(-n+3){grid-column:span 2}
 .nav a:nth-child(n+4){grid-column:span 3}
 .nav a{min-height:58px;padding:9px 5px;font-size:11px;border-radius:13px}
 .section{margin-top:15px;padding:17px 14px;border-radius:20px}
 .section-head{margin-bottom:14px}
 .section-head h3{font-size:16px}
 .section-head>small{font-size:10px}
 .grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}
 .privacy-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}
 .privacy-grid .metric{min-height:76px;padding:11px 10px}
 .privacy-grid .metric label{font-size:10px;line-height:1.4;margin-bottom:6px}
 .privacy-grid .metric strong{font-size:12px;line-height:1.4}
 .two{grid-template-columns:minmax(0,1fr);gap:10px}
 .panel{padding:14px;border-radius:16px}
 .panel .section-head{align-items:flex-start}
 .panel .section-head .actions{width:100%;margin:4px 0 0;justify-content:flex-start}
 .panel .section-head .actions button{flex:1 1 auto}
 .metric{padding:12px;border-radius:15px}
 .metric strong{font-size:13px}
 .big-ip{font-size:clamp(22px,6vw,32px)!important}
 .kv{gap:8px;padding:9px 0;font-size:11px}
 .kv span:first-child{flex-basis:36%}
 .kv span:last-child{max-width:64%}
 .actions button{font-size:12px;padding:10px 13px}
 #topBtn{right:14px;bottom:15px;width:44px;height:44px}
}
@media(max-width:380px){
 .shell{width:calc(100% - 18px)}
 .section{padding:15px 11px}
 .privacy-grid{gap:7px}
 .privacy-grid .metric{padding:10px 8px}
 .nav{gap:5px}
 .nav a{font-size:10px}
 .status-pill{font-size:9px;padding:6px 7px}
 .section-head h3{font-size:15px}
 .kv{font-size:10px}
}

</style>
</head>
<body>
<div class="shell">
<header><div class="brand"><div class="logo">⌁</div><div><h1>MY IP PANEL</h1><p>NETWORK · PRIVACY · PERFORMANCE</p></div></div><div class="header-right"><div class="status-pill" id="status">● 系统就绪</div><button class="theme-btn" id="themeBtn" type="button" aria-label="切换外观" title="切换外观">◐</button></div></header>
<section class="hero"><div class="eyebrow">NETWORK INTELLIGENCE CENTER</div><h2>你的网络，一目了然。</h2><p>无论开不开魔法（VPN / 代理），都能精准识别你的 IPv4 / IPv6 出口，并综合 IP 情报、浏览器双栈出口、WebRTC 与 Cloudflare 权威 DNS 查询记录，帮助你定位代理分流和 DNS 解析器异常。</p><div class="hero-actions"><button class="primary" id="refreshBtn">立即检测</button><button id="copyIPBtn">复制当前 IP</button></div></section>
<nav class="nav"><a href="#overview"><b>01</b>IP 概览</a><a href="#network"><b>02</b>地理与网络</a><a href="#privacy"><b>03</b>隐私安全</a><a href="#cloudflare"><b>04</b>Cloudflare</a><a href="#speed"><b>05</b>网络测速</a></nav>

<section class="section" id="overview">
<div class="section-head"><h3>01 / IP 概览</h3><small>IP Overview</small></div>
<div class="grid">
<div class="metric" style="grid-column:span 2"><label>当前公网 IP（Cloudflare 看到的客户端 IP）</label><strong class="big-ip" id="ip">检测中…</strong><div class="sub" id="ipVersion">等待检测</div></div>
<div class="metric"><label>国家 / 地区</label><strong id="country">—</strong></div><div class="metric"><label>城市</label><strong id="city">—</strong></div><div class="metric"><label>ASN</label><strong id="asn">—</strong></div><div class="metric"><label>网络组织</label><strong id="org">—</strong></div><div class="metric"><label>隐私风险评分</label><strong id="risk">—</strong><div class="sub">启发式参考</div></div><div class="metric"><label>检测时间</label><strong id="updated">—</strong></div>
</div>
<div class="actions"><button id="rdapBtn">查询 IP 注册信息（RDAP）</button></div><div class="result-box" id="rdapResult">RDAP 信息尚未查询。</div>
<div class="panel" style="margin-top:12px"><div class="section-head"><h4>本机检测历史与报告</h4><div class="actions"><button id="exportReportBtn">导出安全报告</button><button id="clearHistoryBtn">清空历史</button></div></div><div id="historyList" class="note">暂无本地记录。</div><p class="note">历史仅保存在当前浏览器 localStorage，不上传到 Worker；清理浏览器站点数据会同时清除这些记录。</p></div>
</section>

<section class="section" id="network">
<div class="section-head"><h3>02 / 地理与网络</h3><small>Geo & ISP Intelligence</small></div>
<div class="two">
<div class="panel"><h4>地理位置</h4><div class="kv"><span>国家</span><span id="geoCountry">—</span></div><div class="kv"><span>地区 / 省份</span><span id="geoRegion">—</span></div><div class="kv"><span>城市</span><span id="geoCity">—</span></div><div class="kv"><span>邮政编码</span><span id="geoPostal">—</span></div><div class="kv"><span>时区</span><span id="geoTimezone">—</span></div><div class="kv"><span>经纬度</span><span id="geoCoordinates">—</span></div></div>
<div class="panel"><h4>网络归属</h4><div class="kv"><span>ASN</span><span id="netAsn">—</span></div><div class="kv"><span>组织</span><span id="netOrg">—</span></div><div class="kv"><span>ISP</span><span id="netIsp">—</span></div><div class="kv"><span>域名</span><span id="netDomain">—</span></div><div class="kv"><span>连接类型</span><span id="netType">—</span></div></div>
</div>
<div class="panel" style="margin-top:12px"><h4>数据来源与一致性</h4><div id="sourceStatus">等待检测…</div><p class="note" id="conflictNote">不同数据库可能使用不同的 IP 归属信息，地理位置仅供参考。</p></div>
<div class="panel" style="margin-top:12px" id="ip2IntelPanel">
  <div class="section-head"><div><h4>IP2Location · 高级情报中心</h4><small>IP GEOINTELLIGENCE / DOMAIN INTELLIGENCE</small></div><span class="sub" id="ip2ServiceStatus">正在检查服务…</span></div>
  <div class="grid" style="margin-top:10px">
    <div class="metric"><label>IP 地理情报</label><strong id="ip2GeoStatus">自动融合</strong><div class="sub">作为独立数据源参与交叉验证</div></div>
    <div class="metric"><label>域名 WHOIS</label><strong>按需查询</strong><div class="sub">输入域名后手动触发</div></div>
    <div class="metric"><label>IP 托管域名</label><strong>按需查询</strong><div class="sub">针对当前出口 IP 检索</div></div>
  </div>
  <div class="panel" style="margin-top:10px">
    <h4>域名注册情报 · WHOIS</h4>
    <div class="actions"><input id="whoisDomain" type="text" autocomplete="off" spellcheck="false" placeholder="输入域名，例如 example.com" aria-label="WHOIS 查询域名" style="flex:1;min-width:190px;padding:11px 12px;border:1px solid var(--line);border-radius:12px;background:var(--input-surface, var(--surface-strong));color:var(--text)"><button id="domainWhoisBtn">查询 WHOIS</button></div>
  </div>
  <div class="panel" style="margin-top:10px">
    <h4>当前 IP 托管域名 · Hosted Domains</h4>
    <div class="actions"><span class="sub" id="ip2CurrentIP">等待 IP 检测…</span><label class="sub" for="ip2HostedPage">页码</label><input id="ip2HostedPage" type="number" min="1" max="100" value="1" style="width:76px;padding:9px;border:1px solid var(--line);border-radius:10px;background:var(--input-surface, var(--surface-strong));color:var(--text)"><button id="hostedDomainsBtn">查询托管域名</button></div>
  </div>
  <div class="result-box" id="ip2ExtraResult" aria-live="polite">选择上方查询项目后，结果将在此显示。IP 地理情报会随常规 IP 检测自动参与融合；WHOIS 与托管域名查询不会自动运行。</div>
  <p class="note">数据来源：<a href="https://www.ip2location.io" target="_blank" rel="noopener noreferrer">IP2Location.io</a>。扩展查询需在 Worker Secrets 配置 <code>IP2LOCATION_API_KEY</code>。服务额度及可用功能以服务商账户为准；代理识别结果仅作为公开代理信号，不替代完整 VPN / Tor 检测。</p>
</div>
</section>

<section class="section" id="privacy">
<div class="section-head"><h3>03 / 隐私安全 · 10 项指标</h3><small>Privacy & Leak Checks</small></div>
<div class="grid privacy-grid">
<div class="metric"><label>1 · VPN 信号</label><strong id="vpn">未知</strong></div>
<div class="metric"><label>2 · 代理 Proxy</label><strong id="proxy">未知</strong></div>
<div class="metric"><label>3 · Tor 信号</label><strong id="tor">未知</strong></div>
<div class="metric"><label>4 · 机房 Hosting</label><strong id="hosting">未知</strong></div>
<div class="metric"><label>5 · 中继 Relay</label><strong id="relay">未知</strong></div>
<div class="metric"><label>6 · 卫星网络</label><strong id="satellite">未知</strong></div>
<div class="metric"><label>7 · WebRTC 泄露</label><strong id="leakWebrtc">未检测</strong></div>
<div class="metric"><label>8 · 双栈出口一致性</label><strong id="leakStack">未检测</strong></div>
<div class="metric"><label>9 · 真实 IP 暴露评估</label><strong id="leakVerdict">未检测</strong><div class="sub">综合启发式判断</div></div>
<div class="metric"><label>10 · DNS 递归解析器</label><strong id="dnsLeakState">未检测</strong><div class="sub">Cloudflare 权威查询记录</div></div>
</div>

<div class="two" style="margin-top:12px">
<div class="panel"><h4>浏览器本地检测（IPv4 / IPv6 双栈出口）</h4><div class="kv"><span>IPv4 出口地址</span><span id="ipv4">未检测</span></div><div class="kv"><span>IPv6 出口地址</span><span id="ipv6">未检测</span></div><div class="kv"><span>WebRTC 候选地址</span><span id="webrtc">未检测</span></div><div class="kv"><span>浏览器环境</span><span id="fingerprint">未检测</span></div><div class="actions"><button id="browserCheckBtn">运行浏览器检测</button></div></div>
<div class="panel"><h4>隐私风险说明</h4><p class="note">VPN、代理、Tor、机房、中继、卫星网络由多个 IP 情报源交叉参考，不代表对个人身份或设备的确认；来源冲突会标记为未知。</p><p class="note">IPv4 与 IPv6 是不同地址族，两个出口地址不同并不自动等于泄露。只有与 Worker 同地址族的出口出现明显不一致时，才提示需要核查路由或 VPN 分流。</p><p class="note">WebRTC 候选地址只在当前浏览器本地处理。点击检测时会使用公开 STUN 服务尝试收集公网候选地址；候选 IP 不会上传到本 Worker。</p><p class="note">DNS 检测通过一次性随机子域名触发查询，并查询 Cloudflare 权威 DNS Analytics。返回的 sourceIp 是递归解析器地址，通常不是设备 IP。公共 DNS、转发解析器、缓存、VPN DNS 策略及 Analytics 延迟都会影响结果。</p><p class="note">“未发现”只表示本次检测未观察到异常，不是对所有网络泄漏的绝对保证。浏览器环境信息仅作基础展示。</p></div>
</div>
<div class="panel" style="margin-top:12px"><h4>权威 DNS 解析器检测</h4><div class="kv"><span>检测状态</span><span id="dnsStatus">尚未运行</span></div><div class="kv"><span>测试域名</span><span id="dnsDomain">liuvideostar.cc.cd</span></div><div class="kv"><span>解析器来源 IP</span><span id="dnsResolverCount">—</span></div><div class="actions"><button id="dnsCheckBtn" class="primary">开始真实 DNS 检测</button></div><div class="result-box" id="dnsResult">点击开始后，浏览器会请求随机子域名，并等待 Cloudflare DNS Analytics 返回权威查询记录。首次配置后可能需要几十秒至数分钟。</div><p class="note">需要在 Worker 中配置 CF_DNS_ANALYTICS_TOKEN（Secret）和 CF_DNS_ZONE_ID（变量）；DNS_TEST_DOMAIN 可选，默认使用 liuvideostar.cc.cd。API Token 只授予对应 Zone 的 Analytics Read（读取分析数据）；不要授予 DNS Write。Token 保存为 Worker Secret，不要写进网页或发送给任何人。</p></div>
<div class="panel" style="margin-top:12px"><h4>AbuseIPDB 声誉数据</h4><div class="kv"><span>滥用置信度</span><span id="abuseScore">未配置或不可用</span></div><div class="kv"><span>举报数量</span><span id="abuseReports">未配置或不可用</span></div><p class="note">如需启用，请在 Worker Settings → Variables and Secrets 中添加 Secret：ABUSEIPDB_API_KEY。</p></div>
</section>

<section class="section" id="cloudflare">
<div class="section-head"><h3>04 / Cloudflare 连接</h3><small>Edge Connection</small></div>
<div class="grid"><div class="metric"><label>边缘节点</label><strong id="colo">—</strong></div><div class="metric"><label>HTTP 协议</label><strong id="http">—</strong></div><div class="metric"><label>TLS 版本</label><strong id="tls">—</strong></div><div class="metric"><label>客户端 RTT</label><strong id="rtt">—</strong></div><div class="metric"><label>客户端 ASN（Cloudflare 观测）</label><strong id="cfAsn">—</strong></div><div class="metric"><label>客户端网络组织（Cloudflare 观测）</label><strong id="cfOrg">—</strong></div><div class="metric"><label>TLS Cipher</label><strong id="cipher">—</strong></div><div class="metric"><label>请求优先级</label><strong id="priority">—</strong></div></div>
<p class="note">边缘节点代码（colo）代表 Cloudflare 接入数据中心；ASN 与网络组织代表 Cloudflare 观测到的客户端 IP 所属网络，并非 Cloudflare 自身 ASN。不同浏览器、协议和网络环境下，部分字段可能为空。</p>
</section>

<section class="section" id="speed">
<div class="section-head"><h3>05 / 网络测速</h3><small>Streaming Speed Test</small></div>
<div class="panel"><h4>下载测速</h4><div class="actions"><select id="downloadSize"><option value="10485760">10 MB</option><option value="26214400">25 MB</option><option value="52428800">50 MB</option><option value="104857600">100 MB</option><option value="524288000">500 MB</option><option value="1073741824">1 GB</option><option value="2147483648">2 GB</option></select><button class="primary" id="downloadBtn">开始下载测速</button><button id="stopBtn" disabled>停止</button></div><div class="speed-number" id="downloadSpeed">— <span class="speed-unit">Mbps</span></div><div class="progress"><span id="downloadProgress"></span></div><canvas id="speedChart" width="900" height="130" aria-label="实时下载速度曲线"></canvas><div class="kv"><span>已接收</span><span id="downloadReceived">0 MB</span></div><div class="kv"><span>测试总量</span><span id="downloadTotal">10 MB</span></div><div class="kv"><span>耗时</span><span id="downloadTime">—</span></div><div class="kv"><span>平均速度</span><span id="downloadAverage">—</span></div><p class="note">大文件测试会持续传输所选数据量。2GB 测试会消耗约 2GB 流量，请确认套餐流量充足。浏览器逐块读取并丢弃数据，不保存完整文件。</p></div>
<div class="panel" style="margin-top:12px"><h4>上传测速</h4><div class="actions"><select id="uploadSize"><option value="1048576">1 MB</option><option value="5242880">5 MB</option><option value="10485760" selected>10 MB</option></select><button id="uploadBtn">开始上传测速</button></div><div class="speed-number" id="uploadSpeed">— <span class="speed-unit">Mbps</span></div><div class="progress"><span id="uploadProgress"></span></div><div class="kv"><span>上传大小</span><span id="uploadTotal">10 MB</span></div><div class="kv"><span>耗时</span><span id="uploadTime">—</span></div><p class="note">上传测速最大 10MB。500MB、1GB、2GB 档位用于下载测试；上传请求受 Cloudflare 平台请求体大小限制。</p></div>
<div class="panel" style="margin-top:12px"><h4>服务器连通性</h4><div class="kv"><span>Worker API</span><span id="apiHealth">检测中…</span></div><div class="kv"><span>测试节点</span><span>当前 Cloudflare Worker 边缘节点</span></div></div>
</section>
<footer>MY IP PANEL · <span id="version"></span><br>IP 情报与风险判断仅供参考。测速结果受浏览器、运营商、路由和节点负载影响。</footer>
</div>
<button id="topBtn" title="回到顶部">↑</button>

<script>
const $ = id => document.getElementById(id);
const THEME_KEY = "my-ip-panel-appearance-v1";
function applyTheme(theme) {
  if (theme === "auto") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", theme);
  const btn = $("themeBtn");
  if (btn) { btn.textContent = theme === "light" ? "☀" : theme === "dark" ? "☾" : "◐"; btn.title = "当前外观：" + (theme === "auto" ? "跟随系统" : theme === "light" ? "浅色" : "深色") + "（点击切换）"; }
}
let appearance = localStorage.getItem(THEME_KEY) || "auto";
applyTheme(appearance);

let currentIP = "";
let activeController = null;
const exitAddresses = { v4: null, v6: null };
let webrtcCandidates = new Set();
let speedSamples = [];
let lastCheckData = null;
let lastDNSData = null;
let lastBrowserData = null;
const HISTORY_KEY = "my-ip-panel-promax-history-v1";

function setText(id, value) {
  $(id).textContent = value === null || value === undefined || value === "" ? "未知" : String(value);
}
function displayBool(id, value) {
  const el = $(id);
  if (value === true) { el.textContent = "检测到"; el.className = "bad"; }
  else if (value === false) { el.textContent = "未检测到"; el.className = "good"; }
  else { el.textContent = "未知 / 不可用"; el.className = "muted"; }
}
function mb(bytes) { return (bytes / 1024 / 1024).toFixed(2) + " MB"; }
function setStatus(value) { $("status").textContent = "● " + value; }

async function refreshAll() {
  setStatus("正在检测");
  $("refreshBtn").disabled = true;
  try {
    const response = await fetch("/api/check", { cache: "no-store" });
    if (!response.ok) throw new Error("API HTTP " + response.status);
    const data = await response.json();
    lastCheckData = data;
    currentIP = data.ip || "";
    if ($("ip2CurrentIP")) $("ip2CurrentIP").textContent = currentIP ? "当前 IP：" + currentIP : "等待 IP 检测…";

    setText("ip", data.ip);
    const family = data.ipFamily || (data.ip && data.ip.includes(":") ? "IPv6" : "IPv4");
    setText("ipVersion", family + " 地址（Worker 侧识别 · 浏览器出口见 03 区）");
    setText("country", data.location.country);
    setText("city", data.location.city);
    setText("asn", data.network.asn);
    setText("org", data.network.org);
    setText("risk", data.risk.score === null ? "无法评估 · 覆盖 " + data.risk.coverage + "%" : data.risk.score + " / 100 · " + data.risk.label + " · 覆盖 " + data.risk.coverage + "%");
    setText("updated", new Date(data.timestamp).toLocaleString());

    setText("geoCountry", data.location.country);
    setText("geoRegion", data.location.region);
    setText("geoCity", data.location.city);
    setText("geoPostal", data.location.postal);
    setText("geoTimezone", data.location.timezone);
    const lat = data.location.latitude, lon = data.location.longitude;
    setText("geoCoordinates", lat != null && lon != null ? lat + ", " + lon : null);

    setText("netAsn", data.network.asn);
    setText("netOrg", data.network.org);
    setText("netIsp", data.network.isp);
    setText("netDomain", data.network.domain);
    setText("netType", data.network.type);

    displayBool("vpn", data.privacy.vpn);
    displayBool("proxy", data.privacy.proxy);
    displayBool("tor", data.privacy.tor);
    displayBool("hosting", data.privacy.hosting);
    displayBool("relay", data.privacy.relay);
    displayBool("satellite", data.privacy.satellite);
    setText("abuseScore", data.privacy.abuseConfidenceScore == null ? "未配置或不可用" : data.privacy.abuseConfidenceScore + " / 100");
    setText("abuseReports", data.privacy.reports == null ? "未配置或不可用" : data.privacy.reports);

    const cf = data.cloudflare || {};
    setText("colo", cf.colo);
    setText("http", cf.httpProtocol);
    setText("tls", cf.tlsVersion);
    setText("rtt", cf.clientTcpRtt == null ? null : cf.clientTcpRtt + " ms");
    setText("cfAsn", cf.asn);
    setText("cfOrg", cf.asOrganization);
    setText("cipher", cf.tlsCipher);
    setText("priority", cf.requestPriority);

    $("sourceStatus").replaceChildren();
    for (const source of data.sources || []) {
      const box = document.createElement("div");
      box.className = "source";
      const heading = document.createElement("strong");
      heading.textContent = source.source + " · " + (source.status === "success" ? "成功" : "不可用");
      const detail = document.createElement("p");
      detail.textContent = source.error || "已取得数据";
      box.append(heading, detail);
      $("sourceStatus").append(box);
    }
    const conflicts = Object.entries(data.privacySignalDetails || {}).filter(([, item]) => item.conflict).map(([name]) => name.toUpperCase());
    if (conflicts.length) {
      const box = document.createElement("div");
      box.className = "source";
      const heading = document.createElement("strong");
      heading.textContent = "隐私信号来源冲突";
      const detail = document.createElement("p");
      detail.textContent = conflicts.join("、") + "；这些指标已显示为未知，不会把冲突结果强行判成安全或危险。";
      box.append(heading, detail);
      $("sourceStatus").append(box);
    }
    $("conflictNote").textContent = data.dataQuality.note +
      " 来源位置：" + (data.dataQuality.sourceLocations.join("；") || "暂无");
    setStatus("检测完成");
    recordHistory("IP 情报", (data.ip || "未知") + " · " + (data.location.country || "位置未知") + " · 风险覆盖 " + data.risk.coverage + "%");
    // IP 检测成功后自动查询当前 IP 的 RDAP 注册信息，避免用户刷新后仍停留在“尚未查询”。
    await runRDAP();
  } catch (error) {
    setStatus("检测失败");
    $("ip").textContent = "检测失败：" + error.message;
  } finally {
    $("refreshBtn").disabled = false;
  }
}

async function runRDAP() {
  const queryIP = currentIP;
  if (!queryIP) {
    $("rdapResult").textContent = "尚无可查询的 IP：请先完成 IP 检测。";
    return;
  }
  $("rdapBtn").disabled = true;
  $("rdapResult").textContent = "正在查询 " + queryIP + " 的 RDAP 注册信息（并行尝试多个注册机构）…";
  try {
    const response = await fetch("/api/rdap?ip=" + encodeURIComponent(queryIP), {
      cache: "no-store",
      headers: { Accept: "application/json" }
    });
    const data = await response.json();
    if (!response.ok || data.success === false) {
      const detail = data.detail || data.error || "RDAP 服务暂时不可用";
      throw new Error("HTTP " + response.status + " · " + detail);
    }
    const lines = [
      "查询 IP：" + (data.queriedIP || queryIP),
      "注册数据来源：" + (data.source || "RDAP"),
      "注册机构 / 网络名称：" + (data.name || "未提供"),
      "网络句柄：" + (data.handle || "未提供"),
      "地址范围：" + (data.startAddress || "?") + " – " + (data.endAddress || "?"),
      "IP 版本：" + (data.ipVersion || "未提供"),
      "国家代码：" + (data.country || "未提供"),
      "网络类型：" + (data.type || "未提供"),
      "上级网络：" + (data.parentHandle || "未提供"),
      "注册事件："
    ];
    if (Array.isArray(data.events) && data.events.length) {
      for (const event of data.events) lines.push("  · " + (event.action || "事件") + "：" + (event.date || "日期未提供"));
    } else lines.push("  · 注册机构未提供事件记录");
    lines.push("", "完整 RDAP 数据：", JSON.stringify(data, null, 2));
    $("rdapResult").textContent = lines.join("\n");
    recordHistory("RDAP 注册信息", queryIP + " · " + (data.name || data.handle || data.source || "查询成功"));
  } catch (error) {
    $("rdapResult").textContent = "RDAP 查询失败：" + (error.message || "未知错误") + "\n\n请稍后重试；这通常表示注册机构暂时不可达或 Worker 出站请求被拒绝，不代表该 IP 没有注册信息。";
  } finally {
    $("rdapBtn").disabled = false;
  }
}

function isPrivateIP(value) {
  if (!value || typeof value !== "string") return true;
  const ip = value.replace(/^\[|\]$/g, "").toLowerCase();
  if (ip.endsWith(".local")) return true;
  if (ip.includes(".")) {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const a = parts[0], b = parts[1];
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 168 || (b === 0 && (parts[2] === 0 || parts[2] === 2)))) ||
      (a === 198 && ((b === 18 || b === 19) || (b === 51 && parts[2] === 100))) ||
      (a === 203 && b === 0 && parts[2] === 113);
  }
  if (ip.startsWith("::ffff:") && ip.slice(7).includes(".")) return isPrivateIP(ip.slice(7));
  return ip === "::" || ip === "::1" || ip.startsWith("fc") || ip.startsWith("fd") ||
    ip.startsWith("fe80") || ip.startsWith("ff") || ip.startsWith("2001:db8");
}

function isIPAddress(value) {
  if (!value || typeof value !== "string") return false;
  const ip = value.replace(/^\[|\]$/g, "");
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) return ip.split(".").every(part => Number(part) <= 255);
  return ip.includes(":") && /^[0-9a-fA-F:.]+$/.test(ip) && ip.split(":").length >= 3;
}

async function runWebRTC() {
  if (!window.RTCPeerConnection) { setText("webrtc", "浏览器不支持"); return; }
  setText("webrtc", "收集 STUN 候选地址…");
  webrtcCandidates = new Set();
  let pc;
  try {
    pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
    pc.createDataChannel("check");
    const found = webrtcCandidates;
    pc.onicecandidate = event => {
      if (!event.candidate) return;
      const candidate = event.candidate;
      let address = candidate.address || "";
      if (!address) {
        const parts = String(candidate.candidate || "").trim().split(/\s+/);
        address = parts.length > 4 ? parts[4] : "";
      }
      address = String(address).replace(/^\[|\]$/g, "");
      if (isIPAddress(address)) found.add(address);
    };
    await pc.setLocalDescription(await pc.createOffer());
    await new Promise(resolve => setTimeout(resolve, 5000));
    pc.close();
    setText("webrtc", found.size ? [...found].join(", ") : "未取得可用候选地址（不代表无泄漏）");
  } catch {
    if (pc) pc.close();
    setText("webrtc", "浏览器限制或 STUN 不可用");
  }
}

async function checkExternalIP(url, targetId) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 7000);
  try {
    const response = await fetch(url, { cache: "no-store", signal: controller.signal });
    if (!response.ok) throw new Error("HTTP " + response.status);
    const data = await response.json();
    const address = data.ip || data.IP || "";
    if (!isIPAddress(address)) throw new Error("Invalid IP response");
    const slot = targetId === "ipv4" ? "v4" : "v6";
    exitAddresses[slot] = address;
    const expectedV6 = targetId === "ipv6";
    if (address.includes(":") !== expectedV6) throw new Error("Address family mismatch");
    const sameFamilyAsWorker = currentIP && currentIP.includes(":") === address.includes(":");
    const suffix = sameFamilyAsWorker && address !== currentIP ? "（与 Worker 地址不一致，需核查）" : "";
    setText(targetId, address + suffix);
    return address;
  } catch {
    const slot = targetId === "ipv4" ? "v4" : "v6";
    exitAddresses[slot] = null;
    setText(targetId, "不可用 / CORS / 超时");
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function analyzeLeak() {
  const v4 = exitAddresses.v4;
  const v6 = exitAddresses.v6;
  const worker = currentIP;
  const publicCandidates = [...webrtcCandidates].filter(value => !isPrivateIP(value));
  const workerIsV6 = !!(worker && worker.includes(":"));
  const sameFamilyAddress = workerIsV6 ? v6 : v4;
  const sameFamilyDiff = !!(worker && sameFamilyAddress && sameFamilyAddress !== worker);
  const directAddresses = [v4, v6].filter(Boolean);
  const webrtcDiff = publicCandidates.filter(value => value !== worker);

  const stackEl = $("leakStack");
  if (!worker || !sameFamilyAddress) {
    stackEl.textContent = "同地址族数据不足";
    stackEl.className = "muted";
  } else if (sameFamilyDiff) {
    stackEl.textContent = "同地址族不一致 ⚠";
    stackEl.className = "warn";
  } else {
    stackEl.textContent = "同地址族一致 ✓" + ((workerIsV6 ? v4 : v6) ? " · 已检测另一地址族" : "");
    stackEl.className = "good";
  }

  const webrtcEl = $("leakWebrtc");
  if (publicCandidates.length) {
    const directMatch = publicCandidates.some(value => directAddresses.includes(value));
    if (webrtcDiff.length) {
      webrtcEl.textContent = "发现公网候选差异 ⚠";
      webrtcEl.className = "warn";
    } else {
      webrtcEl.textContent = "候选与 Worker 一致";
      webrtcEl.className = "good";
    }
    setText("webrtc", [...publicCandidates].join(", ") + (directMatch ? " · 与直接出口探测结果有匹配" : ""));
  } else {
    webrtcEl.textContent = "无可用公网候选 · 无法确认";
    webrtcEl.className = "muted";
  }

  const verdictEl = $("leakVerdict");
  if (sameFamilyDiff) {
    verdictEl.textContent = "同地址族出口不一致，建议检查 VPN 分流 / 路由";
    verdictEl.className = "warn";
  } else if (webrtcDiff.length) {
    verdictEl.textContent = "WebRTC 观察到不同公网候选，建议进一步核查";
    verdictEl.className = "warn";
  } else if (!worker || !sameFamilyAddress) {
    verdictEl.textContent = "检测数据不足，无法评估";
    verdictEl.className = "muted";
  } else {
    verdictEl.textContent = "本次未观察到同地址族出口差异";
    verdictEl.className = "good";
  }
}

function localBrowserInfo() {
  setText("fingerprint",
    (navigator.platform || "平台未知") + " · " +
    (navigator.language || "语言未知") + " · " +
    screen.width + "×" + screen.height + " · CPU " +
    (navigator.hardwareConcurrency || "未知"));
}

async function browserChecks() {
  $("browserCheckBtn").disabled = true;
  $("leakVerdict").textContent = "评估中…";
  $("leakVerdict").className = "muted";
  try {
    localBrowserInfo();
    await Promise.all([
      runWebRTC(),
      checkExternalIP("https://api4.ipify.org?format=json", "ipv4"),
      checkExternalIP("https://api6.ipify.org?format=json", "ipv6")
    ]);
    analyzeLeak();
    lastBrowserData = {
      ipv4: exitAddresses.v4,
      ipv6: exitAddresses.v6,
      webrtcCandidates: [...webrtcCandidates],
      stack: $("leakStack").textContent,
      webrtc: $("leakWebrtc").textContent,
      verdict: $("leakVerdict").textContent
    };
    recordHistory("浏览器出口检测", $("leakVerdict").textContent);
  } finally {
    $("browserCheckBtn").disabled = false;
  }
}

function getHistory() {
  try {
    const data = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
    return Array.isArray(data) ? data : [];
  } catch { return []; }
}

function renderHistory() {
  const host = $("historyList");
  if (!host) return;
  host.replaceChildren();
  const rows = getHistory();
  if (!rows.length) { host.textContent = "暂无本地记录。"; return; }
  rows.slice(0, 12).forEach(item => {
    const row = document.createElement("div");
    row.className = "kv";
    const name = document.createElement("span");
    const detail = document.createElement("span");
    name.textContent = item.type || "检测";
    detail.textContent = item.time + " · " + item.detail;
    row.append(name, detail);
    host.append(row);
  });
}

function recordHistory(type, detail) {
  try {
    const rows = getHistory();
    rows.unshift({ type, detail: String(detail || "").slice(0, 180), time: new Date().toLocaleString() });
    localStorage.setItem(HISTORY_KEY, JSON.stringify(rows.slice(0, 30)));
    renderHistory();
  } catch { /* 私密浏览或存储空间受限时不影响主功能 */ }
}

function exportSecurityReport() {
  const report = {
    product: "MY IP PANEL",
    version: "2026.12.12-PROMAX3-INTEL-CENTER",
    exportedAt: new Date().toISOString(),
    privacyNotice: "本报告在用户点击后由浏览器本地生成。包含的 IP 地址及网络信息可能属于个人数据，请妥善保管。",
    ipIntelligence: lastCheckData,
    browserChecks: lastBrowserData,
    dnsAnalytics: lastDNSData,
    localHistory: getHistory()
  };
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "my-ip-panel-security-report-" + new Date().toISOString().replace(/[:.]/g, "-") + ".json";
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
  setStatus("安全报告已生成");
}

function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }

async function runDNSCheck() {
  const button = $("dnsCheckBtn");
  const state = $("dnsLeakState");
  button.disabled = true;
  state.textContent = "准备中…";
  state.className = "warn";
  $("dnsStatus").textContent = "正在创建一次性查询";
  $("dnsResult").textContent = "正在生成随机 DNS 查询名称…";
  try {
    const startResponse = await fetch("/api/dns/start", { cache: "no-store" });
    const challenge = await startResponse.json();
    if (!startResponse.ok) throw new Error(challenge.message || "DNS start HTTP " + startResponse.status);
    if (!challenge.configured) {
      state.textContent = "未配置";
      state.className = "muted";
      $("dnsStatus").textContent = "等待配置";
      $("dnsDomain").textContent = "liuvideostar.cc.cd";
      $("dnsResult").textContent = challenge.message || "请先配置 DNS Analytics。";
      return;
    }

    $("dnsDomain").textContent = challenge.domain;
    $("dnsStatus").textContent = "正在触发随机域名查询";
    $("dnsResult").textContent = "浏览器将请求 3 个一次性随机子域名。请求最终可能因域名不存在而失败，这是预期行为；关键是观察 Cloudflare 权威 DNS 是否收到查询。";
    await Promise.all((challenge.probes || []).map(async host => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      try {
        await fetch("https://" + host + "/dns-probe?nonce=" + challenge.nonce, {
          mode: "no-cors", cache: "no-store", signal: controller.signal
        });
      } catch { /* NXDOMAIN / TLS / CORS 失败是触发 DNS 查询后的常见结果 */ }
      finally { clearTimeout(timer); }
    }));

    const query = new URLSearchParams({
      nonce: challenge.nonce,
      issuedAt: String(challenge.issuedAt),
      signature: challenge.signature
    });
    let last = null;
    for (let attempt = 0; attempt < 8; attempt++) {
      $("dnsStatus").textContent = "等待 DNS Analytics 数据（" + (attempt + 1) + "/8）";
      await sleep(attempt === 0 ? 5000 : 7000);
      const response = await fetch("/api/dns/result?" + query.toString(), { cache: "no-store" });
      last = await response.json();
      if (!response.ok && response.status !== 410) throw new Error(last.message || "DNS query HTTP " + response.status);
      if (last.status === "found" || last.status === "unavailable" || last.status === "expired") break;
    }

    lastDNSData = last;
    if (last && last.status === "found") {
      const resolvers = last.resolvers || [];
      state.textContent = "已发现 " + resolvers.length + " 个解析器";
      state.className = "good";
      $("dnsStatus").textContent = "已取得权威 DNS 查询记录";
      $("dnsResolverCount").textContent = String(resolvers.length) + " 个（" + last.queryCount + " 条记录）";
      const lines = resolvers.map(item => (item.ip || "来源 IP 被隐藏 / 不可用") + " · " + item.count + " 条 · " + (item.lastSeen || "时间未知"));
      $("dnsResult").textContent = "检测到递归解析器：\n" + lines.join("\n") + "\n\n" + last.note + (last.sampled ? "\n注意：本次数据存在自适应采样。" : "");
      recordHistory("DNS 解析器检测", resolvers.map(item => item.ip || "REDACTED").join(", ") || "已发现查询记录");
    } else if (last && last.status === "unavailable") {
      state.textContent = "查询不可用";
      state.className = "warn";
      $("dnsStatus").textContent = "需要检查配置";
      $("dnsResult").textContent = last.message || "Cloudflare DNS Analytics 暂不可用。";
    } else {
      state.textContent = "尚未确认";
      state.className = "warn";
      $("dnsStatus").textContent = "等待数据或分析延迟";
      $("dnsResolverCount").textContent = "暂未看到记录";
      $("dnsResult").textContent = (last && last.note ? last.note : "Cloudflare DNS Analytics 暂无本次查询记录。") + "\n\n这不表示没有 DNS 泄漏。可以稍后重新运行检测。";
      recordHistory("DNS 解析器检测", "数据未返回，无法确认");
    }
  } catch (error) {
    state.textContent = "检测失败";
    state.className = "bad";
    $("dnsStatus").textContent = "请求失败";
    $("dnsResult").textContent = "DNS 检测失败：" + error.message;
  } finally {
    button.disabled = false;
  }
}

function drawSpeedChart() {
  const canvas = $("speedChart");
  if (!canvas) return;
  const context = canvas.getContext("2d");
  if (!context) return;
  const width = canvas.width, height = canvas.height;
  context.clearRect(0, 0, width, height);
  context.strokeStyle = "rgba(255,255,255,.12)";
  context.lineWidth = 1;
  for (let i = 1; i <= 3; i++) {
    const y = height * i / 4;
    context.beginPath(); context.moveTo(0, y); context.lineTo(width, y); context.stroke();
  }
  if (!speedSamples.length) return;
  const max = Math.max(1, ...speedSamples);
  if (speedSamples.length === 1) {
    const y = height - 8 - (speedSamples[0] / max) * (height - 16);
    context.beginPath(); context.arc(width / 2, y, 5, 0, Math.PI * 2);
    context.fillStyle = "#72e2ee"; context.fill();
    return;
  }
  context.beginPath();
  speedSamples.forEach((value, index) => {
    const x = index / (speedSamples.length - 1) * width;
    const y = height - 8 - (value / max) * (height - 16);
    if (index === 0) context.moveTo(x, y); else context.lineTo(x, y);
  });
  context.strokeStyle = "#72e2ee";
  context.lineWidth = 3;
  context.stroke();
}

function makeRandomBlob(size) {
  // crypto.getRandomValues 单次最多 65536 bytes，因此分块生成。
  const chunks = [];
  let remaining = size;
  while (remaining > 0) {
    const length = Math.min(65536, remaining);
    const part = new Uint8Array(length);
    crypto.getRandomValues(part);
    chunks.push(part);
    remaining -= length;
  }
  return new Blob(chunks, { type: "application/octet-stream" });
}

async function downloadTest() {
  const total = Number($("downloadSize").value);
  $("downloadTotal").textContent = mb(total);
  $("downloadReceived").textContent = "0 MB";
  $("downloadTime").textContent = "进行中…";
  $("downloadAverage").textContent = "计算中…";
  $("downloadSpeed").innerHTML = "0.00 <span class='speed-unit'>Mbps</span>";
  $("downloadProgress").style.width = "0%";
  $("downloadBtn").disabled = true;
  $("stopBtn").disabled = false;
  activeController = new AbortController();

  const start = performance.now();
  speedSamples = [];
  drawSpeedChart();
  let received = 0, lastBytes = 0, lastTime = start;
  try {
    const response = await fetch("/api/speedtest?size=" + total + "&t=" + Date.now(), {
      cache: "no-store",
      signal: activeController.signal
    });
    if (!response.ok || !response.body) throw new Error("下载接口错误：" + response.status);
    const reader = response.body.getReader();

    while (true) {
      const part = await reader.read();
      if (part.done) break;
      received += part.value.byteLength;
      const now = performance.now();
      const elapsed = (now - start) / 1000;
      const interval = (now - lastTime) / 1000;
      if (interval >= 0.25) {
        const instant = (received - lastBytes) * 8 / interval / 1000000;
        $("downloadSpeed").innerHTML = instant.toFixed(2) + " <span class='speed-unit'>Mbps</span>";
        speedSamples.push(instant);
        if (speedSamples.length > 80) speedSamples.shift();
        drawSpeedChart();
        lastBytes = received;
        lastTime = now;
      }
      $("downloadProgress").style.width = Math.min(100, received / total * 100) + "%";
      $("downloadReceived").textContent = mb(received);
      $("downloadTime").textContent = elapsed.toFixed(2) + " 秒";
    }

    if (received !== total) throw new Error("下载数据不完整：期望 " + total + " bytes，实际 " + received + " bytes");
    const duration = (performance.now() - start) / 1000;
    const average = duration > 0 ? received * 8 / duration / 1000000 : 0;
    $("downloadSpeed").innerHTML = average.toFixed(2) + " <span class='speed-unit'>Mbps</span>";
    speedSamples.push(average);
    if (speedSamples.length > 80) speedSamples.shift();
    drawSpeedChart();
    $("downloadAverage").textContent = average.toFixed(2) + " Mbps";
    $("downloadTime").textContent = duration.toFixed(2) + " 秒";
    $("downloadProgress").style.width = "100%";
    $("downloadReceived").textContent = mb(received);
    recordHistory("下载测速", average.toFixed(2) + " Mbps · " + mb(received));
  } catch (error) {
    $("downloadTime").textContent = error.name === "AbortError" ? "已停止" : "失败：" + error.message;
  } finally {
    $("downloadBtn").disabled = false;
    $("stopBtn").disabled = true;
    activeController = null;
  }
}

async function uploadTest() {
  const size = Number($("uploadSize").value);
  $("uploadTotal").textContent = mb(size);
  $("uploadTime").textContent = "进行中…";
  $("uploadSpeed").innerHTML = "— <span class='speed-unit'>Mbps</span>";
  $("uploadProgress").style.width = "0%";
  $("uploadBtn").disabled = true;
  try {
    const blob = makeRandomBlob(size);
    const start = performance.now();
    const response = await fetch("/api/upload-test", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: blob
    });
    const duration = (performance.now() - start) / 1000;
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "HTTP " + response.status);
    const speed = result.receivedBytes * 8 / duration / 1000000;
    $("uploadSpeed").innerHTML = speed.toFixed(2) + " <span class='speed-unit'>Mbps</span>";
    $("uploadTime").textContent = duration.toFixed(2) + " 秒";
    $("uploadProgress").style.width = "100%";
    speedSamples.push(speed);
    if (speedSamples.length > 80) speedSamples.shift();
    drawSpeedChart();
    recordHistory("上传测速", speed.toFixed(2) + " Mbps · " + mb(result.receivedBytes));
  } catch (error) {
    $("uploadTime").textContent = "失败：" + error.message;
  } finally {
    $("uploadBtn").disabled = false;
  }
}

function showIP2Result(title, payload, state = "success") {
  const target = $("ip2ExtraResult");
  target.replaceChildren();
  const heading = document.createElement("strong");
  heading.textContent = title;
  const status = document.createElement("div");
  status.className = "sub";
  status.textContent = state === "success" ? "查询完成 · 数据由 IP2Location.io 提供" : state === "pending" ? "正在连接服务商…" : "查询未完成";
  const pre = document.createElement("pre");
  pre.style.cssText = "white-space:pre-wrap;overflow-wrap:anywhere;max-height:420px;overflow:auto;margin:10px 0 0;font:12px/1.65 ui-monospace,SFMono-Regular,Consolas,monospace;color:var(--text)";
  pre.textContent = typeof payload === "string" ? payload : JSON.stringify(payload, null, 2);
  target.append(heading, status, pre);
}

async function checkIP2Service() {
  try {
    const response = await fetch("/api/ip2-status", { cache: "no-store" });
    const data = await response.json();
    $("ip2ServiceStatus").textContent = data.configured ? "服务已就绪" : "等待配置 API Key（Worker Secret）";
    $("ip2ServiceStatus").className = data.configured ? "good" : "sub";
    $("ip2GeoStatus").textContent = data.configured ? "已接入" : "未启用";
    $("ip2CurrentIP").textContent = currentIP ? "当前 IP：" + currentIP : "等待 IP 检测…";
  } catch {
    $("ip2ServiceStatus").textContent = "状态暂不可用";
    $("ip2GeoStatus").textContent = "状态未知";
  }
}

async function runIP2Whois() {
  const domain = $("whoisDomain").value.trim().toLowerCase().replace(/\.$/, "");
  const valid = domain.length <= 253 && domain.includes(".") && domain.split(".").every(label => label.length > 0 && label.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label));
  if (!valid) { showIP2Result("域名格式有误", "请输入有效域名，例如 example.com。", "error"); return; }
  $("domainWhoisBtn").disabled = true;
  showIP2Result("WHOIS 查询", "正在安全连接 IP2Location.io…", "pending");
  try {
    const response = await fetch("/api/ip2whois?domain=" + encodeURIComponent(domain), { cache: "no-store" });
    const data = await response.json();
    if (!response.ok || data.success === false || data.configured === false) throw new Error(data.error || "HTTP " + response.status);
    showIP2Result("WHOIS · " + domain, data.data || data);
  } catch (error) {
    showIP2Result("WHOIS 查询未完成", error.message || "请稍后重试。", "error");
  } finally { $("domainWhoisBtn").disabled = false; }
}

async function runIP2HostedDomains() {
  if (!currentIP) { showIP2Result("托管域名查询", "请先完成 IP 检测，再查询当前出口 IP。", "error"); return; }
  const page = Number($("ip2HostedPage").value || 1);
  if (!Number.isSafeInteger(page) || page < 1 || page > 100) { showIP2Result("页码无效", "页码范围为 1–100。", "error"); return; }
  $("hostedDomainsBtn").disabled = true;
  showIP2Result("托管域名查询", "正在查询当前 IP 的托管域名…", "pending");
  try {
    const response = await fetch("/api/ip2-hosted-domains?ip=" + encodeURIComponent(currentIP) + "&page=" + page, { cache: "no-store" });
    const data = await response.json();
    if (!response.ok || data.success === false || data.configured === false) throw new Error(data.error || "HTTP " + response.status);
    showIP2Result("Hosted Domains · " + currentIP + " · 第 " + page + " 页", data.data || data);
  } catch (error) {
    showIP2Result("托管域名查询未完成", error.message || "请稍后重试。", "error");
  } finally { $("hostedDomainsBtn").disabled = false; }
}

async function healthCheck() {
  try {
    const response = await fetch("/api/health", { cache: "no-store" });
    const data = await response.json();
    setText("apiHealth", data.ok ? "正常 · " + data.version : "异常");
  } catch {
    setText("apiHealth", "不可用");
  }
}

$("refreshBtn").addEventListener("click", refreshAll);
$("rdapBtn").addEventListener("click", runRDAP);
$("domainWhoisBtn").addEventListener("click", runIP2Whois);
$("hostedDomainsBtn").addEventListener("click", runIP2HostedDomains);
$("whoisDomain").addEventListener("keydown", event => { if (event.key === "Enter") runIP2Whois(); });
$("browserCheckBtn").addEventListener("click", browserChecks);
$("dnsCheckBtn").addEventListener("click", runDNSCheck);
$("exportReportBtn").addEventListener("click", exportSecurityReport);
$("clearHistoryBtn").addEventListener("click", () => {
  try { localStorage.removeItem(HISTORY_KEY); } catch {}
  renderHistory();
});
$("downloadBtn").addEventListener("click", downloadTest);
$("uploadBtn").addEventListener("click", uploadTest);
$("stopBtn").addEventListener("click", () => {
  if (activeController) activeController.abort();
});
$("themeBtn").addEventListener("click", () => {
  appearance = appearance === "auto" ? "light" : appearance === "light" ? "dark" : "auto";
  localStorage.setItem(THEME_KEY, appearance);
  applyTheme(appearance);
});
$("copyIPBtn").addEventListener("click", async () => {
  if (!currentIP) return;
  try {
    await navigator.clipboard.writeText(currentIP);
    setStatus("IP 已复制");
  } catch {
    setStatus("复制失败");
  }
});
$("downloadSize").addEventListener("change", () => {
  $("downloadTotal").textContent = mb(Number($("downloadSize").value));
});
$("uploadSize").addEventListener("change", () => {
  $("uploadTotal").textContent = mb(Number($("uploadSize").value));
});
window.addEventListener("scroll", () => {
  $("topBtn").style.display = window.scrollY > 350 ? "block" : "none";
});
$("topBtn").addEventListener("click", () => window.scrollTo({ top: 0, behavior: "smooth" }));
$("version").textContent = VERSION;
renderHistory();
drawSpeedChart();
refreshAll();
healthCheck();
checkIP2Service();

// Pointer-following glass refraction: highlight and subtle 3D parallax.
(function initLiquidGlass(){
  const selector='.hero,.section,.metric,.panel,.result-box,.source';
  const finePointer=window.matchMedia&&window.matchMedia('(hover:hover) and (pointer:fine)').matches;
  if(!finePointer)return;
  let raf=0,last=null;
  document.addEventListener('pointermove',event=>{
    last=event;
    if(raf)return;
    raf=requestAnimationFrame(()=>{
      raf=0;const e=last;
      const target=e.target&&e.target.closest?e.target.closest(selector):null;
      document.querySelectorAll(selector+'.lg-active').forEach(el=>{if(el!==target){el.classList.remove('lg-active');el.style.removeProperty('--mx');el.style.removeProperty('--my');el.style.removeProperty('--rx');el.style.removeProperty('--ry')}});
      if(!target)return;
      const r=target.getBoundingClientRect();
      const x=Math.max(0,Math.min(1,(e.clientX-r.left)/r.width));
      const y=Math.max(0,Math.min(1,(e.clientY-r.top)/r.height));
      target.classList.add('lg-active');
      target.style.setProperty('--mx',(x*100).toFixed(1)+'%');
      target.style.setProperty('--my',(y*100).toFixed(1)+'%');
      target.style.setProperty('--rx',((.5-y)*1.35).toFixed(2)+'deg');
      target.style.setProperty('--ry',((x-.5)*1.55).toFixed(2)+'deg');
    });
  },{passive:true});
  document.addEventListener('pointerleave',()=>{
    document.querySelectorAll(selector+'.lg-active').forEach(el=>{el.classList.remove('lg-active');el.style.removeProperty('--rx');el.style.removeProperty('--ry')});
  },{passive:true});
})();

</script>
</body>
</html>`;


export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS });
    }

    if (path === "/favicon.ico") {
      return new Response(null, {
        status: 204,
        headers: { ...CORS, "Cache-Control": "public, max-age=86400" }
      });
    }

    if (path === "/api/health") {
      return json({
        ok: true,
        name: "my-ip-panel",
        version: VERSION,
        timestamp: new Date().toISOString()
      });
    }

    if (path === "/api/check") {
      const ip = request.headers.get("CF-Connecting-IP");
      if (!ip || !isValidIP(ip)) {
        return json({ error: "无法从 Cloudflare 获取有效客户端 IP" }, 400);
      }
      try {
        return json(await lookupIP(ip, request, env));
      } catch (error) {
        return json({
          error: "IP intelligence lookup failed",
          detail: String(error.message || error),
          ip
        }, 502);
      }
    }

    if (path === "/api/rdap") {
      const ip = url.searchParams.get("ip") || request.headers.get("CF-Connecting-IP");
      if (!isValidIP(ip)) return json({ error: "Invalid IP address" }, 400);
      try {
        return json(await lookupRDAP(ip));
      } catch (error) {
        return json({
          error: "RDAP lookup failed",
          detail: String(error.message || error)
        }, 502);
      }
    }

    if (path === "/api/ip2-status") {
      return json({
        configured: !!(env && env.IP2LOCATION_API_KEY),
        provider: "IP2Location.io",
        geoIntelligence: !!(env && env.IP2LOCATION_API_KEY),
        manualQueries: ["domain-whois", "hosted-domains"]
      });
    }

    if (path === "/api/ip2whois") {
      if (request.method !== "GET") return json({ error: "GET required" }, 405);
      if (await dnsRateLimited(request, "ip2whois", 15)) return json({ error: "WHOIS 查询过于频繁，请稍后重试。" }, 429);
      return handleIP2Whois(url, env);
    }

    if (path === "/api/ip2-hosted-domains") {
      if (request.method !== "GET") return json({ error: "GET required" }, 405);
      if (await dnsRateLimited(request, "ip2-hosted-domains", 60)) return json({ error: "托管域名查询过于频繁，请稍后重试。" }, 429);
      return handleIP2HostedDomains(url, env);
    }

    if (path === "/api/ping") {
      return json({ ok: true, timestamp: Date.now() });
    }

    if (path === "/api/dns/start") {
      if (request.method !== "GET" && request.method !== "POST") return json({ error: "GET or POST required" }, 405);
      if (await dnsRateLimited(request, "dns-start", 12)) return json({ error: "DNS 检测启动过于频繁，请稍后重试。" }, 429);
      return handleDNSStart(env);
    }

    if (path === "/api/dns/result") {
      if (request.method !== "GET") return json({ error: "GET required" }, 405);
      if (await dnsRateLimited(request, "dns-result", 4)) return json({ error: "DNS Analytics 查询过于频繁，请稍后重试。" }, 429);
      return handleDNSResult(url, env);
    }

    if (path === "/api/upload-test") {
      return handleUpload(request);
    }

    if (path === "/api/speedtest") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return json({ error: "GET or HEAD required" }, 405);
      }

      const requested = Number(url.searchParams.get("size") || 10485760);
      if (!Number.isSafeInteger(requested) || requested < 1 ||
          requested > MAX_DOWNLOAD_BYTES) {
        return json({
          error: "Invalid size",
          minBytes: 1,
          maxBytes: MAX_DOWNLOAD_BYTES
        }, 400);
      }

      const headers = {
        ...CORS,
        "Content-Type": "application/octet-stream",
        "Content-Length": String(requested),
        "Cache-Control": "no-store, no-cache, must-revalidate",
        "Content-Disposition": "attachment; filename=speedtest.bin",
        "Accept-Ranges": "none",
        "X-Content-Type-Options": "nosniff"
      };

      if (request.method === "HEAD") {
        return new Response(null, { status: 200, headers });
      }

      return new Response(makeDownloadStream(requested), {
        status: 200,
        headers
      });
    }

    if (path === "/") {
      return htmlResponse();
    }

    return json({
      error: "Not found",
      routes: [
        "/",
        "/api/health",
        "/api/check",
        "/api/rdap?ip=",
        "/api/ip2whois?domain=",
        "/api/ip2-hosted-domains?ip=",
        "/api/ping",
        "/api/dns/start",
        "/api/dns/result?nonce=...&issuedAt=...&signature=...",
        "/api/speedtest?size=",
        "/api/upload-test"
      ]
    }, 404);
  }
};
