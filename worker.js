/**
 * my-ip-panel — 完整 Cloudflare Worker
 * Version: 2026.12.06-privacy9-v1
 *
 * 双栈识别：无论开不开魔法（VPN/代理），都能精准识别你的出口 IPv4 / IPv6。
 * 9 项隐私指标：VPN、代理 Proxy、Tor、机房 Hosting、中继 Relay、卫星网络、
 *              WebRTC 泄露、双栈出口一致性、真实 IP 暴露评估。
 * 下载测速：10MB / 25MB / 50MB / 100MB / 500MB / 1GB / 2GB
 * 上传测速：1MB / 5MB / 10MB
 * IP 数据源：Cloudflare request.cf、ipwho.is、ipapi.co、ipapi.is、RDAP
 * 可选 AbuseIPDB：通过 Worker Secret ABUSEIPDB_API_KEY 启用
 *
 * 部署：Workers & Pages → my-ip-panel → Edit code → 全选替换 → Deploy
 */

const VERSION = "2026.12.06-privacy9-v1";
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

function isValidIP(ip) {
  if (!ip || ip.length > 64) return false;

  // IPv4
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) {
    return ip.split(".").every(part => {
      const n = Number(part);
      return n >= 0 && n <= 255;
    });
  }

  // Basic IPv6 syntax validation. URL encoding is still applied before lookup.
  return ip.includes(":") && /^[0-9a-fA-F:.]+$/.test(ip) &&
    ip.split(":").length >= 3;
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

async function lookupIP(ip, request, env) {
  const cf = request.cf || {};

  const tasks = [
    fetchJSON("https://ipwho.is/" + encodeURIComponent(ip), 8000)
      .then(data => {
        if (data && data.success === false) {
          throw new Error(data.message || "Lookup failed");
        }
        return sourceResult("ipwho.is", data);
      })
      .catch(error => sourceResult("ipwho.is", null, error)),

    fetchJSON("https://ipapi.co/" + encodeURIComponent(ip) + "/json/", 8000)
      .then(data => {
        if (data && data.error) {
          throw new Error(data.reason || "Lookup failed");
        }
        return sourceResult("ipapi.co", data);
      })
      .catch(error => sourceResult("ipapi.co", null, error)),

    fetchJSON("https://ipapi.is/json/?ip=" + encodeURIComponent(ip), 8000)
      .then(data => {
        if (data && (data.error || data.success === false)) {
          throw new Error(data.message || data.error || "Lookup failed");
        }
        return sourceResult("ipapi.is", data);
      })
      .catch(error => sourceResult("ipapi.is", null, error))
  ];

  if (env && env.ABUSEIPDB_API_KEY) {
    tasks.push(
      fetchJSON(
        "https://api.abuseipdb.com/api/v2/check?ipAddress=" +
          encodeURIComponent(ip) + "&maxAgeInDays=90",
        8000,
        {
          Key: env.ABUSEIPDB_API_KEY,
          Accept: "application/json"
        }
      )
        .then(data => sourceResult("AbuseIPDB", data))
        .catch(error => sourceResult("AbuseIPDB", null, error))
    );
  }

  const sources = await Promise.all(tasks);
  const who = sources.find(x => x.source === "ipwho.is");
  const api = sources.find(x => x.source === "ipapi.co");
  const ipis = sources.find(x => x.source === "ipapi.is");
  const whoData = who && who.data || {};
  const apiData = api && api.data || {};
  const ipisData = ipis && ipis.data || {};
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

  const location = {
    country: whoData.country || apiData.country_name || cloudflare.country,
    countryCode: whoData.country_code || apiData.country_code || null,
    region: whoData.region || apiData.region || cloudflare.region,
    city: whoData.city || apiData.city || cloudflare.city,
    postal: whoData.postal || apiData.postal || cloudflare.postalCode,
    timezone:
      (whoData.timezone && whoData.timezone.id) ||
      apiData.timezone || cloudflare.timezone,
    latitude: whoData.latitude ?? apiData.latitude ?? cloudflare.latitude,
    longitude: whoData.longitude ?? apiData.longitude ?? cloudflare.longitude
  };

  const network = {
    asn: connection.asn || apiData.asn || cloudflare.asn,
    org: connection.org || apiData.org || cloudflare.asOrganization,
    isp: connection.isp || apiData.org || null,
    domain: connection.domain || null,
    type: connection.type || null
  };

  const privacy = {
    vpn: firstBool([security.vpn, ipisData.is_vpn]),
    proxy: firstBool([security.proxy, ipisData.is_proxy]),
    tor: firstBool([security.tor, ipisData.is_tor]),
    hosting: firstBool([security.hosting, ipisData.is_datacenter]),
    relay: firstBool([ipisData.is_relay, ipisData.is_tor_relay]),
    satellite: firstBool([ipisData.is_satellite, ipisData.satellite]),
    abuseConfidenceScore: null,
    reports: null
  };

  const abuse = sources.find(x => x.source === "AbuseIPDB");
  if (abuse && abuse.data && abuse.data.data) {
    privacy.abuseConfidenceScore =
      abuse.data.data.abuseConfidenceScore ?? null;
    privacy.reports = abuse.data.data.totalReports ?? null;
  }

  const signals = [
    privacy.vpn, privacy.proxy, privacy.tor,
    privacy.hosting, privacy.relay, privacy.satellite
  ];
  const positiveSignals = signals.filter(value => value === true).length;
  const unknownSignals = signals.filter(value => value === null).length;
  let riskScore = positiveSignals * 17;

  if (typeof privacy.abuseConfidenceScore === "number") {
    riskScore = Math.max(
      riskScore,
      Math.round(privacy.abuseConfidenceScore * 0.7)
    );
  }
  riskScore = Math.min(100, riskScore);

  const sourceLocations = [
    whoData.city && whoData.country
      ? whoData.city + ", " + whoData.country : null,
    apiData.city && apiData.country_name
      ? apiData.city + ", " + apiData.country_name : null,
    cloudflare.city && cloudflare.country
      ? cloudflare.city + ", " + cloudflare.country : null
  ].filter(Boolean);

  const distinctLocations = [...new Set(sourceLocations)];

  return {
    version: VERSION,
    timestamp: new Date().toISOString(),
    ip,
    ipFamily: ip.includes(":") ? "IPv6" : "IPv4",
    cloudflare,
    location,
    network,
    privacy,
    risk: {
      score: riskScore,
      label: riskScore >= 60 ? "较高" : riskScore >= 25 ? "中等" : "较低",
      positiveSignals,
      unknownSignals,
      note: "启发式参考评分，不代表身份确认或安全结论；未知项目不按 false 处理。"
    },
    dataQuality: {
      locationConflict: distinctLocations.length > 1,
      sourceLocations: distinctLocations,
      note: distinctLocations.length > 1
        ? "不同数据源返回的地理位置存在差异，请分别参考来源数据。"
        : "未发现明显地理位置冲突，但数据库仍可能存在误差。"
    },
    sources
  };
}

async function lookupRDAP(ip) {
  const data = await fetchJSON(
    "https://rdap.org/ip/" + encodeURIComponent(ip),
    10000
  );

  return {
    handle: data.handle || null,
    name: data.name || null,
    type: data.type || null,
    country: data.country || null,
    startAddress: data.startAddress || null,
    endAddress: data.endAddress || null,
    ipVersion: data.ipVersion || null,
    parentHandle: data.parentHandle || null,
    entities: (data.entities || []).map(entity => ({
      handle: entity.handle || null,
      roles: entity.roles || []
    })),
    events: (data.events || []).map(event => ({
      action: event.eventAction || null,
      date: event.eventDate || null
    })),
    links: (data.links || []).slice(0, 8).map(link => ({
      rel: link.rel || null,
      href: link.href || null
    }))
  };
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
      controller.enqueue(chunk.slice(0, length));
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
<meta name="theme-color" content="#101426">
<title>My IP Panel · 网络与隐私检测</title>
<style>
:root{color-scheme:dark;--bg:#080d1c;--glass:rgba(255,255,255,.075);--line:rgba(255,255,255,.14);--text:#f3f6ff;--muted:#9ca9c4;--cyan:#72e2ee;--green:#69e5b1;--red:#ff7c91;--yellow:#ffd47d}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;min-height:100vh;color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;background:radial-gradient(ellipse at 15% 5%,rgba(69,105,205,.27),transparent 36%),radial-gradient(ellipse at 90% 15%,rgba(143,87,220,.22),transparent 34%),radial-gradient(ellipse at 55% 90%,rgba(40,170,190,.13),transparent 40%),var(--bg);background-attachment:fixed}
button,select{font:inherit}button{color:white;border:1px solid rgba(255,255,255,.16);background:linear-gradient(135deg,rgba(104,151,255,.28),rgba(143,112,255,.22));border-radius:13px;padding:11px 16px;cursor:pointer;transition:.2s}button:hover{transform:translateY(-1px)}button:disabled{opacity:.45;cursor:not-allowed;transform:none}select{color:white;background:rgba(18,27,50,.95);border:1px solid var(--line);border-radius:12px;padding:10px 12px}option{background:#111a30}

.shell{width:min(1180px,calc(100% - 30px));margin:auto;padding:28px 0 70px}header{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:22px}.brand{display:flex;align-items:center;gap:12px}.logo{width:43px;height:43px;border-radius:15px;display:grid;place-items:center;font-size:21px;background:linear-gradient(135deg,#74b5ff,#a78bfa);box-shadow:0 8px 28px rgba(95,130,255,.3)}.brand h1{font-size:19px;margin:0}.brand p{color:var(--muted);font-size:11px;margin:4px 0 0}.status-pill{border:1px solid var(--line);background:var(--glass);padding:8px 12px;border-radius:999px;color:var(--green);font-size:12px;backdrop-filter:blur(20px)}
.hero{position:relative;overflow:hidden;border:1px solid var(--line);border-radius:28px;padding:28px;background:linear-gradient(130deg,rgba(96,139,235,.19),rgba(166,125,230,.12),rgba(255,255,255,.045));box-shadow:0 22px 70px rgba(0,0,0,.22),inset 0 1px rgba(255,255,255,.13);backdrop-filter:blur(24px)}.hero:after{content:"";position:absolute;width:260px;height:260px;border-radius:50%;right:-90px;top:-150px;background:rgba(111,164,255,.2);filter:blur(35px)}.eyebrow{color:var(--cyan);font-size:12px;letter-spacing:2px}.hero h2{font-size:clamp(25px,5vw,42px);margin:12px 0 9px}.hero p{color:var(--muted);margin:0;line-height:1.7;max-width:700px}.hero-actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:22px}.primary{background:linear-gradient(120deg,#477fe9,#8b71df);border:0}
.nav{display:grid;grid-template-columns:repeat(5,1fr);gap:9px;margin:18px 0 22px}.nav a{text-decoration:none;color:var(--muted);text-align:center;border:1px solid var(--line);background:var(--glass);border-radius:15px;padding:13px 5px;font-size:12px;backdrop-filter:blur(18px)}.nav a:hover{color:white;background:rgba(255,255,255,.11)}.nav b{display:block;color:var(--cyan);font-size:11px;margin-bottom:5px}
.section{margin-top:18px;padding:23px;border:1px solid var(--line);border-radius:23px;background:linear-gradient(145deg,rgba(255,255,255,.085),rgba(255,255,255,.035));box-shadow:0 15px 45px rgba(0,0,0,.16),inset 0 1px rgba(255,255,255,.09);backdrop-filter:blur(22px);scroll-margin-top:18px}.section-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}.section-head h3{margin:0;font-size:19px}.section-head small{color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}.metric{min-width:0;padding:15px;border:1px solid rgba(255,255,255,.1);border-radius:16px;background:rgba(4,10,25,.24)}.metric label{display:block;color:var(--muted);font-size:11px;margin-bottom:9px}.metric strong{display:block;font-size:16px;overflow-wrap:anywhere}.metric .sub{color:var(--muted);font-size:11px;margin-top:6px}.big-ip{font-size:clamp(24px,5vw,38px)!important;color:#fff}.two{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.panel{border:1px solid rgba(255,255,255,.1);background:rgba(4,10,25,.24);border-radius:16px;padding:16px;min-width:0}.panel h4{margin:0 0 13px;font-size:14px}.kv{display:flex;justify-content:space-between;gap:12px;padding:9px 0;border-bottom:1px solid rgba(255,255,255,.07);font-size:12px}.kv:last-child{border-bottom:0}.kv span:first-child{color:var(--muted)}.kv span:last-child{text-align:right;overflow-wrap:anywhere}.good{color:var(--green)!important}.warn{color:var(--yellow)!important}.bad{color:var(--red)!important}.muted{color:var(--muted)!important}.note{color:var(--muted);font-size:11px;line-height:1.7;margin-top:12px}.actions{display:flex;gap:9px;flex-wrap:wrap;margin:13px 0}.result-box{padding:13px;border:1px solid var(--line);border-radius:13px;background:rgba(0,0,0,.15);font-size:12px;line-height:1.7;overflow-wrap:anywhere;white-space:pre-wrap;max-height:280px;overflow:auto}.progress{height:9px;border-radius:20px;background:rgba(255,255,255,.1);overflow:hidden;margin:13px 0}.progress span{display:block;height:100%;width:0%;background:linear-gradient(90deg,#66b5ff,#a98aff,#72e2ee);border-radius:20px;transition:width .12s}.speed-number{font-size:clamp(26px,6vw,42px);font-weight:700}.speed-unit{color:var(--muted);font-size:13px}.source{padding:12px;border:1px solid rgba(255,255,255,.1);background:rgba(0,0,0,.13);border-radius:13px;margin-top:9px}.source strong{font-size:12px}.source p{color:var(--muted);font-size:11px;overflow-wrap:anywhere}footer{color:var(--muted);text-align:center;font-size:11px;padding:25px 0}#topBtn{position:fixed;right:18px;bottom:20px;width:46px;height:46px;border-radius:50%;display:none;z-index:20;font-size:19px;background:rgba(105,145,235,.55);backdrop-filter:blur(15px);box-shadow:0 8px 25px rgba(0,0,0,.3)}
@media(max-width:760px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.nav{gap:5px}.nav a{font-size:10px;padding:10px 2px}.hero,.section{padding:18px;border-radius:20px}}
@media(max-width:460px){.two{grid-template-columns:1fr}.brand h1{font-size:16px}.status-pill{font-size:10px;padding:7px 9px}}
</style>
</head>
<body>
<div class="shell">
<header><div class="brand"><div class="logo">⌁</div><div><h1>MY IP PANEL</h1><p>NETWORK · PRIVACY · PERFORMANCE</p></div></div><div class="status-pill" id="status">● 系统就绪</div></header>
<section class="hero"><div class="eyebrow">NETWORK INTELLIGENCE CENTER</div><h2>你的网络，一目了然。</h2><p>无论开不开魔法（VPN / 代理），都能精准识别你的 IPv4 / IPv6 出口，并罗列 9 项隐私指标（VPN、代理、Tor、机房、中继、卫星网络、WebRTC 泄露、双栈一致性、真实 IP 暴露评估），一眼就能看出有没有泄露真实 IP。</p><div class="hero-actions"><button class="primary" id="refreshBtn">立即检测</button><button id="copyIPBtn">复制当前 IP</button></div></section>
<nav class="nav"><a href="#overview"><b>01</b>IP 概览</a><a href="#network"><b>02</b>地理与网络</a><a href="#privacy"><b>03</b>隐私安全</a><a href="#cloudflare"><b>04</b>Cloudflare</a><a href="#speed"><b>05</b>网络测速</a></nav>

<section class="section" id="overview">
<div class="section-head"><h3>01 / IP 概览</h3><small>IP Overview</small></div>
<div class="grid">
<div class="metric" style="grid-column:span 2"><label>当前公网 IP（Cloudflare 看到的客户端 IP）</label><strong class="big-ip" id="ip">检测中…</strong><div class="sub" id="ipVersion">等待检测</div></div>
<div class="metric"><label>国家 / 地区</label><strong id="country">—</strong></div><div class="metric"><label>城市</label><strong id="city">—</strong></div><div class="metric"><label>ASN</label><strong id="asn">—</strong></div><div class="metric"><label>网络组织</label><strong id="org">—</strong></div><div class="metric"><label>隐私风险评分</label><strong id="risk">—</strong><div class="sub">启发式参考</div></div><div class="metric"><label>检测时间</label><strong id="updated">—</strong></div>
</div>
<div class="actions"><button id="rdapBtn">查询 IP 注册信息（RDAP）</button></div><div class="result-box" id="rdapResult">RDAP 信息尚未查询。</div>
</section>

<section class="section" id="network">
<div class="section-head"><h3>02 / 地理与网络</h3><small>Geo & ISP Intelligence</small></div>
<div class="two">
<div class="panel"><h4>地理位置</h4><div class="kv"><span>国家</span><span id="geoCountry">—</span></div><div class="kv"><span>地区 / 省份</span><span id="geoRegion">—</span></div><div class="kv"><span>城市</span><span id="geoCity">—</span></div><div class="kv"><span>邮政编码</span><span id="geoPostal">—</span></div><div class="kv"><span>时区</span><span id="geoTimezone">—</span></div><div class="kv"><span>经纬度</span><span id="geoCoordinates">—</span></div></div>
<div class="panel"><h4>网络归属</h4><div class="kv"><span>ASN</span><span id="netAsn">—</span></div><div class="kv"><span>组织</span><span id="netOrg">—</span></div><div class="kv"><span>ISP</span><span id="netIsp">—</span></div><div class="kv"><span>域名</span><span id="netDomain">—</span></div><div class="kv"><span>连接类型</span><span id="netType">—</span></div></div>
</div>
<div class="panel" style="margin-top:12px"><h4>数据来源与一致性</h4><div id="sourceStatus">等待检测…</div><p class="note" id="conflictNote">不同数据库可能使用不同的 IP 归属信息，地理位置仅供参考。</p></div>
</section>

<section class="section" id="privacy">
<div class="section-head"><h3>03 / 隐私安全 · 9 项指标</h3><small>Privacy & Leak Checks</small></div>
<div class="grid">
<div class="metric"><label>1 · VPN 信号</label><strong id="vpn">未知</strong></div>
<div class="metric"><label>2 · 代理 Proxy</label><strong id="proxy">未知</strong></div>
<div class="metric"><label>3 · Tor 信号</label><strong id="tor">未知</strong></div>
<div class="metric"><label>4 · 机房 Hosting</label><strong id="hosting">未知</strong></div>
<div class="metric"><label>5 · 中继 Relay</label><strong id="relay">未知</strong></div>
<div class="metric"><label>6 · 卫星网络</label><strong id="satellite">未知</strong></div>
<div class="metric"><label>7 · WebRTC 泄露</label><strong id="leakWebrtc">未检测</strong></div>
<div class="metric"><label>8 · 双栈出口一致性</label><strong id="leakStack">未检测</strong></div>
<div class="metric"><label>9 · 真实 IP 暴露评估</label><strong id="leakVerdict">未检测</strong><div class="sub">综合启发式判断</div></div>
</div>

<div class="two" style="margin-top:12px">
<div class="panel"><h4>浏览器本地检测（IPv4 / IPv6 双栈出口）</h4><div class="kv"><span>IPv4 出口地址</span><span id="ipv4">未检测</span></div><div class="kv"><span>IPv6 出口地址</span><span id="ipv6">未检测</span></div><div class="kv"><span>WebRTC 候选地址</span><span id="webrtc">未检测</span></div><div class="kv"><span>浏览器环境</span><span id="fingerprint">未检测</span></div><div class="actions"><button id="browserCheckBtn">运行浏览器检测</button></div></div>
<div class="panel"><h4>隐私风险说明</h4><p class="note">VPN、代理、Tor、机房、中继、卫星网络来自 IP 数据库判断，不是对设备或个人身份的确认。</p><p class="note">无论开不开魔法，第 7-9 项都会通过浏览器直接探测真实出口：强制分别访问 IPv4-only 与 IPv6-only 接口，并与 Worker 看到的 IP 比对，不一致即提示可能泄露。</p><p class="note">WebRTC 检测只在当前浏览器本地处理候选地址，不会上传候选地址到本 Worker。</p><p class="note">纯网页无法直接读取系统 DNS 解析器，因此不能据此声称“没有 DNS 泄漏”。严格 DNS 检测需要自有权威域名和查询日志。</p><p class="note">浏览器环境信息仅作基础展示，不是唯一设备指纹。</p></div>
</div>
<div class="panel" style="margin-top:12px"><h4>AbuseIPDB 声誉数据</h4><div class="kv"><span>滥用置信度</span><span id="abuseScore">未配置或不可用</span></div><div class="kv"><span>举报数量</span><span id="abuseReports">未配置或不可用</span></div><p class="note">如需启用，请在 Worker Settings → Variables and Secrets 中添加 Secret：ABUSEIPDB_API_KEY。</p></div>
</section>

<section class="section" id="cloudflare">
<div class="section-head"><h3>04 / Cloudflare 连接</h3><small>Edge Connection</small></div>
<div class="grid"><div class="metric"><label>边缘节点</label><strong id="colo">—</strong></div><div class="metric"><label>HTTP 协议</label><strong id="http">—</strong></div><div class="metric"><label>TLS 版本</label><strong id="tls">—</strong></div><div class="metric"><label>客户端 RTT</label><strong id="rtt">—</strong></div><div class="metric"><label>Cloudflare ASN</label><strong id="cfAsn">—</strong></div><div class="metric"><label>Cloudflare 网络组织</label><strong id="cfOrg">—</strong></div><div class="metric"><label>TLS Cipher</label><strong id="cipher">—</strong></div><div class="metric"><label>请求优先级</label><strong id="priority">—</strong></div></div>
<p class="note">字段由 Cloudflare 请求上下文提供。不同浏览器、协议和网络环境下，部分字段可能为空。</p>
</section>

<section class="section" id="speed">
<div class="section-head"><h3>05 / 网络测速</h3><small>Streaming Speed Test</small></div>
<div class="panel"><h4>下载测速</h4><div class="actions"><select id="downloadSize"><option value="10485760">10 MB</option><option value="26214400">25 MB</option><option value="52428800">50 MB</option><option value="104857600">100 MB</option><option value="524288000">500 MB</option><option value="1073741824">1 GB</option><option value="2147483648">2 GB</option></select><button class="primary" id="downloadBtn">开始下载测速</button><button id="stopBtn" disabled>停止</button></div><div class="speed-number" id="downloadSpeed">— <span class="speed-unit">Mbps</span></div><div class="progress"><span id="downloadProgress"></span></div><div class="kv"><span>已接收</span><span id="downloadReceived">0 MB</span></div><div class="kv"><span>测试总量</span><span id="downloadTotal">10 MB</span></div><div class="kv"><span>耗时</span><span id="downloadTime">—</span></div><div class="kv"><span>平均速度</span><span id="downloadAverage">—</span></div><p class="note">大文件测试会持续传输所选数据量。2GB 测试会消耗约 2GB 流量，请确认套餐流量充足。浏览器逐块读取并丢弃数据，不保存完整文件。</p></div>
<div class="panel" style="margin-top:12px"><h4>上传测速</h4><div class="actions"><select id="uploadSize"><option value="1048576">1 MB</option><option value="5242880">5 MB</option><option value="10485760" selected>10 MB</option></select><button id="uploadBtn">开始上传测速</button></div><div class="speed-number" id="uploadSpeed">— <span class="speed-unit">Mbps</span></div><div class="progress"><span id="uploadProgress"></span></div><div class="kv"><span>上传大小</span><span id="uploadTotal">10 MB</span></div><div class="kv"><span>耗时</span><span id="uploadTime">—</span></div><p class="note">上传测速最大 10MB。500MB、1GB、2GB 档位用于下载测试；上传请求受 Cloudflare 平台请求体大小限制。</p></div>
<div class="panel" style="margin-top:12px"><h4>服务器连通性</h4><div class="kv"><span>Worker API</span><span id="apiHealth">检测中…</span></div><div class="kv"><span>测试节点</span><span>当前 Cloudflare Worker 边缘节点</span></div></div>
</section>
<footer>MY IP PANEL · <span id="version"></span><br>IP 情报与风险判断仅供参考。测速结果受浏览器、运营商、路由和节点负载影响。</footer>
</div>
<button id="topBtn" title="回到顶部">↑</button>

<script>
const $ = id => document.getElementById(id);
let currentIP = "";
let activeController = null;
const exitAddresses = { v4: null, v6: null };
let webrtcCandidates = new Set();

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
    currentIP = data.ip || "";

    setText("ip", data.ip);
    const family = data.ipFamily || (data.ip && data.ip.includes(":") ? "IPv6" : "IPv4");
    setText("ipVersion", family + " 地址（Worker 侧识别 · 浏览器出口见 03 区）");
    setText("country", data.location.country);
    setText("city", data.location.city);
    setText("asn", data.network.asn);
    setText("org", data.network.org);
    setText("risk", data.risk.score + " / 100 · " + data.risk.label);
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
    $("conflictNote").textContent = data.dataQuality.note +
      " 来源位置：" + (data.dataQuality.sourceLocations.join("；") || "暂无");
    setStatus("检测完成");
  } catch (error) {
    setStatus("检测失败");
    $("ip").textContent = "检测失败：" + error.message;
  } finally {
    $("refreshBtn").disabled = false;
  }
}

async function runRDAP() {
  if (!currentIP) return;
  $("rdapResult").textContent = "正在查询 RDAP…";
  try {
    const response = await fetch("/api/rdap?ip=" + encodeURIComponent(currentIP), { cache: "no-store" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "RDAP query failed");
    $("rdapResult").textContent = JSON.stringify(data, null, 2);
  } catch (error) {
    $("rdapResult").textContent = "RDAP 查询失败：" + error.message;
  }
}

function isPrivateIP(value) {
  if (!value || value === "0.0.0.0") return true;
  if (/^(?:10\.|127\.|169\.254\.|192\.168\.)/.test(value)) return true;
  if (/^172\.(?:1[6-9]|2\d|3[01])\./.test(value)) return true;
  if (/^(?:fc|fd)/i.test(value)) return true;
  if (/^fe80/i.test(value)) return true;
  if (value === "::1") return true;
  return false;
}

async function runWebRTC() {
  if (!window.RTCPeerConnection) { setText("webrtc", "浏览器不支持"); return; }
  setText("webrtc", "检测中…");
  webrtcCandidates = new Set();
  let pc;
  try {
    pc = new RTCPeerConnection({ iceServers: [] });
    pc.createDataChannel("check");
    const found = webrtcCandidates;
    pc.onicecandidate = event => {
      if (!event.candidate) return;
      const candidate = event.candidate.candidate || "";
      const matches = candidate.match(/(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,}/g);
      if (matches) matches.forEach(value => found.add(value));
    };
    await pc.setLocalDescription(await pc.createOffer());
    await new Promise(resolve => setTimeout(resolve, 3500));
    pc.close();
    setText("webrtc", found.size ? [...found].join(", ") : "未发现候选地址");
  } catch {
    if (pc) pc.close();
    setText("webrtc", "浏览器限制或检测失败");
  }
}

async function checkExternalIP(url, targetId) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const response = await fetch(url, { cache: "no-store", signal: controller.signal });
    if (!response.ok) throw new Error("HTTP " + response.status);
    const data = await response.json();
    const address = data.ip || data.IP || "未知";
    const slot = targetId === "ipv4" ? "v4" : "v6";
    exitAddresses[slot] = address;
    const workerIsV6 = !!(currentIP && currentIP.includes(":"));
    const addressIsV6 = address.includes(":");
    const sameFamily = workerIsV6 === addressIsV6;
    const suffix = currentIP && sameFamily && address !== currentIP
      ? "（与 Worker IP 不同 ⚠）"
      : "";
    setText(targetId, address + suffix);
    return address;
  } catch {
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
  const sameFamilyDiff = [];
  if (worker && v4 && !worker.includes(":") && v4 !== worker) {
    sameFamilyDiff.push("IPv4 出口 " + v4);
  }
  if (worker && v6 && worker.includes(":") && v6 !== worker) {
    sameFamilyDiff.push("IPv6 出口 " + v6);
  }
  const webrtcDiff = publicCandidates.filter(value => value !== worker);

  const stackEl = $("leakStack");
  if (worker && (v4 || v6)) {
    if (sameFamilyDiff.length) {
      stackEl.textContent = "不一致 ⚠";
      stackEl.className = "bad";
    } else {
      stackEl.textContent = "一致 ✓";
      stackEl.className = "good";
    }
  } else {
    stackEl.textContent = "数据不足";
    stackEl.className = "muted";
  }

  const webrtcEl = $("leakWebrtc");
  if (publicCandidates.length) {
    if (webrtcDiff.length) {
      webrtcEl.textContent = "发现异常地址 ⚠";
      webrtcEl.className = "bad";
    } else {
      webrtcEl.textContent = "未发现泄露 ✓";
      webrtcEl.className = "good";
    }
  } else if (webrtcCandidates.size) {
    webrtcEl.textContent = "仅内网地址 ✓";
    webrtcEl.className = "good";
  } else {
    webrtcEl.textContent = "无候选地址 ✓";
    webrtcEl.className = "good";
  }

  const verdictEl = $("leakVerdict");
  if (webrtcDiff.length) {
    verdictEl.textContent = "WebRTC 暴露非出口公网地址，疑似泄露真实 IP";
    verdictEl.className = "bad";
  } else if (sameFamilyDiff.length) {
    verdictEl.textContent = "出口地址不一致，疑似代理绕过或真实 IP 泄露";
    verdictEl.className = "warn";
  } else if (!v4 && !v6) {
    verdictEl.textContent = "浏览器出口数据不足，无法评估";
    verdictEl.className = "muted";
  } else {
    verdictEl.textContent = "未发现真实 IP 泄露迹象";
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
  } finally {
    $("browserCheckBtn").disabled = false;
  }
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
        lastBytes = received;
        lastTime = now;
      }
      $("downloadProgress").style.width = Math.min(100, received / total * 100) + "%";
      $("downloadReceived").textContent = mb(received);
      $("downloadTime").textContent = elapsed.toFixed(2) + " 秒";
    }

    const duration = (performance.now() - start) / 1000;
    const average = duration > 0 ? received * 8 / duration / 1000000 : 0;
    $("downloadSpeed").innerHTML = average.toFixed(2) + " <span class='speed-unit'>Mbps</span>";
    $("downloadAverage").textContent = average.toFixed(2) + " Mbps";
    $("downloadTime").textContent = duration.toFixed(2) + " 秒";
    $("downloadProgress").style.width = "100%";
    $("downloadReceived").textContent = mb(received);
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
  } catch (error) {
    $("uploadTime").textContent = "失败：" + error.message;
  } finally {
    $("uploadBtn").disabled = false;
  }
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
$("browserCheckBtn").addEventListener("click", browserChecks);
$("downloadBtn").addEventListener("click", downloadTest);
$("uploadBtn").addEventListener("click", uploadTest);
$("stopBtn").addEventListener("click", () => {
  if (activeController) activeController.abort();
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
$("version").textContent = "2026.12.06-privacy9-v1";
refreshAll();
healthCheck();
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

    if (path === "/api/ping") {
      return json({ ok: true, timestamp: Date.now() });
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
        "/api/ping",
        "/api/speedtest?size=",
        "/api/upload-test"
      ]
    }, 404);
  }
};

