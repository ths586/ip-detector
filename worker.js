export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // ==========================================
    // 核心 API：多源聚合与防崩处理
    // ==========================================
    if (url.pathname === '/api/check') {
      try {
        let ip = url.searchParams.get('ip');
        if (!ip) ip = request.headers.get('cf-connecting-ip') || '8.8.8.8';

        // 1. CF 原生数据作为终极兜底（哪怕接口全挂，也不会白屏）
        let cf = request.cf || {};
        let resData = {
          ip: ip, 
          ipType: ip.includes(':') ? 'IPv6' : 'IPv4',
          country: cf.country || '未知', 
          countryCode: cf.country || '未知',
          region: cf.region || '未知', 
          city: cf.city || '未知',
          postal: cf.postalCode || '未知', 
          timezone: cf.timezone || '未知',
          lat: cf.latitude || '未知', 
          lon: cf.longitude || '未知',
          org: 'Cloudflare Edge', 
          isp: '未知', 
          asn: cf.asn ? 'AS'+cf.asn : '未知', 
          asnOwner: '未知',
          risk: 0,
          privacy: { 
            vpn: false, proxy: false, tor: false, hosting: false, 
            mobile: false, relay: false, anonymous: false, anycast: false, satellite: false 
          }
        };

        // 2. 定义带超时的 fetch，防止第三方接口卡死
        const fetchWithTimeout = (u, ms) => {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), ms);
          return fetch(u, { signal: controller.signal, headers: { 'User-Agent': 'Mozilla/5.0' } })
            .finally(() => clearTimeout(timer));
        };

        // 3. 并发请求两个免费全量接口
        const p1 = fetchWithTimeout('https://ipwho.is/' + ip, 2500).then(r => r.json()).catch(() => null);
        const p2 = fetchWithTimeout('http://ip-api.com/json/' + ip + '?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,mobile,proxy,hosting,query', 2500).then(r => r.json()).catch(() => null);

        const [resWhois, resApi] = await Promise.all([p1, p2]);

        // 4. 数据合并（优先 ipwho.is，ip-api.com 补全）
        if (resWhois && resWhois.success) {
          resData.country = resWhois.country || resData.country;
          resData.countryCode = resWhois.country_code || resData.countryCode;
          resData.region = resWhois.region || resData.region;
          resData.city = resWhois.city || resData.city;
          resData.postal = resWhois.postal || resData.postal;
          resData.timezone = resWhois.timezone?.id || resData.timezone;
          resData.lat = resWhois.latitude || resData.lat;
          resData.lon = resWhois.longitude || resData.lon;
          resData.org = resWhois.connection?.org || resData.org;
          resData.isp = resWhois.connection?.isp || resData.isp;
          resData.asn = resWhois.connection?.asn ? 'AS'+resWhois.connection.asn : resData.asn;
          
          let typeStr = resWhois.type || resWhois.connection?.type || '';
          if (typeStr) resData.ipType += ' (' + typeStr + ')';

          resData.privacy.vpn = resWhois.security?.vpn || false;
          resData.privacy.proxy = resWhois.security?.proxy || false;
          resData.privacy.tor = resWhois.security?.tor || false;
          resData.privacy.hosting = resWhois.security?.hosting || false;
          resData.privacy.mobile = resWhois.connection?.mobile || false;
          resData.privacy.relay = resWhois.security?.relay || false;
          resData.privacy.anonymous = resWhois.security?.anonymous || false;
          resData.privacy.anycast = resWhois.security?.anycast || false;
          resData.privacy.satellite = resWhois.security?.satellite || false;
        }

        if (resApi && resApi.status === 'success') {
          if(resApi.zip) resData.postal = resApi.zip;
          if(resApi.asname) resData.asnOwner = resApi.asname;
          if(resApi.regionName) resData.region = resApi.regionName;
          if(!resData.privacy.vpn && resApi.proxy) resData.privacy.vpn = true;
          if(!resData.privacy.proxy && resApi.proxy) resData.privacy.proxy = true;
          if(!resData.privacy.hosting && resApi.hosting) resData.privacy.hosting = true;
          if(!resData.privacy.mobile && resApi.mobile) resData.privacy.mobile = true;
        }

        // 5. 风险计算
        if (resData.privacy.vpn) resData.risk += 25;
        if (resData.privacy.proxy) resData.risk += 20;
        if (resData.privacy.tor) resData.risk += 30;
        if (resData.privacy.hosting) resData.risk += 15;
        if (resData.privacy.anonymous) resData.risk += 10;
        if (resData.risk > 100) resData.risk = 100;

        return new Response(JSON.stringify(resData), { 
          headers: { 'Content-Type': 'application/json; charset=utf-8' } 
        });

      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), { status: 500 });
      }
    }

    // ==========================================
    // 测速 API 代理
    // ==========================================
    if (url.pathname === '/api/speedtest') {
      let size = parseInt(url.searchParams.get('size'), 10) || 52428800;
      if (size > 2147483648) size = 2147483648;
      try {
        const res = await fetch('https://speed.cloudflare.com/__down?bytes=' + size);
        return new Response(res.body, { 
          headers: { 'Content-Type': 'application/octet-stream', 'Content-Length': String(size) } 
        });
      } catch (e) {
        return new Response('Error', { status: 500 });
      }
    }

    // 返回前端页面
    return new Response(HTML_TEMPLATE, { 
      headers: { 'Content-Type': 'text/html; charset=utf-8' } 
    });
  }
};

// ==========================================
// 前端界面（HTML + CSS + JS）
// ==========================================
const HTML_TEMPLATE = [
'<!DOCTYPE html>',
'<html lang="zh-CN">',
'<head>',
'<meta charset="UTF-8">',
'<meta name="viewport" content="width=device-width,initial-scale=1.0,maximum-scale=1.0,user-scalable=no">',
'<title>IP 检测</title>',
'<style>',
'* { margin:0; padding:0; box-sizing:border-box; -webkit-tap-highlight-color:transparent; }',
'body { background:#050810; color:#e2e8f0; font-family:-apple-system,sans-serif; overflow-x:hidden; height:100vh; display:flex; flex-direction:column; }',
'.orb { position:fixed; border-radius:50%; filter:blur(100px); mix-blend-mode:screen; pointer-events:none; z-index:0; opacity:0.6; }',
'.orb-1 { width:400px; height:400px; background:#1d4ed8; top:-100px; left:-100px; animation:f1 20s infinite alternate; }',
'.orb-2 { width:350px; height:350px; background:#7e22ce; bottom:-100px; right:-50px; animation:f2 25s infinite alternate; }',
'@keyframes f1 { to { transform:translate(80px, 80px) scale(1.1); } }',
'@keyframes f2 { to { transform:translate(-60px, -60px) scale(1.2); } }',
'.glass { background:rgba(255,255,255,0.02); backdrop-filter:blur(20px) saturate(180%); -webkit-backdrop-filter:blur(20px) saturate(180%); border-radius:16px; box-shadow:0 8px 32px 0 rgba(0,0,0,0.4); margin-bottom:16px; border:1px solid rgba(255,255,255,0.05); position:relative; }',
'.glass::before { content:""; position:absolute; top:0; left:0; right:0; height:1px; background:linear-gradient(90deg,transparent,rgba(255,255,255,0.5) 20%,rgba(255,255,255,0.5) 80%,transparent); z-index:2; }',
'.topbar { display:flex; padding:14px 24px; background:rgba(5,8,16,0.6); backdrop-filter:blur(12px); border-bottom:1px solid rgba(255,255,255,0.05); justify-content:space-between; align-items:center; z-index:10; }',
'.logo { font-size:18px; font-weight:800; background:linear-gradient(135deg,#60a5fa,#c084fc); -webkit-background-clip:text; -webkit-text-fill-color:transparent; cursor:pointer; }',
'.tabs { display:none; gap:8px; } .tab { padding:8px 16px; border-radius:10px; font-size:14px; color:#94a3b8; cursor:pointer; transition:0.3s; }',
'.tab.active { background:rgba(59,130,246,0.2); color:#93c5fd; border:1px solid rgba(59,130,246,0.3); }',
'.search { display:none; } .search input { padding:8px 16px; border-radius:10px; border:1px solid rgba(255,255,255,0.1); background:rgba(0,0,0,0.3); color:#fff; outline:none; }',
'.wrap { flex:1; overflow-y:auto; padding:20px; padding-bottom:100px; z-index:1; }',
'.grid { display:grid; gap:20px; max-width:1100px; margin:0 auto; }',
'@media(min-width:768px) { .grid { grid-template-columns:1fr 1fr; } .tabs { display:flex; } .search { display:flex; } .wrap { padding-bottom:20px; } }',
'.card { padding:24px; }',
'.card h3 { font-size:16px; margin-bottom:20px; color:#f1f5f9; border-left:4px solid #3b82f6; padding-left:12px; }',
'.item { display:flex; justify-content:space-between; padding:12px 0; border-bottom:1px dashed rgba(255,255,255,0.08); font-size:14px; }',
'.item:last-child { border:none; } .label { color:#94a3b8; font-weight:500; } .val { font-weight:600; text-align:right; word-break:break-all; max-width:65%; }',
'.yes { color:#f87171; } .no { color:#34d399; } .unk { color:#fbbf24; }',
'.risk { font-size:38px; font-weight:900; text-align:center; margin:15px 0 5px; }',
'.risk-high { color:#f87171; text-shadow:0 0 20px rgba(248,113,113,0.5); } .risk-mid { color:#fbbf24; text-shadow:0 0 20px rgba(251,191,36,0.5); } .risk-low { color:#34d399; text-shadow:0 0 20px rgba(52,211,153,0.5); }',
'.risk-label { text-align:center; font-size:13px; color:#94a3b8; letter-spacing:2px; }',
'.p-grid { display:grid; grid-template-columns:repeat(3,1fr); gap:10px; margin-bottom:15px; }',
'.p-cell { background:rgba(255,255,255,0.03); border:1px solid rgba(255,255,255,0.05); border-radius:10px; padding:12px 6px; text-align:center; }',
'.p-cell .pk { font-size:12px; color:#94a3b8; margin-bottom:6px; } .p-cell .pv { font-size:13px; font-weight:700; }',
'.btn { padding:12px 24px; border:none; border-radius:10px; background:linear-gradient(135deg,#2563eb,#7c3aed); color:#fff; font-weight:600; cursor:pointer; }',
'.speed-row { display:flex; gap:10px; margin-bottom:15px; } .speed-row select { padding:10px; border-radius:10px; background:rgba(0,0,0,0.4); color:#fff; border:1px solid rgba(255,255,255,0.1); flex:1; outline:none; }',
'.bar { height:10px; background:rgba(255,255,255,0.1); border-radius:5px; margin-top:15px; overflow:hidden; display:none; } .fill { width:0%; height:100%; background:linear-gradient(90deg,#3b82f6,#8b5cf6); transition:width 0.2s; }',
'.bottom-nav { position:fixed; bottom:0; left:0; right:0; background:rgba(5,8,16,0.85); backdrop-filter:blur(16px); border-top:1px solid rgba(255,255,255,0.05); display:flex; justify-content:space-around; padding:12px 0 calc(12px + env(safe-area-inset-bottom)); z-index:10; }',
'@media(min-width:768px) { .bottom-nav { display:none; } } .b-tab { display:flex; flex-direction:column; align-items:center; font-size:12px; color:#64748b; cursor:pointer; } .b-tab.active { color:#60a5fa; }',
'.section { display:none; } .section.active { display:block; } @media(min-width:768px) { .section { display:block !important; } }',
'.skeleton { height:18px; border-radius:6px; margin:12px 0; background:linear-gradient(90deg,rgba(255,255,255,0.05) 25%,rgba(255,255,255,0.1) 50%,rgba(255,255,255,0.05) 75%); background-size:200% 100%; animation:pulse 1.5s infinite; }',
'@keyframes pulse { 0% { background-position:200% 0; } 100% { background-position:-200% 0; } }',
'</style>',
'</head>',
'<body>',
'<div class="orb orb-1"></div><div class="orb orb-2"></div>',
'<header class="topbar">',
'  <div class="logo" id="logoBtn">IP 检测</div>',
'  <div class="tabs" id="topTabs">',
'    <div class="tab active" data-tab="basic">概览</div>',
'    <div class="tab" data-tab="network">网络</div>',
'    <div class="tab" data-tab="privacy">隐私</div>',
'    <div class="tab" data-tab="geo">地理</div>',
'    <div class="tab" data-tab="speed">测速</div>',
'  </div>',
'  <div class="search"><input type="text" id="searchInput" placeholder="输入 IP..."></div>',
'</header>',
'<div class="wrap" id="mainScroll">',
'  <div class="grid">',
'    <div class="glass card section active" id="sec-basic">',
'      <h3>📍 基础信息</h3>',
'      <div id="basicContent"><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div></div>',
'      <div class="risk" id="riskBox"></div>',
'    </div>',
'    <div class="glass card section" id="sec-network">',
'      <h3>🌐 网络与 ASN</h3>',
'      <div id="networkContent"><div class="skeleton"></div><div class="skeleton"></div></div>',
'    </div>',
'    <div class="glass card section" id="sec-privacy">',
'      <h3>🛡️ 隐私与风险</h3>',
'      <div class="p-grid" id="privacyContent"><div class="skeleton" style="grid-column:1/-1"></div></div>',
'    </div>',
'    <div class="glass card section" id="sec-geo">',
'      <h3>🗺️ 详细地理</h3>',
'      <div id="geoContent"><div class="skeleton"></div><div class="skeleton"></div></div>',
'    </div>',
'    <div class="glass card section" id="sec-speed" style="grid-column:1/-1">',
'      <h3>⚡ 网络测速</h3>',
'      <div class="speed-row">',
'        <select id="speedSize">',
'          <option value="10485760">10 MB</option>',
'          <option value="52428800" selected>50 MB</option>',
'          <option value="104857600">100 MB</option>',
'          <option value="524288000">500 MB</option>',
'          <option value="1073741824">1 GB</option>',
'          <option value="2147483648">2 GB</option>',
'        </select>',
'        <button class="btn" id="speedBtn">开始测速</button>',
'      </div>',
'      <div class="bar" id="speedBar"><div class="fill" id="speedFill"></div></div>',
'      <div id="speedResult" style="margin-top:10px; font-weight:bold; color:#60a5fa; font-size:20px; text-align:center;"></div>',
'    </div>',
'  </div>',
'</div>',
'<nav class="bottom-nav" id="bottomTabs">',
'  <div class="b-tab active" data-tab="basic">📍<br>概览</div>',
'  <div class="b-tab" data-tab="network">🌐<br>网络</div>',
'  <div class="b-tab" data-tab="privacy">🛡️<br>隐私</div>',
'  <div class="b-tab" data-tab="geo">🗺️<br>地理</div>',
'  <div class="b-tab" data-tab="speed">⚡<br>测速</div>',
'</nav>',
'<script>',
'  function switchTab(tabId) {',
'    document.querySelectorAll(".tab, .b-tab").forEach(el => el.classList.remove("active"));',
'    document.querySelectorAll("[data-tab=\'"+tabId+"\']").forEach(el => el.classList.add("active"));',
'    document.querySelectorAll(".section").forEach(el => el.classList.remove("active"));',
'    document.getElementById("sec-" + tabId).classList.add("active");',
'    if(window.innerWidth <= 768) document.getElementById("mainScroll").scrollTop = 0;',
'  }',
'  document.querySelectorAll(".tab, .b-tab").forEach(el => el.addEventListener("click", function(){ switchTab(this.getAttribute("data-tab")); }));',
'',
'  document.getElementById("logoBtn").addEventListener("click", function(){',
'    document.getElementById("searchInput").value = ""; switchTab("basic"); loadData("");',
'  });',
'  document.getElementById("searchInput").addEventListener("keydown", function(e){',
'    if(e.key === "Enter") loadData(this.value.trim());',
'  });',
'',
'  function formatBool(val) {',
'    if(val === true) return \'<span class="pv yes">✅ 是</span>\';',
'    if(val === false) return \'<span class="pv no">❌ 否</span>\';',
'    return \'<span class="pv unk">❓ 未知</span>\';',
'  }',
'',
'  function loadData(ip) {',
'    document.getElementById("basicContent").innerHTML = "<div class=\'skeleton\'></div><div class=\'skeleton\'></div>";',
'    document.getElementById("networkContent").innerHTML = "<div class=\'skeleton\'></div>";',
'    document.getElementById("privacyContent").innerHTML = "<div class=\'skeleton\' style=\'grid-column:1/-1\'></div>";',
'    document.getElementById("geoContent").innerHTML = "<div class=\'skeleton\'></div>";',
'    document.getElementById("riskBox").innerHTML = "";',
'',
'    fetch("/api/check" + (ip ? "?ip="+ip : ""))',
'      .then(r => r.json())',
'      .then(data => {',
'        if(data.error) throw new Error(data.error);',
'        ',
'        var basicHTML = "";',
'        basicHTML += "<div class=\'item\'><span class=\'label\'>IP 地址</span><span class=\'val\'>" + data.ip + "</span></div>";',
'        basicHTML += "<div class=\'item\'><span class=\'label\'>IP 类型</span><span class=\'val\'>" + data.ipType + "</span></div>";',
'        basicHTML += "<div class=\'item\'><span class=\'label\'>国家/地区</span><span class=\'val\'>" + data.country + " (" + data.countryCode + ")</span></div>";',
'        document.getElementById("basicContent").innerHTML = basicHTML;',
'',
'        var riskClass = data.risk > 60 ? "risk-high" : (data.risk > 30 ? "risk-mid" : "risk-low");',
'        document.getElementById("riskBox").innerHTML = "<div class=\'" + riskClass + "\'>" + data.risk + "</div><div class=\'risk-label\'>风险评估指数</div>";',
'',
'        var netHTML = "";',
'        netHTML += "<div class=\'item\'><span class=\'label\'>ASN 编号</span><span class=\'val\'>" + data.asn + "</span></div>";',
'        netHTML += "<div class=\'item\'><span class=\'label\'>ASN 所有者</span><span class=\'val\'>" + data.asnOwner + "</span></div>";',
'        netHTML += "<div class=\'item\'><span class=\'label\'>运营商 (ISP)</span><span class=\'val\'>" + data.isp + "</span></div>";',
'        netHTML += "<div class=\'item\'><span class=\'label\'>组织 (Org)</span><span class=\'val\'>" + data.org + "</span></div>";',
'        document.getElementById("networkContent").innerHTML = netHTML;',
'',
'        var p = data.privacy;',
'        var pHTML = "";',
'        pHTML += "<div class=\'p-cell\'><div class=\'pk\'>VPN</div>" + formatBool(p.vpn) + "</div>";',
'        pHTML += "<div class=\'p-cell\'><div class=\'pk\'>代理</div>" + formatBool(p.proxy) + "</div>";',
'        pHTML += "<div class=\'p-cell\'><div class=\'pk\'>Tor</div>" + formatBool(p.tor) + "</div>";',
'        pHTML += "<div class=\'p-cell\'><div class=\'pk\'>托管机房</div>" + formatBool(p.hosting) + "</div>";',
'        pHTML += "<div class=\'p-cell\'><div class=\'pk\'>移动网络</div>" + formatBool(p.mobile) + "</div>";',
'        pHTML += "<div class=\'p-cell\'><div class=\'pk\'>中继</div>" + formatBool(p.relay) + "</div>";',
'        pHTML += "<div class=\'p-cell\'><div class=\'pk\'>匿名</div>" + formatBool(p.anonymous) + "</div>";',
'        pHTML += "<div class=\'p-cell\'><div class=\'pk\'>Anycast</div>" + formatBool(p.anycast) + "</div>";',
'        pHTML += "<div class=\'p-cell\'><div class=\'pk\'>卫星</div>" + formatBool(p.satellite) + "</div>";',
'        document.getElementById("privacyContent").innerHTML = pHTML;',
'',
'        var geoHTML = "";',
'        geoHTML += "<div class=\'item\'><span class=\'label\'>城市</span><span class=\'val\'>" + data.city + "</span></div>";',
'        geoHTML += "<div class=\'item\'><span class=\'label\'>省份/州</span><span class=\'val\'>" + data.region + "</span></div>";',
'        geoHTML += "<div class=\'item\'><span class=\'label\'>邮政编码</span><span class=\'val\'>" + data.postal + "</span></div>";',
'        geoHTML += "<div class=\'item\'><span class=\'label\'>时区</span><span class=\'val\'>" + data.timezone + "</span></div>";',
'        geoHTML += "<div class=\'item\'><span class=\'label\'>纬度</span><span class=\'val\'>" + data.lat + "</span></div>";',
'        geoHTML += "<div class=\'item\'><span class=\'label\'>经度</span><span class=\'val\'>" + data.lon + "</span></div>";',
'        document.getElementById("geoContent").innerHTML = geoHTML;',
'',
'      }).catch(err => {',
'        document.getElementById("basicContent").innerHTML = "<span style=\'color:#f87171\'>加载失败: " + err.message + "</span>";',
'        document.getElementById("networkContent").innerHTML = "";',
'        document.getElementById("privacyContent").innerHTML = "";',
'        document.getElementById("geoContent").innerHTML = "";',
'      });',
'  }',
'',
'  var ctrl = null;',
'  document.getElementById("speedBtn").addEventListener("click", function() {',
'    var btn = this, bar = document.getElementById("speedBar"), fill = document.getElementById("speedFill"), res = document.getElementById("speedResult");',
'    if (ctrl) { ctrl.abort(); ctrl = null; btn.innerText = "开始测速"; return; }',
'    var size = parseInt(document.getElementById("speedSize").value, 10);',
'    ctrl = new AbortController(); btn.innerText = "停止测速"; bar.style.display = "block"; fill.style.width = "0%"; res.innerText = "正在测速...";',
'    var start = Date.now(), received = 0;',
'    fetch("/api/speedtest?size=" + size, { signal: ctrl.signal }).then(r => r.body.getReader()).then(reader => {',
'      var tick = setInterval(() => {',
'        var el = (Date.now() - start) / 1000;',
'        if (el > 0) res.innerText = ((received * 8) / el / 1000000).toFixed(1) + " Mbps";',
'      }, 200);',
'      function pump() {',
'        return reader.read().then(r => {',
'          if (r.done) {',
'            clearInterval(tick); fill.style.width = "100%"; btn.innerText = "开始测速"; ctrl = null;',
'            var el = (Date.now() - start) / 1000; res.innerText = "✅ 最终速度: " + ((received * 8) / el / 1000000).toFixed(1) + " Mbps";',
'            return;',
'          }',
'          received += r.value.length; fill.style.width = ((received / size) * 100).toFixed(1) + "%";',
'          return pump();',
'        });',
'      } return pump();',
'    }).catch(e => { clearInterval(tick); btn.innerText = "开始测速"; ctrl = null; res.innerText = "已取消"; });',
'  });',
'',
'  loadData("");',
'</script>',
'</body>',
'</html>'
].join('');