# 🌐 My IP Panel - 苹果液态玻璃风网络情报中心

> **单文件、零依赖、免服务器**的 Cloudflare Worker 面板。采用极其惊艳的 Apple Liquid Glass（液态玻璃）UI，支持亮暗色自适应。深度聚合多源 IP 情报、10 项隐私泄露检测、权威 DNS 探测与极速测速。

👉 **在线演示 (Demo)**: [https://liuvideostar.cc.cd/](https://liuvideostar.cc.cd/)

## ✨ 核心特性 (v2.0 重大更新)

### 🎨 极致的视觉体验
- **Apple Liquid Glass 设计**：纯 CSS 实现的动态光影、高光折射、毛玻璃边缘，完美适配手机与 PC 端。
- **主题自适应**：支持跟随系统切换亮色 / 暗色模式，支持鼠标 3D 视差悬停特效。

### 🛡️ 10 项深度隐私与安全检测
- **多源防崩聚合**：交叉比对 `ipwho.is` / `ipapi.is` / `IP2Location` 等数据，采用“投票机制”，冲突时标记未知，绝不盲目误报。
- **隐私指标**：精准识别 VPN、代理 Proxy、Tor、机房 Hosting、中继 Relay、卫星网络等。
- **WebRTC 真实探测**：浏览器本地收集真实候选地址，检测代理是否漏 IP。
- **双栈一致性**：强制分别请求 IPv4 / IPv6 接口，比对同地址族出口是否一致。
- **权威 DNS 解析器检测**（选配）：接入 Cloudflare DNS Analytics，直接查看你的 DNS 请求到底从哪个递归解析器发出。
- **真实 IP 暴露评估**：综合所有信号，给出智能风险预警。

### 🌐 高级网络情报 (IP2Location 支持)
- 支持接入专属 `IP2LOCATION_API_KEY`，获取极其精准的地理位置与 ASN。
- 支持一键查询任意域名的 WHOIS 注册信息。
- 支持查询当前 IP 的托管域名（Hosted Domains）反查。

### ⚡ 网络测速
- 反向代理 Cloudflare 官方测速节点，支持 10MB - 2GB 超大文件下载测试，实时绘制速度曲线。
- 支持 10MB 上传测速。

---

## 🚀 一键部署指南（零成本）

1. 登录 [Cloudflare 控制台](https://dash.cloudflare.com/)，进入 **Workers & Pages**。
2. 点击 **Create** -> **Worker**，命名后点击 **Deploy**。
3. 点击 **Edit Code**，将本项目的 `worker.js` 全部代码粘贴进去，点击右上角 **Deploy** 即可。
*(基础功能完全免费，无需配置任何数据库或环境变量！)*

---

## ⚙️ 进阶配置（可选，为了更强大的功能）

如果你想解锁极致的准确度或隐藏功能，请在 Worker 的 `Settings` -> `Variables and Secrets` 中添加以下配置：

### 1. IP2Location 增强 (推荐)
用于提升 IP 情报准确度、解锁 WHOIS 和托管域名查询。
- **名称**: `IP2LOCATION_API_KEY`
- **值**: 去 [ip2location.io](https://www.ip2location.io/) 注册免费账号获取（每月 5 万次免费额度）。

### 2. AbuseIPDB 欺诈评分
用于展示 IP 的滥用举报记录。
- **名称**: `ABUSEIPDB_API_KEY`
- **值**: 去 [abuseipdb.com](https://www.abuseipdb.com/) 注册免费账号获取。

### 3. 权威 DNS 解析器检测
利用 Cloudflare 自身的日志系统，查询 DNS 究竟是从哪里发出的。
- **名称**: `CF_DNS_ANALYTICS_TOKEN` (Secret) -> 填入你在 CF 创建的有 `Zone.Analytics.Read` 权限的 API Token。
- **名称**: `CF_DNS_ZONE_ID` (变量) -> 填入你的域名的 Zone ID。
- **名称**: `DNS_TEST_DOMAIN` (可选) -> 填入你的域名，默认使用 `liuvideostar.cc.cd`。

---

## 🛡️ 隐私与安全说明
- 本项目所有数据均来自公开的第三方 IP 数据库或 Cloudflare 官方接口。
- 查询 IP 时，Worker 会将目标 IP 发送给上述服务商，但**不会**收集或存储任何用户的真实身份信息。
- 前端代码极其干净，**未引入任何**外部 CDN、统计代码或追踪脚本。

## 📄 开源协议
[MIT](LICENSE)
