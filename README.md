🌐 IP Detector — Cloudflare Worker IP 检测面板

单文件、零依赖、免服务器的 Cloudflare Worker IP 检测与网络测速面板。

拥有极具质感的液态玻璃（Liquid Glass）UI、原生防崩机制、多源聚合 IP
画像、九宫格隐私检测，以及最高 2GB 下载测速功能。

在线演示（Demo）：https://liuvideostar.cc.cd/

✨ 核心特性

🎨 液态玻璃 UI - 纯 CSS 实现的液态玻璃视觉效果 -
半透明折射、背景模糊、高光边缘与动态光晕 - PC 端双列网格与顶部导航 -
手机端 App 式底部导航 - 五大功能板块 - 页面顶部快捷返回按钮 -
PC、手机双端自适应

🌍 多源 IP 信息聚合 - Cloudflare 原生连接信息 - ipwho.is 与 ipapi.co
多源数据查询 - RDAP 注册信息查询 - IP 地址、国家、地区、城市 - ASN
自治系统及组织信息 - ISP 网络运营商信息 - 多源数据融合与异常兜底机制

🛡️ 九宫格隐私与风险检测 - VPN - Proxy（代理） - Tor -
Hosting（数据中心） - Relay（中继） - Satellite（卫星网络） -
网络风险信息 - IP 暴露及隐私相关指标

检测结果受数据源覆盖范围影响，仅供参考。

⚡ 极速网络测速

下载测速规格： - 10 MB - 25 MB - 50 MB - 100 MB - 500 MB - 1 GB - 2 GB

上传测速规格： - 1 MB - 5 MB - 10 MB

支持多种传输规格，方便测试不同网络环境下的下载和上传表现。

注意：大规格测速会消耗较多流量，实际速度取决于网络线路、Cloudflare
节点、设备性能及浏览器环境。

🔍 浏览器与连接检测 - WebRTC 检测 - IPv4 / IPv6 连通性检测 -
浏览器网络环境检测 - Cloudflare 连接信息展示

🔌 API 接口

/api/health — 服务健康检查 /api/check — IP 综合信息检测 /api/rdap — IP
注册信息查询 /api/ping — 网络延迟检测 /api/speedtest — 下载测速
/api/upload-test — 上传测速

🚀 部署方法

无需独立服务器，无需安装依赖，无需 KV 数据库。

1.  登录 Cloudflare 控制台：https://dash.cloudflare.com/
2.  进入 Workers & Pages。
3.  点击 Create → Worker，创建 Worker。
4.  点击 Edit Code。
5.  将本项目 worker.js 的完整代码粘贴进去。
6.  点击右上角 Deploy。
7.  使用 Cloudflare 分配的 Worker 域名访问。

🔐 可选配置

项目支持可选的 AbuseIPDB 数据源： - Secret 名称：ABUSEIPDB_API_KEY -
Secret 值：自己的 AbuseIPDB API Key

不配置时，仍可使用其他可用 IP 数据源。

请勿将 API Key 等敏感信息直接提交到公开仓库。

⚠️ 使用说明

-   IP 地理位置通常是网络出口的大致位置，不代表设备的精确物理位置。
-   VPN、Proxy、Tor 等检测无法保证百分之百准确。
-   多个数据源可能返回不同的信息。
-   浏览器检测能力受系统和浏览器权限限制。
-   500MB、1GB、2GB 等大规格测速会产生大量流量，请谨慎使用。
-   本项目仅提供网络检测参考，不构成安全审计结论。

🤝 项目协作与整理声明

本项目由项目发起者本人、ChatGPT、DeepSeek
和通义千问（Qwen）共同参与整理、讨论、设计与完善。

项目发起者负责整体构思、功能需求、实际测试和最终整合；ChatGPT、DeepSeek
与通义千问参与技术讨论、代码辅助、问题排查、功能优化及文档整理。

特别感谢： - ChatGPT：技术分析、代码辅助、功能规划与优化建议 -
DeepSeek：代码整理、技术讨论与问题排查 -
通义千问（Qwen）：技术辅助、方案讨论与文档完善 -
项目发起者：需求设计、项目整合、实际测试与持续维护

这是一个由人类与 AI 协作整理和持续完善的项目。

📌 项目信息

项目名称：IP Detector 项目版本：2026.12.06-liquid-glass-v3
运行平台：Cloudflare Workers 项目形式：单文件 JavaScript
在线演示：https://liuvideostar.cc.cd/
GitHub：https://github.com/ths586/ip-detector

📄 License

本项目采用 MIT License，具体授权条款请查看仓库中的 LICENSE 文件。
