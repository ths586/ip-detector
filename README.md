# 🌐 IP 检测 - 极简液态玻璃网络面板

> 单文件、零依赖、免服务器的 Cloudflare Worker 面板。拥有极具质感的液态玻璃 UI、原生防崩机制、多源聚合 IP 画像、九宫格隐私检测，以及 2GB 极速测速功能。

👉 **在线演示 (Demo)**: [https://liuvideostar.cc.cd/](https://liuvideostar.cc.cd/)

## ✨ 核心特性
- 🎨 **液态玻璃质感**：纯 CSS 实现的折射、模糊、高光边缘与动态光晕背景。
- 📱 **双端自适应**：PC 端双列网格 + 顶部导航，手机端底部 App 式导航。
- 🛡️ **多源防崩聚合**：同时请求 `ipwho.is` 与 `ip-api.com`，哪怕单源超时也能利用 Cloudflare 原生数据完美兜底。
- 🕵️ **九宫格隐私检测**：精准识别 VPN、代理、Tor、机房、中继、卫星网络等 9 项指标。
- ⚡ **极速测速**：反向代理 Cloudflare 官方测速节点，支持 10MB - 2GB 档位测试。

## 🚀 部署指南（零成本，1分钟上线）
1. 登录 [Cloudflare 控制台](https://dash.cloudflare.com/)，进入 **Workers & Pages**。
2. 点击 **Create** -> **Worker**，命名后点击 **Deploy**。
3. 点击 **Edit Code**，把本项目 `worker.js` 的全部代码粘贴进去。
4. 点击右上角 **Deploy** 即可。
*(无需配置环境变量或 KV 数据库，开箱即用！)*

## 📄 开源协议
[MIT License](LICENSE)