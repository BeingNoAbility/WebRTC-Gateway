---
layout: home

hero:
  name: "WebRTC Gateway"
  text: "浏览器零客户端的 P2P 内网穿透网关"
  tagline: "访客打开标准浏览器即可端到端直连你的内网网页、NAS 与文件，无需安装客户端、插件或自定义根证书。"
  image:
    src: /logo.svg
    alt: WebRTC Gateway Logo
  actions:
    - theme: brand
      text: 交互式配置生成器
      link: /guide/config-generator
    - theme: alt
      text: 五分钟上手
      link: /guide/quickstart
    - theme: alt
      text: GitHub 仓库
      link: https://github.com/BeingNoAbility/WebRTC-Gateway

features:
  - icon: 🌐
    title: 访客零客户端接入
    details: 用 Chrome、Edge、Safari 或 Firefox 打开链接就能访问内网服务，不需要安装 VPN、App、浏览器插件或受信任根证书。
  - icon: ⚡
    title: P2P 端到端直连，不经中转
    details: 信令服务器只负责牵线，业务流量全部经 WebRTC 加密通道在浏览器与内网之间直连传输；严苛对称 NAT 可选配用户自建 TURN（仅转发密文）。
  - icon: 🔒
    title: 访问口令永不经过服务器
    details: 内网 Agent 自动生成持久化身份密钥防止中间人冒充，访问口令只在端到端加密通道内双向校验，信令服务器看不到口令与数据。
  - icon: 🧩
    title: 应用开箱即用，Cookie 互相隔离
    details: 透明代理现有 HTTP、自签 HTTPS、音视频拖拽与 WebSocket 应用，无需改动业务代码；浏览器跨站沙箱自动隔离各应用 Cookie 与存储。
  - icon: 📂
    title: 一条命令安全分享文件与目录
    details: 支持只读分享本地文件夹或单个大文件，默认拒绝软链与隐藏文件，并支持随时签发或吊销限时、限路径、只读的临时分享链接。
  - icon: 🛡️
    title: 简单部署，默认 Fail-Closed 安全
    details: 服务端单二进制内嵌全部前端页面，支持独立 Docker 容器与 -check 上线前配置预检；交互式配置生成器按点选自动生成两端配置与反代模板。
---
