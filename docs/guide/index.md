# 文档概览 (Guide Overview)

欢迎阅读 **WebRTC Gateway** 技术文档。本项目通过标准浏览器内的 WebRTC 加密数据通道与跨站 Service Worker 沙箱，为内网 HTTP / WebSocket 服务与只读静态文件提供免装客户端的点对点访问能力。

> [!TIP]
> **不想啃完所有参数文档？** 直接打开 [交互式配置生成器](./config-generator)，按大白话点选你的域名、HTTPS 方式和内网服务，即可一键生成公网端、内网端与 Nginx / Caddy 反代配置。

---

## 核心特性

- **零客户端接入**：访客使用标准 Chrome、Edge、Safari 或 Firefox 打开链接即可直连，无需原生客户端或浏览器扩展。
- **零数据中继**：信令服务器仅转发 SDP 与 ICE 候选；对称 NAT 无法直连时可选用户自建 TURN（仅转发端到端 DTLS 密文）。
- **抗中间人身份与通道认证**：Agent 持久化 Ed25519 密钥对规范化 SDP 转录签名，浏览器通过 `pk=` 钉扎或 `IndexedDB` TOFU 验证；访问口令与可吊销能力令牌仅在 DTLS 控制信道内校验。
- **跨站双域沙箱透明代理**：透明支持 HTTP/HTTPS、206 Range 媒体拖拽、WebSocket 双向通信与 Agent 内存 `ProxyCookieJar`。

---

## 专题指南导航

| 专题模块 | 核心内容概述 | 推荐阅读对象 |
| :--- | :--- | :--- |
| **[交互式配置生成器](./config-generator)** | 按域名、HTTPS 方式与内网服务类型点选，自动联动生成公网信令端、内网 Agent、Nginx/Caddy 与 `-check` 预检命令。 | 首次部署 / 全体使用者（首选） |
| **[五分钟上手](./quickstart)** | 10 秒看懂三要素、本机免域名体验，以及常见部署档位直达预设。 | 首次体验者 |
| **[生产部署与域名规划](./deployment)** | 两档沙箱的域名、DNS 记录与 TLS 证书前置规划，以及反代透传要点。 | 运维 / 自建用户 |
| **[Agent 典型用例](./agent-use-cases)** | 多 Agent systemd 模板、自签 HTTPS 后台、子路径与本机反代虚拟主机（`-upstream-host`）、静态共享、能力外链、TURN/代理与密钥轮换。 | 内网应用使用者 / 运维 |
| **[本地反代协作模式](./reverse-proxy-recipes)** | 直连虚拟主机、前后端多源收口、Nginx `sub_filter` / Caddy 前缀剥离、协议头与上游鉴权头注入及拆分红线。 | 进阶内网部署 / 运维 |
| **[服务端部署用例](./server-use-cases)** | 本机 `-dev` 回环、单二进制热重载 TLS、Nginx/Caddy 反代、CDN 代理与逐节点密钥、Tier 2 模式与 Docker 加固部署。 | 自建运维 / 边缘部署用户 |
| **[只读文件与目录适配器](./file-server)** | `-dir` / `-file` 基于 Go `os.Root` 的默认 `O_NOFOLLOW` 只读静态适配、可选 `-follow-symlinks` 与 `CSP: sandbox`。 | 静态共享使用者 |
| **[Agent 与服务端配置](./agent-configuration)** | 按“核心常用”与“进阶微调”分组的完整 CLI 参数、环境变量、`*_FILE` 密钥文件与 YAML 字段字典。 | 按需查阅参数 |
| **[系统架构与核心设计](./architecture)** | 单 PC 12 通道统一多路复用数据面、两档沙箱与隐藏桥接、Transferable 流、流式 HTML5 分词器、统一静默重连与模块分层。 | 架构师 / 核心开发者 |
| **[P2PMux V8 协议规范](./protocol-specification)** | 8 字节定长帧头、二进制 TLV（`FetchCtx`/`RespFlags`/行内 Cookie）、分片控制通道、12 条有序多路复用通道与跨语言黄金向量。 | 协议实现与审查人员 |
| **[安全机制与密码学边界](./security)** | 前端 TCB 诚实边界、结构化 SDP 合成、Ed25519 节点身份、TOFU 红屏阻断、DTLS SPAKE2+ 认证、W3C Fetch 抗 CSRF 门禁与双池 Cookie。 | 安全审计 / 运维管理员 |
| **[浏览器兼容性矩阵](./browser-compatibility)** | Chrome / Edge CI 实测支持与 Safari / Firefox 边界与休眠恢复说明。 | 前端与移动端用户 |
| **[故障排查与 FAQ](./troubleshooting)** | 对称 NAT 与 TURN、安全上下文与显式源配置、漫游重连、TOFU 密钥变更与常见启动报错处理。 | 故障排查人员 |
