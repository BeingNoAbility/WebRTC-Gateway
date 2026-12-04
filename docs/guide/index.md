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

文档按读者路径划分为五个分组，与顶栏下拉菜单和左侧导航栏保持一致：

### 快速上手

| 文档 | 核心内容概述 | 推荐阅读对象 |
| :--- | :--- | :--- |
| **[五分钟上手](./quickstart)** | 10 秒看懂三要素、本机免域名体验，以及常见部署档位直达预设。 | 首次体验者 |
| **[交互式配置生成器](./config-generator)** | 按域名、HTTPS 方式与内网服务类型点选，自动联动生成公网信令端、内网 Agent、Nginx/Caddy 与 `-check` 预检命令。 | 首次部署 / 全体使用者（首选） |

### 部署与用例

| 文档 | 核心内容概述 | 推荐阅读对象 |
| :--- | :--- | :--- |
| **[生产部署与域名规划](./deployment)** | 两档沙箱的域名、DNS 记录与 TLS 证书前置规划，以及反代透传要点。 | 运维 / 自建用户 |
| **[服务端部署用例](./server-use-cases)** | 本机 `-dev` 回环、单二进制热重载 TLS、Nginx/Caddy 反代、CDN 代理与逐节点密钥、Tier 2 模式与 Docker 加固部署。 | 自建运维 / 边缘部署用户 |
| **[Agent 典型用例](./agent-use-cases)** | 多 Agent systemd 模板、自签 HTTPS 后台、子路径与本机反代虚拟主机（`-upstream-host`）、静态共享、能力外链、TURN/代理与密钥轮换。 | 内网应用使用者 / 运维 |
| **[本地反代协作模式](./reverse-proxy-recipes)** | 直连虚拟主机、前后端多源收口、Nginx `sub_filter` / Caddy 前缀剥离、协议头与上游鉴权头注入及拆分红线。 | 进阶内网部署 / 运维 |
| **[只读文件与目录适配器](./file-server)** | `-dir` / `-file` 基于 Go `os.Root` 的默认 `O_NOFOLLOW` 只读静态适配、可选 `-follow-symlinks` 与 `CSP: sandbox`。 | 静态共享使用者 |

### 配置与排障

| 文档 | 核心内容概述 | 推荐阅读对象 |
| :--- | :--- | :--- |
| **[Agent 与服务端配置](./agent-configuration)** | 按“核心常用”与“进阶微调”分组的完整 CLI 参数、环境变量、`*_FILE` 密钥文件与 YAML 字段字典。 | 按需查阅参数 |
| **[浏览器兼容性矩阵](./browser-compatibility)** | Chrome / Edge CI 实测支持与 Safari / Firefox 边界与休眠恢复说明。 | 前端与移动端用户 |
| **[故障排查与常见问题](./troubleshooting)** | 对称 NAT 与 TURN、安全上下文与显式源配置、漫游重连、TOFU 密钥变更与常见启动报错处理。 | 故障排查人员 |

### 架构与协议

| 文档 | 核心内容概述 | 推荐阅读对象 |
| :--- | :--- | :--- |
| **[系统架构与核心设计](./architecture)** | 单 PC 12 通道统一多路复用数据面、两档沙箱与隐藏桥接、Transferable 流、流式 HTML5 分词器、统一静默重连与 Go 后端模块分层和锁序。 | 架构师 / 核心开发者 |
| **[安全机制与密码学边界](./security)** | 前端 TCB 诚实边界、结构化 SDP 合成、Ed25519 节点身份、TOFU 红屏阻断、DTLS SPAKE2+ 认证、W3C Fetch 抗 CSRF 门禁与双池 Cookie。 | 安全审计 / 运维管理员 |
| **[P2PMux V8 协议规范](./protocol-specification)** | 8 字节定长帧头、二进制 TLV（`FetchCtx`/`RespFlags`/行内 Cookie）、分片控制通道、12 条有序多路复用通道与跨语言黄金向量。 | 协议实现与审查人员 |
| **[RFC 索引与提案流程](../rfcs/)** | V7 架构演进至当前 P2PMux V8 的衔接脉络、变更提案门槛与精简 RFC 模板。 | 架构提案作者 |
| **[架构决策记录 (RFC V7)](../rfcs/v7.0-architecture.md)** | 零中继单 PC、跨站沙箱与控制面解耦等核心设计决策的历史 RFC 记录。 | 深入溯源开发者 |

### 贡献与治理

| 文档 | 核心内容概述 | 推荐阅读对象 |
| :--- | :--- | :--- |
| **[项目核心原则](../CONSTITUTION)** | 零数据中继、零客户端、纯管道应用中立与 Fail-Closed 最高治理宪章。 | 全体贡献者 |
| **[设计边界与架构权衡](../DESIGN_TRADEOFFS)** | 永久 Non-Goals、可重评架构权衡与跨层典型工程陷阱。 | 贡献者 / 审查人员 |
| **[审查清单](../REVIEW_GUIDELINES)** | 代码审查维度、Go 并发锁序核对、协议与安全红线验证清单。 | 维护者 / PR 审查者 |
| **[AI 辅助开发指南](../AI_DEVELOPMENT_GUIDE)** | AI 编程代理协作流程、对抗审查要求与提示词模板。 | 使用 AI 工具的开发者 |
| **[文档与文案规范](../STYLE_GUIDE)** | 客观表述、禁用词、排版、Mermaid 规范与双语对称门禁要求。 | 文档贡献者 |
| **[测试策略与验证清单](../TESTING_CHECKLIST)** | 单元测试、竞态检测、Fuzz、信令一致性与 Chrome CDP 端到端测试矩阵。 | 开发者 / QA |
| **[正式发版核对清单](../RELEASE_CHECKLIST)** | 版本号同步脚本、依赖审计、全量门禁与打标签发布操作步骤。 | 维护者 |
| **[演进规划与待办](../TODO)** | `v5.1+` 结构拆解、可观测性升级、运维打包、体验增强与 `v6.0` RFC 候选活清单（随改随增、做完即删）。 | 维护者 / 贡献者 |
