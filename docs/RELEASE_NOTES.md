# WebRTC Gateway Release Notes

## [v5.0.0-beta.1] - 2026-11-29

> Beta 预发布版本（pre-release）：WebRTC Gateway 首个 Beta 里程碑，在 P2PMux V8 安全加固基线上新增交互式配置生成器、`-check` 上线前预检、Safari 17–26.x 流桥接回退、通用 XHR 上传进度与活跃会话 SW 保活，适合非关键生产或公开内测验证。预发布标签不移动 `:latest`（可通过 `:v5.0.0-beta.1` 或 `:beta` 拉取）。
>
> **English readers**: see [CHANGELOG.md](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/CHANGELOG.md) for the full English release notes.

### 本次 Beta 新增与关键修复

- **交互式配置生成器与分级上手文档**：文档站新增中英文[交互式配置生成器](https://beingnoability.github.io/WebRTC-Gateway/guide/config-generator)，按域名条件、HTTPS 接入方式（Nginx / Caddy / CDN / 直出 TLS）与内网目标点选，自动生成配对最小化 `server.yaml` / `agent.yaml`、独立公网/内网 Docker Compose 或 systemd 单元、反代片段与 DNS 核对清单（并在 CI 中以真实 `bin/signal -check` / `bin/agent -check` 校验）。
- **CLI `-check` 只读预检与排错提示**：`signal` 与 `agent` 新增 `-check` 标志，在不绑定端口、不向磁盘创建新密钥文件的前提下校验 YAML 严格字段、域名隔离策略、TLS 证书与静态根路径，并为常见 Fail-Closed 启动拦截附带可执行排错提示。
- **Safari 17–26.x 流桥接回退与通用 XHR 上传进度**：自动探测每请求 `MessagePort` 是否支持 Transferable `ReadableStream`，不支持时无缝回退至按需背压的 `ArrayBuffer` 分块流（Chromium / Firefox / Safari 27+ 继续走零拷贝快路径）；恢复 Window 与 Classic Dedicated Worker 下同源异步 XHR 的背压驱动 `xhr.upload.onprogress` 事件（并在 Portal / Go 代理层剥离内部追踪头）。
- **活跃会话 SW 保活与 Portal HUD / 横幅优化**：主窗口可见或存在活跃 `VirtualWebSocket` 时每 20 s 发送 `ExtendableMessageEvent` 保活，避免浏览器 30 s 空闲回收 SW 导致长连接 SPA 中途断连；Tier 2 警示条改为非重叠且可按会话关闭（状态抽屉保留常驻标识），悬浮 SmartPill HUD 支持视口限位拖拽、收起为圆点与按会话隐藏。
- **P0/P1 安全与生命周期加固**：修复慢速下载 `FIN` 后 `PoolMux` 32 MiB 预算释放、取消响应流发送 `RESP_DONE`、`WSProxy.closeBackend` 保留客户端发起的 RFC 6455 关闭帧、Agent 信令 WS 建连禁用 HTTP 重定向、WebDAV `Destination` 校验可写能力路径前缀、子路径 `-mint-link` 追加 `&path=`、以及不完整 TURN 凭据 Fail-Closed 拦截。

### 核心架构特性

- **P2PMux V8 统一多路复用数据面与流式 WebSocket**：单一 `RTCPeerConnection` 预协商 `1` 条分片控制通道（`id=0` `p2pctrl`）+ `12` 条有序多路复用通道（`id=1..12` `p2p_01..p2p_12`），按单调 `StreamID` 统一承载 HTTP 与流式 WebSocket（零动态 DCEP 通道）；采用 8 字节定长帧头、纯载荷字节 `CREDIT` 流控、原生 Transferable `ReadableStream` IPC（Safari 17–26.x 自动回退 `ArrayBuffer` 分块流）与二进制 TLV 编码，流式压缩采用标准库 `compress/gzip` 与浏览器原生 `DecompressionStream('gzip')`。
- **对称 3 态认证、RFC 9383 SPAKE2+ 与静默重连**：信令仅传输结构化 `SessionDescriptor` 并由双端确定性合成 16 行 SDP；Agent 持久化 Ed25519 密钥对长度前缀转录签名并在建连后校验远端真实 DTLS 证书指纹；DTLS 控制通道内执行对称 3 态认证与 RFC 9383 SPAKE2+（P-256、300,000 轮 PBKDF2 + HKDF）双向零知识口令认证，并在认证前原子拒收非控制通道帧；支持可实时吊销、限路径、限只读且原子落盘的 Ed25519 能力令牌。
- **两档沙箱隔离、启动期显式源与 W3C Fetch 抗 CSRF 门禁**：单一 Go `cmd/signal` 二进制于启动期预渲染内嵌内容哈希资产与 ETag，非回环绑定要求显式配置 `-portal-origin` + `-sandbox-origin`（本地回环省略双源时默认启用 `*.localhost` 本地开发模式，也可显式传入 `-dev`），提供 Tier 1 跨站通配符隔离与 Tier 2 受限隔离，配合 `CookieMirror` / `ProxyCookieJar` 隔离 `HttpOnly` Cookie。
- **纯管道代理、`O_NOFOLLOW` 静态适配器与严苛门禁**：HTTP/WS 统一复用单目标 `DestinationPolicy`；`-file` / `-dir` 通过 Go `os.Root` 只读适配器默认强制 `O_NOFOLLOW` 拒绝软链与点文件并默认下发 `CSP: sandbox`；通过 Go `-race`/`gosec`/`govulncheck`/Fuzz、黑盒信令一致性测试、配置生成器与 Go `-check` 跨运行时一致性测试及真实 Chrome CDP E2E 校验。

### 容器镜像拉取

```bash
docker pull ghcr.io/beingnoability/webrtc-p2p-server:v5.0.0-beta.1
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:v5.0.0-beta.1
# 或拉取 beta 通道最新构建（不会影响 :latest）
docker pull ghcr.io/beingnoability/webrtc-p2p-server:beta
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:beta
```
