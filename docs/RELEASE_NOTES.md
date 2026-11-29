# WebRTC Gateway Release Notes

## [v5.0.0-rc.1] - 2026-11-29

> 候选发布版本（Release Candidate / pre-release）：`v5.0.0` Stable 契约冻结前的候选里程碑，完成真实 Firefox / Safari 回退 / `coturn` UDP·TLS TURN / 真实 Nginx·Caddy·Apache 反代 / 128 MiB 大文件压测 / `beta.1` 原地升级全矩阵验证，并修复实测暴露的 Firefox 首载 SW 会话误驱逐与大文件 XHR 上传分块进度问题。预发布标签不移动 `:latest`（可通过 `:v5.0.0-rc.1` 或 `:rc` 拉取）。
>
> **English readers**: see [CHANGELOG.md](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/CHANGELOG.md) for the full English release notes.

### 本次 RC 关键加固与变更

- **Firefox / Gecko 首载 SW 会话保护**：在 `SessionRegistry` 中引入 15 秒未提交导航客户端宽限窗口（`CLIENT_PRUNE_GRACE_MS`），避免 Gecko 在文档提交前 `clients.get(resultingClientId)` 返回 `undefined` 时触发 `maybePruneClosedClients()` / `pruneDeadSessions()` 误驱逐导致首屏 `503`。
- **大文件 XHR 上传流畅进度与慢链路保活**：在 SW `stream_bridge.ts` 中对 `request.body` 产出的超 256 KiB 单块数据做紧凑 `.slice()` 分片（≤256 KiB 保持零拷贝），既恢复实测大文件上传的平滑 `xhr.upload.onprogress` 进度回传，又在慢速公网上传期间持续刷新 120 s 响应头超时保活。
- **长会话 SPA 资源清理与 Agent 重启 Cookie 一致性**：Portal 在 WebSocket 关闭时通过 `BRIDGE_WS_CLOSED` 通知 SW `SessionRegistry` 清理 `wsByClient` 映射；Agent 重启静默重连后以权威快照覆盖过期的非 `HttpOnly` `CookieMirror` 状态（同时保留未确认的离线变更）。
- **配置生成器通用化、内网反代模板与随机密钥安全**：以 5 套正交通用场景取代特定应用命名；新增内网反向代理目标模式，直接生成 Nginx / Caddy / Apache 示例配置（支持自签忽略证书、上游 Host/SNI、WebSocket 透传与路径前缀剥离）；浏览器本地 Web Crypto 自动生成高熵随机口令并 Fail-Closed 拒绝占位值。
- **5.0 契约冻结前统一环境变量与 CLI 加固**：统一重命名 `P2P_HIDE_DOTFILES` → `HIDE_DOTFILES`（Agent）与 `SIGNAL_ALLOW_ALL_ORIGINS` → `ALLOW_ALL_ORIGINS`（Signal）；为 `-proxy` / `TARGET_PROXY` 增加启动期与 `-check` 协议白名单 Fail-Closed 校验（`http`/`https`/`socks5`/`socks5h`）；`docker-compose.yml` 补齐 `VERSION` 构建参数，移除启动提示中的不安全默认口令示例。
- **CI 确定性修复与回归测试沉淀**：修复 Chrome CDP 跨导航卸载导致的超时抖动（`Target.detachedFromTarget` 立即拒绝在途命令）与 Go Fuzz 时间窗口关闭竞态（切换为确定性 `-fuzztime=20000x`）；新增常驻 Safari 17–26.x 流回退 Chrome E2E（Suite 6）与 Go 大文件背压及内存预算归零回归测试。

### 发布前自动化验证摘要

- **跨浏览器与回退路径**：通过真实 Mozilla Firefox 155（Gecko）全链路 E2E、Chromium CDP 5 大套件（含 Portal + SW 双侧模拟 Safari 17–26.x `DataCloneError` 回退）。
- **TURN 与真实反代矩阵**：通过真实 `coturn` 容器 UDP `turn:` 与 TLS `turns:` 强制纯中继校验；通过公网前端 Nginx/Caddy、内网自签 HTTPS 反代 Nginx/Caddy/Apache 共 5 套真实容器验证及直出 TLS 证书原子热重载验证。
- **压测与原地升级**：通过真实 Chrome 128 MiB 流式下载 + 64 MiB XHR 上传 + 40 路并发 HTTP/SSE/Range/Gzip + 60 轮 WS 抖动 + 两次 Agent 重启压测（`webrtc_agent_mux_inbound_bytes` 与 `webrtc_agent_active_streams` 严格归零）；通过官方 `v5.0.0-beta.1` 产物无缝原地升级演练（Ed25519 密钥、TOFU、活跃与已吊销能力令牌完全兼容）。
- **门禁与供应链**：`scripts/gate.sh --full`、`go test -race -tags embedweb ./...`、`govulncheck`、`npm audit`（生产及文档依赖均为 0 漏洞）与 6 平台 12 个 `CGO_ENABLED=0` 静态二进制交叉编译全部通过。

### 从 `v5.0.0-beta.1` 升级说明

- **状态与密钥完全兼容**：`bound-keys.json`、`agent.ed25519.key`、`.state.json`（含活跃及已吊销能力令牌）及访客浏览器端 IndexedDB TOFU 均支持无缝原地升级。
- **环境变量重命名（如显式配置过）**：若曾设置 `P2P_HIDE_DOTFILES` 请改为 `HIDE_DOTFILES`；若曾设置 `SIGNAL_ALLOW_ALL_ORIGINS` 请改为 `ALLOW_ALL_ORIGINS`。

### 容器镜像拉取

```bash
docker pull ghcr.io/beingnoability/webrtc-p2p-server:v5.0.0-rc.1
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:v5.0.0-rc.1
# 或拉取 rc 通道最新构建（不会影响 :latest）
docker pull ghcr.io/beingnoability/webrtc-p2p-server:rc
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:rc
```
