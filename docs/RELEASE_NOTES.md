# WebRTC Gateway Release Notes

## [v5.0.2] - 2026-12-08

> 稳定维护版本（Patch）：零线协议变更，同时更新 `:v5.0.2` 与 `:latest` 多架构容器镜像标签。完整逐项变更见 [CHANGELOG.md](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/CHANGELOG.md)。

### 中文摘要

- **HTTP 请求头超限 Fail-Closed 与非 ASCII 响应头保真**：Portal `TunnelBridge` 超过 1024 条请求头不再静默截断，改为有界拒绝并返回 `HTTP 400`；Service Worker 对普通非 ASCII 响应头（含 `U+0080..U+00FF` 如 `café` 与中文/Emoji）恢复标准 UTF-8 Fetch ByteString 透传，同时保留 `Content-Disposition` RFC 5987 下载文件名归一化与 `Location` RFC 3986 ASCII 百分号编码。
- **Agent 三池独立 `ProxyCookieJar` 与确定性淘汰同步**：彻底拆分 `httpOnly`（256 / 64 KiB）、服务端 `visible`（256 / 64 KiB）与前端 JS（128 / 16 KiB）三池独立配额（可见 Cookie 洪泛永不驱逐 `HttpOnly`），同时间戳按 `createSeq` 确定性淘汰，并在服务端响应与客户端写入路径精确同步淘汰/兄弟恢复增量至浏览器 `CookieMirror`。
- **密钥空白 Fail-Closed、限流倒计时提示与定时器收敛**：`ACCESS_SECRET` / `TURN_PASS`（含 `*_FILE`）与 `SIGNAL_SECRET` 统一在 `-check` 与启动期拒绝首尾空白与控制字符；10 次认证失败锁定后 Portal 直接显示剩余等待秒数与限流/繁忙提示（并明确 COI 切换重载重输密码预期）；修复 `SignalingClient.joinTimer` 泄漏及旧连接 `onclose` 竞态。
- **数据面拷贝帧对齐与验证覆盖**：将 Go `proxyCopyBufPool` 对齐至 `protocol.DefaultChunkSize`（`32760 B`）消除 8 B 微帧分裂；新增 Chrome CDP E2E Suite 14 与 Go/TS 确定性负向单测，并同步 6 组中英文文档及 `docs/TODO.md`。

### English Summary

- **Fail-Closed `>1024` Request Header Guard & Non-ASCII Response Header Fidelity**: Portal `TunnelBridge` now fails closed with `HTTP 400` instead of silently truncating requests with `>1024` headers; Service Worker restores standard UTF-8 Fetch ByteStrings across all `U+0080+` non-ASCII response headers (including `U+0080..U+00FF` such as `café` and CJK/Emoji) while preserving RFC 6266/5987 `Content-Disposition` normalization and RFC 3986 ASCII `Location` encoding.
- **Truly Independent Split-Pool `ProxyCookieJar` & Deterministic Eviction Sync**: Separated `httpOnly` (256 / 64 KiB), server-authored `visible` (256 / 64 KiB), and client-JS (128 / 16 KiB) quotas so visible cookie floods can never evict `HttpOnly` entries; added deterministic `createSeq` tie-breaking and coherent eviction/sibling delta sync across both `SaveResponseCookies` and `ApplyClientMutations`.
- **Fail-Closed Secret Hygiene, Rate-Limit Countdown UX & Timer Lifecycle**: Extended outer-whitespace and control-character Fail-Closed validation to `ACCESS_SECRET` and `TURN_PASS` (`*_FILE`, env, CLI, `-check`, and `agent.New()`); surfaced remaining lockout seconds on `RATE_LIMITED`, distinct `OFFER_RATE_LIMITED`/`AGENT_BUSY` notices, and clearer COI reload copy in Portal; fixed `SignalingClient.joinTimer` leaks and stale `onclose` races.
- **Stream Frame Alignment & Regression Coverage**: Aligned Go `proxyCopyBufPool` to `protocol.DefaultChunkSize` (`32760 B`) to eliminate 8-byte trailing micro-frames; added Chrome CDP E2E Suite 14, deterministic Go/TS negative tests, and synchronized 6 bilingual guide pairs plus `docs/TODO.md`.

### 容器镜像拉取 / Docker Images

```bash
docker pull ghcr.io/beingnoability/webrtc-p2p-server:v5.0.2
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:v5.0.2
# 或拉取最新稳定版 / Or pull the latest stable release tag
docker pull ghcr.io/beingnoability/webrtc-p2p-server:latest
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:latest
```
