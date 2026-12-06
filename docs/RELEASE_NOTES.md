# WebRTC Gateway Release Notes

## [v5.0.1] - 2026-12-07

> 稳定维护版本（Patch）：零线协议变更，同时更新 `:v5.0.1` 与 `:latest` 多架构容器镜像标签。完整逐项变更见 [CHANGELOG.md](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/CHANGELOG.md)。

### 中文摘要

- **19 架构路由与老旧设备预编译支持**：GitHub Releases 预编译静态包（`CGO_ENABLED=0`）由 6 个扩展至 **19 个**，新增 `linux_386`、`linux_armv7/v6/v5`、`linux_mipsle_softfloat` / `mips_softfloat` / `mips64_softfloat` / `mips64le_softfloat`（适配 MT7621 / AR9331 等无 FPU OpenWrt 路由器）、`linux_riscv64`、`linux_loong64`、`freebsd_amd64/arm64`（pfSense / OPNsense / TrueNAS CORE）及 `windows_386`，并纳入 CI 持续交叉编译守卫。
- **浏览器沙箱安全与兼容性加固**：SW CSP 改写不再将 `script-src 'none'` / `default-src 'none'` 放宽为 `'self'`（仅放行精确双网关脚本 URL 或每响应随机 128-bit `nonce`）；在 Chromium / WebKit 主线程 Fail-Closed 拦截同源同步 XHR 消除信令泄漏；为隧道断连 `502/503/504` 注入防伪造内部标记恢复 SSE 自动重连与未确认 Cookie 保护；Portal 分享弹窗默认勾选「仅只读」。
- **压缩与进度协议补齐**：Agent 新增零传递依赖纯 Go `zstd` 非协商解压（复用 1024× 炸弹守卫）；透明隧道 Gzip 在正文未改写时保留明文 `Content-Length` 恢复下载进度；SW 为上游 `Z_SYNC_FLUSH` 无尾 Gzip 流补齐有界 `deflate-raw` 回退与 `FHCRC` 强校验。
- **服务端与 CLI Fail-Closed 加固**：消除 HTTP/2 响应携带 `Connection`/`Upgrade` 导致的 `PROTOCOL_ERROR`；在 `-check`/启动/热重载全链路校验 TLS 证书有效期与配置源 SAN；收紧 `-addr`/`-metrics-addr` 端口碰撞、`-static` 资产完整性、`-revoke-cap` 零密钥生成、RFC 7065 TURN URI、`-portal-url` 严格源与 JSON `-health` 校验。

### English Summary

- **19-Target Prebuilt Binaries for Routers, Legacy & BSD Hosts**: Expanded zero-dependency static GitHub Release archives (`CGO_ENABLED=0`) from 6 to **19** targets — adding `linux_386`, `linux_armv7/v6/v5`, `linux_mipsle_softfloat` / `mips_softfloat` / `mips64_softfloat` / `mips64le_softfloat` (safe on FPU-less OpenWrt/Padavan/EdgeRouter devices), `linux_riscv64`, `linux_loong64`, `freebsd_amd64/arm64` (pfSense/OPNsense/TrueNAS CORE), and `windows_386`, guarded continuously by CI cross-compilation.
- **Browser Sandbox Security & Compatibility Hardening**: SW CSP rewriting never widens `script-src 'none'` / `default-src 'none'` to `'self'` (permitting only exact gateway script URLs or a per-response 128-bit WebCrypto `nonce`); Fail-Closed blocks same-origin main-thread sync XHR on Chromium/WebKit to prevent signaling cookie/path leakage; marks gateway outage `502/503/504` responses to restore SSE `Last-Event-ID` reconnect and cookie retention; defaults Portal Share Modal to read-only.
- **Compression & Progress Parity**: Added bounded pure-Go non-negotiated upstream `zstd` decompression on Agent, preserved plaintext `Content-Length` across transparent tunnel gzip when bodies are unmodified, and added bounded RFC 1952 (with `FHCRC` CRC16) `Z_SYNC_FLUSH` gzip fallback in SW.
- **Signaling & CLI Fail-Closed Hardening**: Guarded HTTP/1.1 `Connection`/`Upgrade` headers against HTTP/2 `PROTOCOL_ERROR`; enforced leaf TLS expiry and SAN checks on `-check`, startup, and hot-reload; tightened `-addr`/`-metrics-addr` port collision, `-static` asset checks, pre-keygen `-revoke-cap`, RFC 7065 TURN URI normalization, `-portal-url` origin checks, and JSON `-health` validation.

### 容器镜像拉取 / Docker Images

```bash
docker pull ghcr.io/beingnoability/webrtc-p2p-server:v5.0.1
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:v5.0.1
# 或拉取最新稳定版 / Or pull the latest stable release tag
docker pull ghcr.io/beingnoability/webrtc-p2p-server:latest
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:latest
```
