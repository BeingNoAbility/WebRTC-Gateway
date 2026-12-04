# WebRTC Gateway Release Notes

## [v5.0.0] - 2026-12-04

> 正式稳定版本（GA）：本版本同时更新 `:v5.0.0` 与 `:latest` 多架构容器镜像标签。完整逐项变更见 [CHANGELOG.md](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/CHANGELOG.md)。

### 中文摘要

- **零客户端 P2P 端到端直连**：访客用标准 Chrome / Edge / Safari / Firefox 打开门户或临时分享链接即可直连内网 HTTP / HTTPS / WebSocket 服务与只读文件，信令服务器只负责撮合连接，绝不中继业务流量或接触访问口令。
- **跨浏览器引擎与应用兼容加固**：支持按需跨源隔离（`SharedArrayBuffer` / 多线程 WASM）、WebDAV `Destination` 改写与严格子路径禁锢、Firefox / WebKit 原生表单 POST、Gecko `keepalive` 防绕过、RFC 5987 附件名回退、Safari 17–26.x 流式分块回退、非协商 `br`/`deflate` 有界解压、`window.cookieStore` 虚拟化与同标签刷新 Cookie 续用。
- **访客交互与运维排障升级**：Portal 新增居中连接/报错状态卡片与首页中英一键切换、SW 导航错误页升级为双语零脚本卡片、不支持 SW 的浏览器即时提示（避免 15 秒黑屏等待）；Go 服务端强制每会话 64 条 WebSocket 并发上限、引入单调时钟限频脱敏排障日志与 `-metrics-addr` 启动端口冲突快速失败；配置生成器修复 systemd 路径/权限并拆出 Tier 1 双证书 Nginx 模板。
- **安全基线与多平台交付**：基于持久化 Ed25519 身份验签、DTLS 内 RFC 9383 SPAKE2+ 双向认证、跨站双域沙箱与 Go `os.Root` 只读适配器；提供 6 平台 `CGO_ENABLED=0` 静态归档（独立顶层目录，含 `SHA256SUMS.txt`）与非特权多架构容器镜像（附 SBOM 与 Provenance）。

### English Summary

- **Zero-Client P2P End-to-End Tunnel**: Visitors open a standard Chrome, Edge, Safari, or Firefox link to reach intranet HTTP / HTTPS / WebSocket apps and read-only files directly — signaling only brokers connections and never relays payloads or sees access passwords.
- **Cross-Browser & Web Standards Hardening**: On-demand Cross-Origin Isolation (`SharedArrayBuffer` / threaded WASM), WebDAV `Destination` rewriting with strict subpath confinement, Firefox/WebKit native form POST, Gecko `keepalive` protection, RFC 5987 filename fallback, Safari 17–26.x chunked stream fallback, bounded non-negotiated `br`/`deflate` decompression, `window.cookieStore` virtualization, and same-tab reload cookie resume.
- **Visitor UX & Operations Hardening**: Centered Portal connecting/error cards with one-click ZH/EN switching, zero-script bilingual SW navigation error cards, instant error feedback on SW-blocked browsers (no 15 s blank hang), server-side 64-WS concurrency cap, monotonic rate-limited sanitized operational logs, fail-fast `-metrics-addr` binding, and fixed Config Generator systemd / Tier 1 dual-cert Nginx templates.
- **Security & Multi-Platform Delivery**: Persistent Ed25519 identity verification, in-DTLS RFC 9383 SPAKE2+ mutual auth, cross-site dual-domain sandboxing, and `os.Root` read-only file serving; shipped as 6-platform static archives (clean top-level folder + `SHA256SUMS.txt`) and non-root multi-arch container images with SBOM and provenance.

### 容器镜像拉取 / Docker Images

```bash
docker pull ghcr.io/beingnoability/webrtc-p2p-server:v5.0.0
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:v5.0.0
# 或拉取最新稳定版 / Or pull the latest stable release tag
docker pull ghcr.io/beingnoability/webrtc-p2p-server:latest
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:latest
```
