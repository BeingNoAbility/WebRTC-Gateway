# WebRTC Gateway Release Notes

## [v5.0.0-rc.1] - 2026-11-29

> 候选发布版本（Release Candidate / pre-release）：`v5.0.0` 正式版前的收口候选，预发布标签不移动 `:latest`（可通过 `:v5.0.0-rc.1` 或 `:rc` 拉取）。完整逐项变更见 [CHANGELOG.md](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/CHANGELOG.md)。

### 中文摘要

- **零客户端 P2P 端到端直连**：访客用标准 Chrome / Edge / Safari / Firefox 打开门户或临时分享链接即可直连内网 HTTP / HTTPS / WebSocket 服务与只读文件，信令服务器绝不中继业务数据。
- **跨浏览器与应用兼容加固**：支持按需跨源隔离（`SharedArrayBuffer` / 多线程 WASM）、WebDAV `Destination` 改写与严格子路径禁锢、Firefox/WebKit 原生表单 POST、Gecko `keepalive` 防绕过、RFC 5987 附件名回退、Safari 17–26.x 流式分块回退与同标签刷新 Cookie 续用。
- **更友好的访客交互与运维体验**：Portal 新增居中连接/报错状态卡片与首页中英一键切换、SW 导航错误页升级为双语卡片、不支持 SW 的浏览器即时提示（避免 15 秒黑屏等待）；服务端补齐 64 并发 WebSocket 上限、限频脱敏排障日志与启动摘要，配置生成器修复 systemd 路径/权限并拆出 Tier 1 双证书 Nginx 模板。
- **安全基线与多平台交付**：基于 Ed25519 身份验签、DTLS 内 RFC 9383 SPAKE2+ 双向认证、跨站双域沙箱与 Go `os.Root` 只读适配器；提供 6 平台 `CGO_ENABLED=0` 静态归档与非特权多架构容器镜像（附 SBOM 与 Provenance）。

### English Summary

- **Zero-Client P2P End-to-End Tunnel**: Visitors open a standard Chrome, Edge, Safari, or Firefox link to reach intranet HTTP / HTTPS / WebSocket apps and read-only files directly — signaling never relays application traffic.
- **Cross-Browser & Web Standards Hardening**: On-demand Cross-Origin Isolation (`SharedArrayBuffer` / threaded WASM), WebDAV `Destination` rewriting with strict subpath confinement, Firefox/WebKit native form POST, Gecko `keepalive` protection, RFC 5987 filename fallback, Safari 17–26.x chunked stream fallback, and same-tab reload cookie resume.
- **Polished Visitor UX & Operations**: Centered Portal connecting/error cards with one-click ZH/EN switching, bilingual zero-script SW navigation error pages, instant error feedback on SW-blocked browsers (no 15 s blank hang), server-side 64-WS concurrency enforcement, rate-limited sanitized ops logs, and fixed Config Generator systemd / Tier 1 dual-cert Nginx output.
- **Security & Packaging**: Persistent Ed25519 identity, in-DTLS RFC 9383 SPAKE2+ auth, cross-site dual-domain sandboxing, and `os.Root` static serving; shipped as 6-platform static archives and non-root multi-arch container images with SBOM and provenance.

### 容器镜像拉取 / Docker Images

```bash
docker pull ghcr.io/beingnoability/webrtc-p2p-server:v5.0.0-rc.1
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:v5.0.0-rc.1
# 或拉取 rc 通道最新构建 / Or pull the rc channel tag (does not move :latest)
docker pull ghcr.io/beingnoability/webrtc-p2p-server:rc
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:rc
```
