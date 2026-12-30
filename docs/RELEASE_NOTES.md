# WebRTC Gateway Release Notes

## [v5.1.1] - 2026-12-30

> 稳定维护版本（Patch）：零线协议变更，同时更新 `:v5.1.1` 与 `:latest` 多架构容器镜像标签。完整变更日志见 [CHANGELOG.md](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/CHANGELOG.md)，各项技术实现细节见行末对应 commit 注释。

### 中文摘要

- 修复多标签页使用同一应用时因 `HttpOnly` Cookie 未跨页续用导致的图片与接口 401 问题，并支持单标签整页刷新自动恢复内网深链路径（[`cd0381b`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/cd0381b5aa6a9ddfb0203ca15de92e6526e295fc)）。
- 根治 `navigator.sendBeacon`、Firefox `about:srcdoc` 子帧与 `no-referrer` 表单提交绕过加密通道的问题，并修正 `<meta CSP>`、Worker CSP、ESM Worker `XHR`/`SSE` 与 Cookie 解析兼容边界（[`9359958`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/93599586525b58bdcad3a510d466e150f4dadee3)、[`382a2fc`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/382a2fce71268b6a40bb3e00cd67da0c76a84ee5)、[`12ef489`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/12ef489aa44cd0f1cc3c76c3bf559479410a6512)、[`4bffc71`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/4bffc71a9b10c0e1634b5b6ad06ac76809b1b7d6)、[`a24bf6f`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/a24bf6fdf2564e0d0cd94ea789823c9630375bd8)）。
- 升级悬浮状态球与门户交互：支持跨 iframe 快速拖动与最小化跨刷新记忆，走 TURN 中继时胶囊实时显示「已加密中继」，消除弹窗重叠、COI 横幅遮挡与错误文案重复（[`cd0381b`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/cd0381b5aa6a9ddfb0203ca15de92e6526e295fc)、[`fb449fc`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/fb449fc6096d881ec9a28e4c51dd0cd8bf5384f3)）。
- 加固信令、Agent 与握手安全边界：收紧 ICE/TURN 地址校验、Ed25519 密钥与 Base64URL 规范性校验、控制信道关闭清理，并修复 Docker Compose 网桥默认信任网段（[`5da7b25`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/5da7b2560b4da4e04021c2d2d36057cf7d7ffe37)、[`a30b7af`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/a30b7af07e076ee0111c15bd19c859990aae2d4c)、[`5643aa8`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/5643aa8927f8bb1bd16570cc2cf8a0b35e2216ac)、[`b3e6210`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/b3e621090d310a211b7dcda4773cefc4ddb82278)）。
- 完善运维可观测性与配置体验：TLS 证书热重载成功输出脱敏 `info` 日志，`-mint-link` 在 `stderr` 输出令牌 `jti` 便于脚本吊销，交互式配置生成器修正 Nginx 证书所见即所得输出并为 Compose 自动附带健康检查与日志轮转（[`28a9e17`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/28a9e17eee3dcd079a58c8320c7cdc0aff9b2696)、[`8f64581`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/8f645816220223e236dbc6a899aea30e598acaf5)、[`38c7eef`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/38c7eef54125164fba10e1581982e2d5e86f1316)）。
- 引入全仓零欠债代码质量棘轮并完成前后端模块化拆解，补齐三引擎 Signal Spy 防泄密回归与真实 Chrome 跨 iframe 交互测试（[`4f76bff`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/4f76bff7c2687ba38af58898a04de6a4508c547b)、[`4ac7481`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/4ac74815f8424528580e226cbc848665dc631409)、[`319838a`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/319838afc9e1b9d739d0a223cbce11261b0aff80)）。

### English Summary

- Fixed multi-tab `HttpOnly` session `401` errors by sharing RAM-only cookie resume state across same-browser Portal tabs, and added single-tab F5 deep-link recovery ([`cd0381b`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/cd0381b5aa6a9ddfb0203ca15de92e6526e295fc)).
- Closed tunnel-bypass leaks for `navigator.sendBeacon`, Firefox `about:srcdoc` child iframes, and `no-referrer` form POSTs, while hardening `<meta CSP>`, Worker CSP, ESM Worker `XHR`/`SSE`, and `Set-Cookie` parsing compatibility ([`9359958`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/93599586525b58bdcad3a510d466e150f4dadee3), [`382a2fc`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/382a2fce71268b6a40bb3e00cd67da0c76a84ee5), [`12ef489`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/12ef489aa44cd0f1cc3c76c3bf559479410a6512), [`4bffc71`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/4bffc71a9b10c0e1634b5b6ad06ac76809b1b7d6), [`a24bf6f`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/a24bf6fdf2564e0d0cd94ea789823c9630375bd8)).
- Improved SmartPill HUD and Portal UX with reliable fast dragging across cross-origin iframes, persistent minimized mode, live `Connected (Relay)` TURN status, clean modal/drawer focus handling, and non-overlapping COI and error banners ([`cd0381b`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/cd0381b5aa6a9ddfb0203ca15de92e6526e295fc), [`fb449fc`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/fb449fc6096d881ec9a28e4c51dd0cd8bf5384f3)).
- Hardened signaling, Agent, and handshake validation across ICE/TURN URIs, Ed25519/Base64URL checks, control-channel teardown, and Docker Compose bridge `trusted_proxies` defaults ([`5da7b25`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/5da7b2560b4da4e04021c2d2d36057cf7d7ffe37), [`a30b7af`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/a30b7af07e076ee0111c15bd19c859990aae2d4c), [`5643aa8`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/5643aa8927f8bb1bd16570cc2cf8a0b35e2216ac), [`b3e6210`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/b3e621090d310a211b7dcda4773cefc4ddb82278)).
- Enhanced operations ergonomics with TLS hot-reload success `info` logs, `agent -mint-link` `stderr` `jti` output for scripting `-revoke-cap`, WYSIWYG Config Generator TLS paths, and Compose healthcheck/logging defaults ([`28a9e17`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/28a9e17eee3dcd079a58c8320c7cdc0aff9b2696), [`8f64581`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/8f645816220223e236dbc6a899aea30e598acaf5), [`38c7eef`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/38c7eef54125164fba10e1581982e2d5e86f1316)).
- Introduced zero-debt code-quality ratchets, completed modular Go/TypeScript decomposition, and expanded 3-engine zero-leak and real Chrome cross-iframe regression coverage ([`4f76bff`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/4f76bff7c2687ba38af58898a04de6a4508c547b), [`4ac7481`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/4ac74815f8424528580e226cbc848665dc631409), [`319838a`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/319838afc9e1b9d739d0a223cbce11261b0aff80)).

### 容器镜像拉取 / Docker Images

```bash
docker pull ghcr.io/beingnoability/webrtc-p2p-server:v5.1.1
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:v5.1.1
# 或拉取最新稳定版 / Or pull the latest stable release tag
docker pull ghcr.io/beingnoability/webrtc-p2p-server:latest
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:latest
```
