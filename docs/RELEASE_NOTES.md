# WebRTC Gateway Release Notes

## [v5.1.0] - 2026-12-19

> 稳定功能版本（Minor）：零线协议变更，同时更新 `:v5.1.0` 与 `:latest` 多架构容器镜像标签。完整变更日志见 [CHANGELOG.md](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/CHANGELOG.md)，各项技术实现细节见行末对应 commit 注释。

### 中文摘要

- 新增生产可观测性与守护进程集成能力：支持 `log/slog` 文本与 JSON 结构化日志、`-ready-file` 就绪通知、`-exit-on-stdin-eof` 托管退出、分组 `-h` 帮助输出，以及扩展后的 Prometheus 指标（[`8160bb8`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/8160bb874673556d0dc504d9e5b6d8f4cfee5eb9)、[`ea99576`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/ea99576804515eac32d7fcb1e853ffa6f66e4731)）。
- 新增一键生产部署模板与解耦容器编排：提供 `deploy/` 下的 Nginx、Caddy 与加固 systemd 模板，`docker-compose.yml` 支持 `--profile server` / `--profile agent` 分端启动与 `secrets` 凭据文件挂载，并为发布产物附带 SBOM 与构建溯源证明（[`5e9f483`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/5e9f4833445e39f194fe2ff887701fce413e8129)）。
- 升级访客端与分享体验：分享弹窗新增纯本地生成的 SVG 二维码，访客模式下状态胶囊默认收起技术诊断信息，能力链接刷新时给出更清晰的提示引导（[`7649476`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/7649476f805169005c1792ff6384223f3e0c7ae2)）。
- 交互式配置生成器全面解耦为「3 种角色（两端一起 / 仅信令 / 仅 Agent）× 2 种深度（大白话向导 / 运维完整版）」，支持无密钥安全交接链接、默认脱敏通用 Agent 模板与全部 `v5.1` 运维参数，并统一重命名配置字典为 `configuration.md`（[`0c63474`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/0c634741b1dd45df62c4acc03d421fe2689866a3)、[`9f481e1`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/9f481e1a517bb1ae77165b1beafa114b1d66a05e)、[`0805b28`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/0805b2800b9b4a6f6f28a4e92e43450e2b27d3b4)）。
- 根治新标签页表单与链接逃逸泄密：同源 `<form target="_blank">`、Shadow DOM 表单/链接与修饰键点击现均经安全门户弹窗或页内流式提交处理，杜绝业务路径或表单体经 WebKit 等跨站引擎直击公网信令端（[`2c3d82e`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/2c3d82ef109465f3ba97e080638ad16e6b359ea0)）。
- 修复 Firefox 下路径级 CSP 与严格 `default-src 'none'` 拦截网关合成资源的问题，并修正页面卸载时 WebSocket 同步派发关闭事件引发的前端未捕获异常（[`2c3d82e`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/2c3d82ef109465f3ba97e080638ad16e6b359ea0)、[`d832c43`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/d832c43b027b5a09365dc48d045b726a835d073c)）。
- 完成前端与测试架构重构：ESM Worker 启动更精简，Service Worker 与 Portal 核心拆分为高内聚低耦合模块，并补齐 Chromium / Firefox / WebKit 三引擎实机冒烟与移动端无障碍回归验证（[`e524eef`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/e524eefc57af2858601aba5cd77cc69f3270db80)、[`4eb516d`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/4eb516d84dc06cb4a10d4102d13c80bc2dfdb37d)、[`bff3e99`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/bff3e9945b4571dfb9d0d6d290c6d8f92b5b8860)、[`531be30`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/531be307573d074fcb861a7a1ce3c3717b5f0c88)）。

### English Summary

- Added production observability and daemon lifecycle features: `log/slog` text/JSON structured logging, `-ready-file` readiness signaling, `-exit-on-stdin-eof` supervisor shutdown, grouped `-h` CLI help, and extended Prometheus metrics ([`8160bb8`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/8160bb874673556d0dc504d9e5b6d8f4cfee5eb9), [`ea99576`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/ea99576804515eac32d7fcb1e853ffa6f66e4731)).
- Added ready-to-use deployment templates (`deploy/` Nginx, Caddy, and hardened systemd units), decoupled `docker-compose.yml` `--profile server` / `--profile agent` with file-based secrets support, and SBOM + build provenance attestations on releases ([`5e9f483`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/5e9f4833445e39f194fe2ff887701fce413e8129)).
- Improved visitor and sharing UX with locally rendered CSP-safe SVG QR codes in the Share Modal, collapsed SmartPill diagnostics by default for capability guests, and clearer reload hints for capability links ([`7649476`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/7649476f805169005c1792ff6384223f3e0c7ae2)).
- Decoupled the Interactive Config Generator into 3 roles (Both / Signaling Only / Agent Only) × 2 views (Guided Wizard / Full Ops) with secret-free handoff links, default-redacted generic Agent templates, full `v5.1` ops parameters, and renamed the configuration reference to `configuration.md` ([`0c63474`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/0c634741b1dd45df62c4acc03d421fe2689866a3), [`9f481e1`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/9f481e1a517bb1ae77165b1beafa114b1d66a05e), [`0805b28`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/0805b2800b9b4a6f6f28a4e92e43450e2b27d3b4)).
- Eliminated bare-sandbox top-level tab and signaling leaks across Chromium, Firefox, and WebKit for same-origin `<form target="_blank">`, Shadow DOM forms/links, and modifier-key activations by routing GETs through Portal popups and streaming POSTs cleanly in-frame ([`2c3d82e`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/2c3d82ef109465f3ba97e080638ad16e6b359ea0)).
- Fixed Firefox blocking Service Worker–synthesized resources under path-scoped or strict `default-src 'none'` CSPs and eliminated spurious synchronous WebSocket `CloseEvent` errors during page unload ([`2c3d82e`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/2c3d82ef109465f3ba97e080638ad16e6b359ea0), [`d832c43`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/d832c43b027b5a09365dc48d045b726a835d073c)).
- Streamlined ESM Worker bootstrapping, modularized the Service Worker and Portal codebases, and expanded automated verification with Chromium/Firefox/WebKit cross-engine smoke tests and mobile/a11y regressions ([`e524eef`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/e524eefc57af2858601aba5cd77cc69f3270db80), [`4eb516d`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/4eb516d84dc06cb4a10d4102d13c80bc2dfdb37d), [`bff3e99`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/bff3e9945b4571dfb9d0d6d290c6d8f92b5b8860), [`531be30`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/531be307573d074fcb861a7a1ce3c3717b5f0c88)).

### 容器镜像拉取 / Docker Images

```bash
docker pull ghcr.io/beingnoability/webrtc-p2p-server:v5.1.0
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:v5.1.0
# 或拉取最新稳定版 / Or pull the latest stable release tag
docker pull ghcr.io/beingnoability/webrtc-p2p-server:latest
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:latest
```
