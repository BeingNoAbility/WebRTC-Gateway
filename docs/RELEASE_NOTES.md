# WebRTC Gateway Release Notes

## [v5.0.4] - 2026-12-18

> 稳定维护版本（Patch）：零线协议变更，同时更新 `:v5.0.4` 与 `:latest` 多架构容器镜像标签。完整变更日志见 [CHANGELOG.md](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/CHANGELOG.md)，各项技术实现细节见行末对应 commit 注释。

### 中文摘要

- 修复应用通过 `<object>` / `<embed>` 加载图标或文档时在 Chrome、Firefox、Safari 下绕过隧道并可能向信令服务器泄漏路径的问题，现可正常安全渲染（[`1a1375b`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/1a1375b6f32ee6356a9bec36d85b4bc98ece476b)）。
- 修复 WebDAV 根路径部署下跨源 `COPY` / `MOVE` `Destination` 校验缺口，非法跨源目标现一律返回 `403` 拦截（[`eb0bb35`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/eb0bb3558b140950b37fcf90c6551760067c004c)）。
- 修复 Firefox 主线程同步 XHR 导致页面冻结及超时误报 Service Worker 驱逐的问题，三引擎主线程统一安全拦截并保持 Web Worker 同步请求可用（[`1a1375b`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/1a1375b6f32ee6356a9bec36d85b4bc98ece476b)）。
- 修复 Service Worker 驱逐与断线同时发生时界面可能卡在空白态、Portal 弹窗开启时与内嵌应用争抢键盘焦点，以及离屏链接点击导航失效的问题（[`1a1375b`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/1a1375b6f32ee6356a9bec36d85b4bc98ece476b)）。
- 增强 `agent -revoke-cap` 命令提示，明确输出实际生效的状态文件路径并对新建文件或未找到对应链接 ID 的情况给出告警（[`eb0bb35`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/eb0bb3558b140950b37fcf90c6551760067c004c)）。
- 同步更新中英文浏览器兼容性、安全架构、Agent 配置指南及 `v5.1` 演进待办文档（[`b459cd9`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/b459cd99ab2706941ef66cf5a05b79181963a985)）。

### English Summary

- Fixed `<object>` / `<embed>` icons and embedded resources bypassing the tunnel and leaking paths to the signaling server across Chrome, Firefox, and Safari so they now render safely through the tunnel ([`1a1375b`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/1a1375b6f32ee6356a9bec36d85b4bc98ece476b)).
- Fixed WebDAV `COPY` / `MOVE` `Destination` validation on root-path targets so cross-origin destinations are always rejected fail-closed with HTTP `403` ([`eb0bb35`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/eb0bb3558b140950b37fcf90c6551760067c004c)).
- Fixed Firefox main-thread synchronous XHR freezing the Portal and triggering false Service Worker eviction errors, enforcing uniform main-thread blocking across all engines while keeping Web Worker sync XHR working ([`1a1375b`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/1a1375b6f32ee6356a9bec36d85b4bc98ece476b)).
- Fixed recovery stalls when Service Worker eviction coincides with disconnects, keyboard focus contention between Portal dialogs and embedded apps, and detached anchor link clicks ([`1a1375b`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/1a1375b6f32ee6356a9bec36d85b4bc98ece476b)).
- Improved `agent -revoke-cap` CLI feedback by printing the resolved state file path and warning when creating a new state file or revoking an unknown capability ID ([`eb0bb35`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/eb0bb3558b140950b37fcf90c6551760067c004c)).
- Synchronized bilingual browser compatibility, security, Agent configuration, and `v5.1` roadmap documentation ([`b459cd9`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/b459cd99ab2706941ef66cf5a05b79181963a985)).

### 容器镜像拉取 / Docker Images

```bash
docker pull ghcr.io/beingnoability/webrtc-p2p-server:v5.0.4
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:v5.0.4
# 或拉取最新稳定版 / Or pull the latest stable release tag
docker pull ghcr.io/beingnoability/webrtc-p2p-server:latest
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:latest
```
