# WebRTC Gateway Release Notes

## [v5.0.5] - 2026-12-18

> 稳定维护版本（Patch）：零线协议变更，同时更新 `:v5.0.5` 与 `:latest` 多架构容器镜像标签。完整变更日志见 [CHANGELOG.md](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/CHANGELOG.md)，各项技术实现细节见行末对应 commit 注释。

### 中文摘要

- 修复 Safari/WebKit 并发启动同地址 Web Worker 时请求绕过隧道导致 404 泄漏的问题，Home Assistant 等并发 Worker 应用现可正常加载（[`2753af3`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/2753af3493237bb2a5080679c3bc73d850262633)）。
- 修复 Firefox 下部分 `POST` 请求体丢失为 0 字节、入口控制台报错 `sw.js:8` 以及应用调用强制刷新后脱离隧道的问题，强刷恢复同时保留页面 `#hash` 路由（[`2753af3`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/2753af3493237bb2a5080679c3bc73d850262633)、[`e0cee27`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/e0cee272894a66a8c55ea270fd9586c5f6b300ca)）。
- 强化沙箱与上传可靠性：`<object>`/`<embed>` 全面改用严格白名单并遵循上游 `frame-ancestors` 限制，拦截非法控制字符 Cookie 避免卡死标签页，并防止中止中的分块上传被错误提交为截断请求（[`2753af3`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/2753af3493237bb2a5080679c3bc73d850262633)）。
- 修复 Portal 断线时密码弹窗可能残留卡死以及键盘 Tab/Escape 绕过公钥不匹配红屏警告的问题，完善弹窗焦点隔离与无障碍交互（[`2753af3`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/2753af3493237bb2a5080679c3bc73d850262633)）。
- 加固 Go 后端安全性与稳定性：限制非 Owner 访客通过 WebDAV `Destination` 探测内网真实源站、完善 WebSocket 失败回滚与信令优雅关停，并收紧多路复用锁顺序及 TURN 参数校验（[`e0cee27`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/e0cee272894a66a8c55ea270fd9586c5f6b300ca)）。
- 优化 CI/Docker 构建与测试稳定性：CI 新增单架构 Docker 构建校验、修复 `docker-compose.yml` Agent 健康检查覆盖及浏览器 E2E 启动超时问题，并同步双语反代/兼容性指南与配置生成器校验（[`5fc9415`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/5fc941574b88b717cc1562a9de564ee48e297360)、[`515a1b4`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/515a1b4d79ec8899dbc5c59abc1d73fca1bc8ffc)、[`4e81d2a`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/4e81d2a009290c151c6342e656414575306eb246)）。

### English Summary

- Fixed Safari/WebKit concurrent identical-URL Web Workers bypassing the tunnel and leaking 404s to the signaling server so worker-heavy apps like Home Assistant load cleanly ([`2753af3`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/2753af3493237bb2a5080679c3bc73d850262633)).
- Fixed Firefox `POST` request bodies being silently emptied, `sw.js:8` entry console errors, and forced hard reloads escaping tunnel control while preserving `#hash` routes on recovery ([`2753af3`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/2753af3493237bb2a5080679c3bc73d850262633), [`e0cee27`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/e0cee272894a66a8c55ea270fd9586c5f6b300ca)).
- Hardened sandbox security and upload integrity with a strict `<object>`/`<embed>` allowlist honoring upstream `frame-ancestors`, control-character cookie sanitization preventing tab lockups, and proper error aborting so cancelled chunked uploads never commit truncated payloads ([`2753af3`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/2753af3493237bb2a5080679c3bc73d850262633)).
- Fixed Portal authentication modals getting stuck across disconnects and keyboard navigation bypassing the TOFU key-mismatch red screen, improving dialog focus isolation and accessibility ([`2753af3`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/2753af3493237bb2a5080679c3bc73d850262633)).
- Hardened Go backend security and reliability by confining real target origin WebDAV `Destination` headers strictly to Owner sessions, improving WebSocket failure cookie rollback and graceful signaling shutdown, and tightening mux lock order and TURN validation ([`e0cee27`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/e0cee272894a66a8c55ea270fd9586c5f6b300ca)).
- Improved CI/Docker and test reliability by adding CI Docker build verification, fixing the `docker-compose.yml` Agent healthcheck override and Chrome CDP startup timeouts, and synchronizing bilingual reverse-proxy/compatibility guides and Config Generator validation ([`5fc9415`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/5fc941574b88b717cc1562a9de564ee48e297360), [`515a1b4`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/515a1b4d79ec8899dbc5c59abc1d73fca1bc8ffc), [`4e81d2a`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/4e81d2a009290c151c6342e656414575306eb246)).

### 容器镜像拉取 / Docker Images

```bash
docker pull ghcr.io/beingnoability/webrtc-p2p-server:v5.0.5
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:v5.0.5
# 或拉取最新稳定版 / Or pull the latest stable release tag
docker pull ghcr.io/beingnoability/webrtc-p2p-server:latest
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:latest
```
