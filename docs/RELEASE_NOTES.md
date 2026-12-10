# WebRTC Gateway Release Notes

## [v5.0.3] - 2026-12-10

> 稳定维护版本（Patch）：零线协议变更，同时更新 `:v5.0.3` 与 `:latest` 多架构容器镜像标签。完整变更日志见 [CHANGELOG.md](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/CHANGELOG.md)，各项技术实现细节见行末对应 commit 注释。

### 中文摘要

- 修复分享链接列表条数过多或含特殊字符时可能断开管理连接，以及离线吊销链接后旧会话 Cookie 未立即失效的问题（[`57d0286`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/57d0286256b577676a8f95ec838144cc5d5875d2)）。
- 修复 `agent -check` 在只读目录会尝试写盘或残留 `.lock` 文件，以及 YAML 将连接数上限设为 `0` 时未报错拦截的问题（[`57d0286`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/57d0286256b577676a8f95ec838144cc5d5875d2)）。
- 修复视频拖动 / 断点续传（Range 请求）与压缩响应冲突，以及请求报 400 / 502 时浏览器侧 Cookie 状态不同步的问题（[`2ddad4d`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/2ddad4d500ef58dd49a8f245c9b1a3a2b28e6473)）。
- 修复 WebSocket 建连后立即关闭丢失自定义状态码、对端失联超时误报正常关闭，以及重连取消与 Cookie 同步边界问题（[`0ccfaa9`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/0ccfaa92cff7ad6c26438166d3c4c0e0c24828f1)）。
- 修复启用脚本沙箱 CSP 的应用无法正常渲染、静态目录页切换子目录卡顿、下载重定向受限及部分刷新后自动恢复失败的问题（[`0ccfaa9`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/0ccfaa92cff7ad6c26438166d3c4c0e0c24828f1)）。
- 对齐交互式配置生成器的密钥/端口校验与非 443 端口 Caddy 提示，并同步中英文文档（[`eb4ef46`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/eb4ef46ff9d23fc39738e30826544eeefa31b07e)、[`41d798a`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/41d798ab7c2695cdc6030013b1bf37855bcd352c)）。

### English Summary

- Fixed owner sessions dropping when listing many share links (or links with special characters) and ensured offline-revoked links clear cached session cookies immediately ([`57d0286`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/57d0286256b577676a8f95ec838144cc5d5875d2)).
- Fixed `agent -check` writing probe or `.lock` files on read-only volumes and enforced validation errors when YAML sets stream/connection limits to `0` ([`57d0286`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/57d0286256b577676a8f95ec838144cc5d5875d2)).
- Fixed media seeking / partial-range requests colliding with compressed upstream responses and kept browser cookie state in sync on 400 / 502 errors ([`2ddad4d`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/2ddad4d500ef58dd49a8f245c9b1a3a2b28e6473)).
- Fixed fast WebSocket close codes being lost right after handshake, silent-peer close timeouts reporting clean closure, and reconnect/cookie-sync edge cases ([`0ccfaa9`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/0ccfaa92cff7ad6c26438166d3c4c0e0c24828f1)).
- Fixed apps using script-enabled sandbox CSPs failing to render, sluggish static directory browsing, relative/same-origin download redirects, and sandbox reload recovery ([`0ccfaa9`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/0ccfaa92cff7ad6c26438166d3c4c0e0c24828f1)).
- Aligned interactive Config Generator secret/port validation and non-443 Caddy guidance with Go binaries and updated bilingual documentation ([`eb4ef46`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/eb4ef46ff9d23fc39738e30826544eeefa31b07e), [`41d798a`](https://github.com/BeingNoAbility/WebRTC-Gateway/commit/41d798ab7c2695cdc6030013b1bf37855bcd352c)).

### 容器镜像拉取 / Docker Images

```bash
docker pull ghcr.io/beingnoability/webrtc-p2p-server:v5.0.3
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:v5.0.3
# 或拉取最新稳定版 / Or pull the latest stable release tag
docker pull ghcr.io/beingnoability/webrtc-p2p-server:latest
docker pull ghcr.io/beingnoability/webrtc-p2p-agent:latest
```
