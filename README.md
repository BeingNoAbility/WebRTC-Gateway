<p align="center">
  <img src="assets/logo-banner.svg" alt="Zero-Client WebRTC P2P Gateway Banner" width="820">
</p>

# Zero-Client P2P WebRTC Intranet Penetration Gateway

### 浏览器端零客户端依赖的 P2P WebRTC 端到端内网穿透网关

<p align="center">
  <a href="README.md"><b>简体中文</b></a> · <a href="README_en.md"><b>English</b></a> · <a href="https://beingnoability.github.io/WebRTC-Gateway/guide/config-generator"><b>交互式配置生成器 (Config Generator)</b></a> · <a href="https://beingnoability.github.io/WebRTC-Gateway/"><b>官方文档站 (Docs)</b></a>
</p>

[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go)](https://go.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-7.x-3178C6?logo=typescript)](https://www.typescriptlang.org/)
[![WebRTC](https://img.shields.io/badge/WebRTC-Pion%20v4-FF6B6B?logo=webrtc)](https://github.com/pion/webrtc)
[![Docker](https://img.shields.io/badge/Docker-Multi--Arch-2496ED?logo=docker)](https://github.com/BeingNoAbility/WebRTC-Gateway/pkgs/container/webrtc-p2p-server)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions)](https://github.com/BeingNoAbility/WebRTC-Gateway/actions/workflows/ci.yml)
[![Sponsor](https://img.shields.io/badge/Sponsor-%E7%88%B1%E5%8F%91%E7%94%B5-946CE6?logo=githubsponsors&logoColor=white)](https://afdian.com/a/BeingNoAbility)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Sponsor-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/beingnoability)

> [!IMPORTANT]
> **版本状态**：当前为 **v5.1.0** 正式稳定版本（GA）。版本亮点见 [发布说明](docs/RELEASE_NOTES.md)，完整变更记录见 [CHANGELOG](CHANGELOG.md)。

---

## 为什么选择 WebRTC Gateway？

| 方案分类 | 代表工具 | 访客需装客户端？ | 流量经过公网服务器？ | 支持协议 | 部署前提 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **公网端口中继** | FRP / Ngrok / Cloudflare Tunnel | 否 | **是**（受中继带宽与隐私限制） | HTTP / WS / TCP / UDP | 需公网中继带宽与反代 |
| **虚拟局域网 VPN** | Tailscale / WireGuard / ZeroTier | **是**（需装 App 或虚拟网卡） | 多数直连（受限网络走中继） | 任意 IP / TCP / UDP | 每台访客设备均需登录组网 |
| **WebRTC Gateway** | 本项目 | **否**（标准浏览器打开链接即用） | **否**（信令仅撮合，数据 P2P 直连） | **HTTP / HTTPS / WebSocket** 与静态文件 | 公网轻量信令 + 域名 HTTPS；双端对称 NAT 时可选自建 TURN 仅转发密文 |

---

## 适合 / 不适合哪些场景？

- **非常适合**：
  - 远程打开家里的 **NAS / HomeLab Web 面板**、照片/影音库、智能家居、WebDAV 或局域网管理后台；
  - 零安装把某个内网 Web 服务或只读文件目录通过**限时、限路径、可随时撤销的链接**临时分享给家人、朋友或同事，无需透露主密码；
  - 希望省去公网服务器高额流量费，且不愿让云端中继服务器解密或缓存业务数据。
- **不适合**：
  - 原生非 Web 协议（如原生 SSH、RDP、数据库 TCP 端口、UDP 游戏联机——这类场景请使用 WireGuard / Tailscale）；
  - 面向海量陌生人公开访问的站点（需要搜索引擎收录、公开 CDN 缓存）；
  - 浏览器无法直连、且你不打算部署自建 TURN 服务器的严格双端对称 NAT / 禁 UDP 企业内网。

---

## 核心特性速览

- **零客户端**：访客用 Chrome、Edge、Safari、Firefox 等标准浏览器打开链接即可访问，无需安装软件、插件或根证书（详见[浏览器兼容性](docs/guide/browser-compatibility.md)）。
- **P2P 端到端直连**：浏览器与内网 Agent 直接建立加密通道，信令服务器只负责牵线搭桥，不转发也不解密业务流量（详见[系统架构](docs/guide/architecture.md)）。
- **访问口令不经过服务器**：口令仅在端到端加密通道内双向验证，即使信令服务器被攻破也拿不到口令或其可离线破解的校验值（详见[安全模型](docs/guide/security.md)）。
- **浏览器内一键发分享链接**：管理员连接后，点右下角状态浮球即可在网页里一键生成限定路径、默认只读、限时、可随时撤销的访客链接，也支持命令行离线签发（CLI `-mint-link` 需显式加 `-mint-readonly` 收紧只读）。
- **应用中立与独立沙箱**：原样代理现有 HTTP / WebSocket 服务，无需改造业务应用；每个内网服务运行在独立沙箱中，Cookie 与本地存储不会串站（详见[Agent 配置](docs/guide/configuration.md)）。
- **安全的只读文件分享**：一条命令即可分享单个文件或目录（`-file` / `-dir`），默认只读，并拒绝软链接越界与隐藏文件（详见[文件服务器](docs/guide/file-server.md)）。
- **单文件部署**：信令服务器已内嵌全部前端静态资源，一个二进制文件或容器镜像即可运行（详见[生产部署](docs/guide/deployment.md)）。

---

## 界面与工具预览

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="assets/portal-connected.png" alt="Portal P2P 直连界面与状态浮球">
      <p align="center"><sub>浏览器 P2P 直连内网控制台：右下角状态浮球实时显示延迟、速率、身份校验指纹与快捷操作</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="assets/portal-share.png" alt="浏览器内一键创建限时只读分享链接">
      <p align="center"><sub>在浏览器内一键签发限时、限路径、只读访客分享链接，并随时查看和撤销活跃链接</sub></p>
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <img src="assets/config-generator.png" alt="交互式配置生成器" width="880">
      <p align="center"><sub>交互式配置生成器：按域名与 HTTPS 方式点选，在浏览器本地直接生成最小化配置、反代模板与 DNS 清单</sub></p>
    </td>
  </tr>
</table>

---

## 它是如何工作的？

```mermaid
flowchart LR
    Browser["访客浏览器 (Portal + 独立沙箱)"]
    Signal["公网信令服务器 (Go Signal)"]
    Agent["内网 Agent (NAS / 服务器)"]
    App["局域网 Web / WS 服务"]

    Browser -. "1. 牵线撮合 (仅交换连接信息，不传口令与业务数据)" .-> Signal
    Agent -. "注册节点身份公钥" .-> Signal
    Browser <== "2. P2P 端到端加密通道 (身份验签 + 通道内验证口令/分享链接)" ==> Agent
    Agent <== "3. 本机直连转发 HTTP / WebSocket / 只读文件" ==> App
```

想了解完整的密码学握手时序、多路复用线协议与浏览器沙箱隔离细节，请参阅 [系统架构与核心设计](docs/guide/architecture.md) 与 [安全机制](docs/guide/security.md)。

---

## 快速开始 (Quickstart)

### 方式一：正式部署（推荐使用交互式配置生成器）

真实环境通常是 **公网 VPS 跑信令端 (`signal`) + 家里 NAS / 内网机器跑 Agent (`agent`)**。不必手动拼接几十个参数，直接打开 **[交互式配置生成器](https://beingnoability.github.io/WebRTC-Gateway/guide/config-generator)**，按域名、HTTPS 方式（Nginx / Caddy / CDN / 直出证书）与内网目标点选，即可一键导出：

- 最小化的 `server.yaml` 与 `agent.yaml`（自动配对信令地址与浏览器本地生成的随机密钥）；
- 独立公网端 / 内网端 `docker-compose.yml` 或 `systemd` 服务文件；
- 配套的 Nginx / Caddy 反代配置与 DNS 解析核对清单。

连接成功后，点页面右下角浮球的 **「分享链接」** 即可直接给访客生成限时只读链接；上线前也可用 `-check` 预检配置，或在无浏览器场景下通过 CLI 离线签发分享链接（以下示例使用 Release 压缩包中的 `./signal` 与 `./agent`；若通过源码 `make build` 编译，路径在 `./bin/signal` 与 `./bin/agent`）：

```bash
# 上线前校验配置字段、域名策略与证书路径（不绑定端口、不写盘）
SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret \
./signal -config /etc/webrtc-gateway/server.yaml -check

# 可选：自动化 / 离线签发 24 小时只读分享链接（日常推荐直接在浏览器浮球里点选生成）
./agent -id homeserver -identity-key /var/lib/webrtc-gateway/homeserver.ed25519.key \
  -mint-link 24h -mint-path /public -mint-readonly \
  -portal-url https://portal.example.com
```

### 方式二：本机 2 分钟体验（无需域名和服务器）

从 [GitHub Releases](https://github.com/BeingNoAbility/WebRTC-Gateway/releases) 下载对应平台压缩包并解压得到 `signal` 与 `agent`（或克隆源码后运行 `make build`，产出在 `./bin/` 目录）：

```bash
# 1. 启动本机信令服务器（-dev 仅用于本机 *.localhost 回环；密钥不少于 16 字节）
SIGNAL_SECRET=dev-cluster-secret-16b \
./signal -addr 127.0.0.1:8888 -dev

# 2. 启动内网 Agent 代理本地 8080 服务（分享目录时把 -target 换成 -dir /srv/share）
SIGNAL_SECRET=dev-cluster-secret-16b \
ACCESS_SECRET=change-me \
./agent \
  -id homeserver \
  -signal ws://127.0.0.1:8888/ws \
  -target http://127.0.0.1:8080
```

在浏览器访问 `http://localhost:8888/#homeserver`，按提示输入 `change-me` 即可直连本地 `8080` 服务（Windows PowerShell 示例见 [五分钟上手指南](docs/guide/quickstart.md)）。

---

## 文档导航

- [交互式配置生成器（大白话点选生成）](docs/guide/config-generator.md)
- [五分钟上手指南](docs/guide/quickstart.md)
- [生产部署与域名沙箱规划](docs/guide/deployment.md)
- [浏览器兼容性与功能边界](docs/guide/browser-compatibility.md)
- [故障排查与常见问题（含 TURN 最小配方）](docs/guide/troubleshooting.md)
- [Agent 典型用例与配置模板](docs/guide/agent-use-cases.md)
- [本地反代协作与典型适配模式](docs/guide/reverse-proxy-recipes.md)
- [服务端典型用例与部署模板](docs/guide/server-use-cases.md)
- [静态文件与目录只读适配器](docs/guide/file-server.md)
- [Agent 与信令服务端配置参考](docs/guide/configuration.md)
- [安全机制与密码学边界](docs/guide/security.md)
- [系统架构与核心设计](docs/guide/architecture.md)
- [P2PMux V8 线协议规范](docs/guide/protocol-specification.md)
- [v5.1+ 结构演进与技术债台账 (`docs/TODO.md`)](docs/TODO.md)
- [贡献者开发指南 (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- [测试策略与本地门禁 (`scripts/gate.sh`)](docs/TESTING_CHECKLIST.md)

---

## 赞助与支持

如果这个项目帮到了你，欢迎点个 Star，或通过 [爱发电 (Afdian)](https://afdian.com/a/BeingNoAbility) / [Ko-fi](https://ko-fi.com/beingnoability) 赞助支持项目的持续维护与演进。

---

## 许可证

本项目遵循 [MIT License](LICENSE) 开源。
