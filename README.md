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

> [!IMPORTANT]
> **版本状态**：当前为 **v5.0.0-rc.1** 候选发布版本（Release Candidate），现行线协议为 `P2PMux V8`（规范见[协议规范](docs/guide/protocol-specification.md)；[V7 架构 RFC](docs/rfcs/v7.0-architecture.md) 为历史架构决策记录）。版本演进与历史变更见 [CHANGELOG](CHANGELOG.md)。

---

## 为什么选择 WebRTC Gateway？

| 方案分类 | 代表技术 | 核心限制 | WebRTC Gateway 方案 |
| :--- | :--- | :--- | :--- |
| **公网端口中继** | FRP / NPS / Ngrok / Cloudflare Tunnel | 全部业务流量经过中心服务器，受带宽与隐私限制 | **P2P 点对点直连**：通过 WebRTC STUN/ICE 建立端到端 DTLS 隧道；信令仅负责撮合 SDP 与 ICE 候选，不中继业务数据；对称 NAT 回退可选用户自建 TURN（仅转发 DTLS 密文） |
| **虚拟局域网 VPN** | Tailscale / WireGuard / ZeroTier | 访客设备必须安装原生客户端或虚拟网卡驱动 | **零客户端 (Zero-Client)**：访客使用 Chrome、Edge、Safari、Firefox 等标准浏览器打开链接即可接入 |

---

## 核心特性速览

- **零客户端**：访客用 Chrome、Edge、Safari、Firefox 等标准浏览器打开链接即可访问，无需安装软件、插件或证书（详见[浏览器兼容性](docs/guide/browser-compatibility.md)）。
- **P2P 直连**：浏览器与内网 Agent 之间建立端到端加密通道，信令服务器只负责撮合连接，不转发业务数据（详见[架构](docs/guide/architecture.md)）。
- **访问口令不经过服务器**：口令在加密通道内完成双向验证，信令服务器无法获得口令或其可离线破解的校验值（详见[安全模型](docs/guide/security.md)）。
- **可控的分享链接**：Owner 可签发限定路径、只读、可随时吊销的分享令牌，再也不用共享主口令（详见[安全模型](docs/guide/security.md)）。
- **应用中立**：原样代理现有 HTTP 与 WebSocket 服务，无需修改应用；浏览器中的访问被隔离在独立沙箱，Cookie 不与其他站点混用（详见[Agent 配置](docs/guide/agent-configuration.md)）。
- **安全的静态文件分享**：一条命令即可分享单个文件或目录（`-file` / `-dir`），默认只读，并拒绝软链接与隐藏文件（详见[文件服务器](docs/guide/file-server.md)）。
- **单一二进制部署**：信令服务器内嵌全部前端资源，一个可执行文件或一个容器镜像即可运行（详见[部署](docs/guide/deployment.md)）。

---

## 快速开始 (Quickstart)

### 方式一：正式部署（推荐使用交互式配置生成器）

真实环境通常是**公网 VPS 跑信令端 (`signal`) + 家里 NAS / 内网机器跑 Agent (`agent`)**。不必手动拼接几十个参数，直接打开文档站的 **[交互式配置生成器](https://beingnoability.github.io/WebRTC-Gateway/guide/config-generator)**，按域名、HTTPS 方式（Nginx / Caddy / CDN / 直出证书）与内网目标点选，即可一键导出：

- 最小化的 `server.yaml` 与 `agent.yaml`（自动配对信令地址与随机密钥）；
- 独立公网端 / 内网端 `docker-compose.yml` 或 `systemd` 服务文件；
- 配套的 Nginx / Caddy 反代配置与 DNS 解析核对清单。

上线前可先执行 `-check` 只读预检，或离线签发限时只读分享链接：

```bash
# 上线前校验配置字段、域名策略与证书路径（不绑定端口、不落盘创建密钥）
SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret \
./bin/signal -config /etc/webrtc-gateway/server.yaml -check

# 离线签发 24 小时只读能力分享链接（无需把主口令发给访客）
./bin/agent -id homeserver -identity-key /var/lib/webrtc-gateway/homeserver.ed25519.key \
  -mint-link 24h -mint-path /public -mint-readonly \
  -portal-url https://portal.example.com
```

### 方式二：本机 2 分钟体验（无需域名和服务器）

从 [GitHub Releases](https://github.com/BeingNoAbility/WebRTC-Gateway/releases) 下载 `signal` 与 `agent` 二进制（或源码执行 `make build`）：

```bash
# 1. 启动本机信令服务器（-dev 仅用于本机 *.localhost 回环；密钥不少于 16 字节）
SIGNAL_SECRET=dev-cluster-secret-16b \
./bin/signal -addr 127.0.0.1:8888 -dev

# 2. 启动内网 Agent 代理本地 8080 服务（分享目录时把 -target 换成 -dir /srv/share）
SIGNAL_SECRET=dev-cluster-secret-16b \
ACCESS_SECRET=change-me \
./bin/agent \
  -id homeserver \
  -signal ws://127.0.0.1:8888/ws \
  -target http://127.0.0.1:8080
```

在浏览器访问 `http://localhost:8888/#homeserver`，按提示输入 `change-me` 即可直连本地 `8080` 服务。

---

## 系统交互时序

```mermaid
sequenceDiagram
    autonumber
    actor Visitor as 访客浏览器 (Portal)
    participant Signal as 信令服务 (Go Signal)
    participant Agent as 内网守护进程 (Agent)
    participant Target as 本地目标服务 (Local Service)

    Agent->>Signal: Upgrade Bearer SIGNAL_SECRET + Ed25519 公钥注册节点
    Visitor->>Signal: 连接 /ws/client/{node} 并发送结构化 Offer + 32B Nonce
    Signal->>Agent: 转发 Offer（注入可信客户端 IP）
    Agent->>Signal: 返回结构化 Answer + Pure Ed25519 转录签名
    Signal->>Visitor: 转发 Answer
    Note over Visitor,Agent: 浏览器校验 Ed25519 签名、pk=/TOFU 与真实 DTLS 证书后建联

    Visitor<<->>Agent: 单 PC + 分片 p2pctrl + 12 条有序多路复用 DC（统一承载 HTTP 与 WS）
    Visitor<<->>Agent: p2pctrl 内完成 RFC 9383 SPAKE2+ 双向认证 / 能力令牌校验
    Note over Visitor,Agent: 此后所有 HTTP/WS 业务流量仅在端到端 DTLS 通道内传输

    Visitor->>Agent: 跨站沙箱 SW -> Transferable 流桥接 -> P2PMux V8 TLV 请求
    Agent->>Target: Pure Pipe 单目标反向代理 HTTP/WS（ProxyCookieJar + 路径/能力边界校验）
    Target-->>Agent: 响应头与流式响应体
    Agent-->>Visitor: 多路复用通道回传（原生流式 Gzip 压缩 + 内存 CookieMirror 同步）
```

---

## 文档导航

- [交互式配置生成器（大白话点选生成）](docs/guide/config-generator.md)
- [五分钟上手指南](docs/guide/quickstart.md)
- [Agent 典型用例与配置模板](docs/guide/agent-use-cases.md)
- [本地反代协作与典型适配模式](docs/guide/reverse-proxy-recipes.md)
- [服务端典型用例与部署模板](docs/guide/server-use-cases.md)
- [系统架构与核心设计](docs/guide/architecture.md)
- [P2PMux V8 线协议规范](docs/guide/protocol-specification.md)
- [安全机制与密码学边界](docs/guide/security.md)
- [Agent 与信令服务端配置](docs/guide/agent-configuration.md)
- [生产部署与两档沙箱规划](docs/guide/deployment.md)
- [静态文件与目录只读适配器](docs/guide/file-server.md)
- [V7 架构决策记录 (RFC，历史)](docs/rfcs/v7.0-architecture.md)
- [贡献者开发指南 (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- [测试策略与本地门禁 (`scripts/gate.sh`)](docs/TESTING_CHECKLIST.md)

---

## 赞助与支持

如果这个项目帮到了你，欢迎点个 Star，或通过 [爱发电 (Afdian)](https://afdian.com/a/BeingNoAbility) 赞助支持项目的持续维护与演进。

---

## 许可证

本项目遵循 [MIT License](LICENSE) 开源。
