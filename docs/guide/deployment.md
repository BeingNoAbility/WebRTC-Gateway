# 生产部署与两档沙箱规划 (Production Deployment)

> [!TIP]
> **想直接拿配置文件、Nginx/Caddy 片段和 DNS 清单？** 使用 [交互式配置生成器](./config-generator) 点选你的域名与证书条件即可一键生成；本页用通俗方式解释为什么需要门户域与沙箱域，以及上线前必查的 4 件事。

> [!IMPORTANT]
> **为什么生产环境需要“门户域名”+“沙箱域名”？**
> 你可以把**门户域名**（如 `portal.example.com`）当成大门钥匙管理处，把**沙箱域名**（如 `*.sandbox.example.net`）当成每个内网服务的独立房间。把它们分开，是为了让浏览器从底层隔开不同内网应用的 Cookie 和本地存储——即使某个内网网页本身有漏洞，也偷不到你的网关控制权限或其他服务的登录态。
> - **有 2 个域名 + 泛域证书** → 最推荐，完全隔离且无提示条；
> - **只有 1 个域名 + 泛域证书** → 完全可用，适合个人自用（顶部有可关闭提示条）；
> - **有 2 个普通域名、不想配泛域证书** → 用免费普通单域证书就能跑，适合 1~2 个常用自用服务。

WebRTC Gateway 以单一权威 Go 信令服务（`cmd/signal`）内嵌全部前端资源。公网部署必须在启动期显式配置 `-portal-origin` 与 `-sandbox-origin`（不从请求头猜测协议），确保访客浏览器将控制门户与被代理的内网应用稳定隔离。

---

## 1. 两档沙箱 DNS 与 TLS 证书规划

按你拥有的域名与证书条件选择对应隔离档位：

| 档位 | 配置参数 | 必需 DNS 记录 | TLS 证书要求 | 实际隔离效果 |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1：跨站双域通配符（推荐）** | `-portal-origin https://portal.example.com` + `-sandbox-origin https://*.sandbox.example.net` | `portal.example.com` + `*.sandbox.example.net` | `portal.example.com` + 泛域 `*.sandbox.example.net`（DNS-01） | 门户、各内网节点与外部分享访客全部跨站完全隔离（无顶部提示条） |
| **Tier 2 受限：固定单域跨站** | `-portal-origin https://portal.example.com` + `-sandbox-origin https://app.example.net` | 两条普通 `A`/`AAAA`/`CNAME` | 普通 HTTP-01 单域证书（Nginx/Caddy 分别托管，或单张多 SAN 证书） | 门户与应用跨站隔离，但多个节点共享同一沙箱域名（顶部显示可关闭提示条） |
| **Tier 2 受限：单根域同站通配符** | `-portal-origin https://portal.example.com` + `-sandbox-origin https://*.sbx.example.com` + `-allow-same-site-sandbox` | `portal.example.com` + `*.sbx.example.com` | 覆盖 `portal.example.com` 与 `*.sbx.example.com` 的证书（Nginx/Caddy 可分两张） | 各节点拥有独立子域，但与门户同属一个主域名（顶部显示可关闭提示条） |

> [!NOTE]
> 多节点生产环境与外部临时分享推荐 **Tier 1 跨站双域通配符**；暂无泛域名证书能力时可选 **Tier 2 固定单域跨站**；仅有一个主域名自用时可选 **Tier 2 单根域同站通配符**（各档位背后的浏览器安全机制细节见 [系统架构](./architecture)）。

---

## 2. 反向代理与容器部署核对要点

无论是直接运行二进制还是使用独立容器（完整配置可从 [交互式配置生成器](./config-generator) 导出，进阶场景模板见 [服务端部署用例](./server-use-cases)），上线前请核对以下 4 项：

1. **反代必须透传原始 `Host`、WebSocket 与真实 IP**：使用 Nginx / Caddy 终止 HTTPS 时，保留 `Host`（Nginx 务必写 `proxy_set_header Host $http_host;`）、`X-Forwarded-For` 与 WebSocket `Upgrade` 头，并把反代网段填进 `-trusted-proxies`（宿主机反代转发到 Docker 容器时，记得把 Docker 网桥网段如 `172.17.0.0/16` 加入），否则所有访客会共享同一个 IP 限流配额。建议在反代端开启 TLS 1.3 与混合后量子密钥交换（如 `X25519MLKEM768`），与内置 Go 1.26 TLS 保持一致的抗截获基线。
2. **持久化密钥与绑定状态**：公网端配置 `bound_keys_file`（如 `/var/lib/webrtc-gateway/bound-keys.json`）防止重启后节点名被抢注；内网 Agent 持久化 `identity_key` 与 `state_file` 防止重启后浏览器提示密钥变更或已撤销的分享链接失效。
3. **非特权端口与密钥文件**：官方容器镜像默认以 `UID 10001`、只读根文件系统与 `cap_drop: [ALL]` 运行。若容器直出 HTTPS，容器内监听 `0.0.0.0:8443` 并由宿主机映射 `443:8443`。多节点集群推荐用 `-node-secrets-file` 给每个节点单独配密钥。
4. **上线前执行 `-check` 预检**：

```bash
# 公网信令端预检（不绑定端口，校验 YAML 字段、域名策略与 TLS 证书）
SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret \
./signal -config /etc/webrtc-gateway/server.yaml -check

# 内网 Agent 端预检（只读校验，不创建密钥文件）
SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret \
ACCESS_SECRET_FILE=/etc/webrtc-gateway/access.secret \
./agent -config /etc/webrtc-gateway/agent.yaml -check
```

---

## 3. 从源码构建单二进制

如需自行编译（而不是直接下载 [GitHub Releases](https://github.com/BeingNoAbility/WebRTC-Gateway/releases) 预编译包或拉取容器镜像），在仓库根目录执行 `make build` 即可将前端打包并内嵌进 `./bin/signal`：

```bash
make build
```

如需查看 Docker Compose、CDN 回源与多节点密钥隔离等完整模板，见 [服务端部署用例](./server-use-cases) 与 [Agent 典型用例](./agent-use-cases)。
