# 生产部署与两档沙箱规划 (Production Deployment)

> [!TIP]
> **想直接拿配置文件、Nginx/Caddy 片段和 DNS 清单？** 使用 [交互式配置生成器](./config-generator) 点选你的域名与证书条件即可生成；本页重点解释为什么分两档沙箱以及上线前必须核对的事项。

WebRTC Gateway 以单一权威 Go 信令服务（`cmd/signal`）内嵌内容哈希前端资产并统一提供信令服务。非回环生产环境在启动期要求显式声明 `-portal-origin` 与 `-sandbox-origin`（不再从请求头猜测外部协议），确保访客浏览器将控制门户与被代理的内网应用隔离在不同源中。

---

## 1. 两档沙箱 DNS 与 TLS 证书规划

按你拥有的域名与证书条件选择对应隔离档位：

| 档位 | 配置参数 | 必需 DNS 记录 | TLS 证书要求 | 隔离特性 |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1：跨站双域通配符（推荐）** | `-portal-origin https://portal.example.com` + `-sandbox-origin https://*.sandbox.example.net` | `portal.example.com` + `*.sandbox.example.net` | `portal.example.com` + 泛域 `*.sandbox.example.net`（DNS-01） | 跨站站点级隔离 + 按节点本机私有盐 HMAC 派生 `sbx-<24hex>` 源（无警示条） |
| **Tier 2 受限：固定单域跨站** | `-portal-origin https://portal.example.com` + `-sandbox-origin https://app.example.net` | 两条普通 `A`/`AAAA`/`CNAME` | 普通 HTTP-01 单域证书（前置 Nginx/Caddy 分别托管，或单张多 SAN 证书供 `-tls-cert`） | Portal 与应用跨站，但多节点与能力访客共享单一沙箱源（顶部显示可按会话关闭的 Tier 2 警示条，状态抽屉常驻标识） |
| **Tier 2 受限：单根域同站通配符** | `-portal-origin https://portal.example.com` + `-sandbox-origin https://*.sbx.example.com` + `-allow-same-site-sandbox` | `portal.example.com` + `*.sbx.example.com` | 同时覆盖 `portal.example.com` 与 `*.sbx.example.com` 的多 SAN 证书（直连 `-tls-cert`），或由前置 Nginx/Caddy 按 SNI 分别托管两张证书 | 按节点独立 `sbx-<24hex>` 源 + `Origin-Agent-Cluster: ?1`，与 Portal 同站（顶部显示可按会话关闭的 Tier 2 警示条，状态抽屉常驻标识） |

> [!NOTE]
> 多节点生产环境与外部能力分享推荐使用 **Tier 1 跨站双域通配符**；暂无泛域名证书能力且仅服务单节点或互信应用时，可选用 **Tier 2 固定单域跨站**（无需 DNS-01 通配符证书）；只有一个主域名且仅自用时可选用 **Tier 2 单根域同站通配符**。

---

## 2. 反向代理与容器部署核对要点

无论是直接运行二进制还是使用独立容器（完整配置可从 [交互式配置生成器](./config-generator) 导出，进阶场景模板见 [服务端部署用例](./server-use-cases)），上线前请核对以下 4 项：

1. **透传原始 `Host`、WebSocket 与客户端 IP**：前置 Nginx / Caddy 终止 TLS 时必须保留 `Host`、`X-Forwarded-For` 与 WebSocket `Upgrade` 头，并在 `-trusted-proxies` 中声明反代网段（宿主机反代经 Docker 网桥转发到容器时，须将网桥 CIDR 如 `172.17.0.0/16` 加入 `trusted_proxies`），避免所有访客共享同一 IP 限流配额。
2. **持久化节点身份与绑定状态**：公网信令端配置 `bound_keys_file`（如 `/var/lib/webrtc-gateway/bound-keys.json`）防止重启后节点名被抢注；内网 Agent 持久化 `identity_key` 与 `state_file` 防止重启后浏览器 TOFU 红屏或已吊销外链失效。
3. **非特权端口与密钥文件**：官方容器镜像默认以 `UID 10001` 非特权用户、`read_only: true` 与 `cap_drop: [ALL]` 运行。若容器直出 TLS，容器内监听 `0.0.0.0:8443` 并由宿主机映射 `443:8443`。多节点集群建议用 `-node-secrets-file` 隔离各节点注册密钥。
4. **先执行 `-check` 上线前预检**：

```bash
# 公网信令端预检（不绑定端口，校验 YAML 字段、域名策略与 TLS 证书）
SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret \
./bin/signal -config /etc/webrtc-gateway/server.yaml -check

# 内网 Agent 端预检（只读校验，不创建密钥文件）
SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret \
ACCESS_SECRET_FILE=/etc/webrtc-gateway/access.secret \
./bin/agent -config /etc/webrtc-gateway/agent.yaml -check
```

---

## 3. 从源码构建单二进制

如需自行编译（而不是使用 [GitHub Releases](https://github.com/BeingNoAbility/WebRTC-Gateway/releases) 预编译二进制或容器镜像），在仓库根目录执行 `make build` 即可构建前端内容哈希资产并以 `-tags embedweb` 嵌入 `bin/signal`：

```bash
make build
```

如需查看单机体验用 Docker Compose、CDN 回源与多节点密钥隔离等完整模板，见 [服务端部署用例](./server-use-cases) 与 [Agent 典型用例](./agent-use-cases)。
