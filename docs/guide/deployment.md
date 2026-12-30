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

1. **反代必须透传原始 `Host`、WebSocket 与真实 IP**：
   - 使用 Nginx 终止 HTTPS 时保留 `proxy_set_header Host $http_host;`、使用 Caddy 非 443 端口时配置 `header_up Host {http.request.hostport}`，并完整透传 `X-Forwarded-For` 与 WebSocket `Upgrade` 头；
   - 将反代网段加入 `-trusted-proxies`（通过 Docker `-p` 映射端口发布容器时，容器看到的来源 IP 为宿主机 Docker Compose 网桥网关，默认分配自 `172.16.0.0/12` 池而非固定的 `172.17.0.0/16`，须加入网桥 CIDR 如 `172.16.0.0/12` 并可按 `docker network inspect` 精确收窄至网关 IP，`-client-ip-header` 与 `X-Forwarded-For` 才会生效，避免全部访客共用同一 IP 限流）；
   - 建议在反代开启 TLS 1.3 与混合后量子密钥交换（如 `X25519MLKEM768`），与内置 Go 1.26 TLS 保持一致的抗截获基线。
2. **持久化密钥与绑定状态**：公网端配置 `bound_keys_file`（如 `/var/lib/webrtc-gateway/bound-keys.json`）防止重启后节点名被抢注；内网 Agent 持久化 `identity_key` 与 `state_file` 防止重启后浏览器提示密钥变更或已撤销的分享链接失效。
3. **非特权端口、CLI 感知健康检查、Compose Profiles 与 `deploy/` 模板**：
   - 官方容器镜像默认以 `UID 10001`、只读根文件系统与 `cap_drop: [ALL]` 运行，多节点集群推荐用 `-node-secrets-file` 给每个节点单独配密钥；
   - 镜像内置的 `/app/healthcheck.sh` 会自动读取 PID 1 的 `/proc/1/cmdline` 并将 `-addr`、`-tls-auto`、`-tls-cert`、`-tls-key`、`-metrics-addr`、`-config` 等 CLI 覆写参数透传给 `-health`（不再局限于环境变量；Agent 未启用 `-metrics-addr` 时自动安全回退到 `kill -0 1`）；容器直出 HTTPS 时建议在容器内监听 `0.0.0.0:8443` 并由宿主机映射 `443:8443`，热重载换证时确保新证书对 `UID 10001` 可读；
   - 仓库根目录 `docker-compose.yml` 已按角色解耦为 `profiles: ["server"]` 与 `profiles: ["agent"]`（不再强耦合 `depends_on: server`）：公网 VPS 执行 `docker compose --profile server up -d`，内网机器执行 `docker compose --profile agent up -d`，单机同跑执行 `docker compose --profile server --profile agent up -d`（可叠加 `docker-compose.secrets.example.yml` 使用 `/run/secrets/*` 文件密钥）；裸机 Linux 运维可直接使用仓库与发版压缩包内置的 `deploy/` 硬化 `systemd` 单元及 Nginx / Caddy 模板。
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

## 3. 预编译发布包架构与从源码构建

[GitHub Releases](https://github.com/BeingNoAbility/WebRTC-Gateway/releases) 每次发版均通过 `CGO_ENABLED=0` 自动产出零外部依赖静态单二进制压缩包（内含 `agent`、`signal`、`configs/` 示例配置与 `deploy/` 硬化 `systemd`/Nginx/Caddy 模板），并同步附带 `SHA256SUMS.txt` 与 GitHub SLSA 构建溯源证明（可用 `gh attestation verify <archive> -R BeingNoAbility/WebRTC-Gateway` 校验），覆盖主流主机及常见老旧设备、路由器与 BSD 软路由架构：

| 平台与压缩包架构后缀 | 典型适用设备与系统 |
| :--- | :--- |
| `linux_amd64` / `linux_arm64` | 主流 Linux 服务器、NAS、x86_64/ARM64 软路由（如 MT7981/MT7986、RK3568/RK3588、NanoPi、树莓派 3/4/5 64 位） |
| `linux_386` / `windows_386` | 老旧 32 位 x86 工控机、瘦客户机、旧式 x86 NAS 与 32 位 Windows 主机 |
| `linux_armv7` / `linux_armv6` / `linux_armv5` | OpenWrt ARMv7 路由器（IPQ40xx/IPQ806x/BCM470x/MT7623）、华硕梅林 ARMv7、树莓派 1/Zero/2/3（32 位）、老旧 ARMv5 Kirkwood NAS（`armv5` 为软浮点通用回退） |
| `linux_mipsle_softfloat` / `linux_mips_softfloat` | OpenWrt / Padavan / EdgeRouter X 等无硬件 FPU 的 MIPS 路由器（小端 MT7621/MT7620/MT7628 选 `mipsle_softfloat`；大端 AR9331/AR9344/QCA9531 选 `mips_softfloat`） |
| `linux_mips64_softfloat` / `linux_mips64le_softfloat` | Cavium Octeon MIPS64 路由器（如 EdgeRouter Lite/4）及旧款 MIPS64LE 主机 |
| `linux_riscv64` / `linux_loong64` | RISC-V 开发板 / OpenWrt `riscv64` 路由器与 LoongArch64 主机 |
| `freebsd_amd64` / `freebsd_arm64` | pfSense、OPNsense、TrueNAS CORE 及 FreeBSD 路由器/设备 |
| `windows_amd64` / `windows_arm64` / `darwin_amd64` / `darwin_arm64` | Windows 与 macOS 桌面及服务器主机 |

> [!TIP]
> 静态编译的 `agent` 二进制解压后约 11–14 MiB（路由器场景只需拷贝 `agent` 单文件，无需放入 `signal`）。若老旧路由器板载 Flash 仅 8/16 MiB，建议通过 USB `extroot` 挂载或在内存充足时解压至 `/tmp` 运行。

如需自行编译（而不是直接下载预编译包或拉取容器镜像），在仓库根目录执行 `make build` 即可将前端打包并内嵌进 `./bin/signal`：

```bash
make build
```

如需查看 Docker Compose、CDN 回源与多节点密钥隔离等完整模板，见 [服务端部署用例](./server-use-cases) 与 [Agent 典型用例](./agent-use-cases)。
