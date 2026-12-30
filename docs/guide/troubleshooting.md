# 故障排查与常见问题 (Troubleshooting & FAQ)

> 适合：连接失败、认证被拒、对称 NAT 连不上或页面异常时，按症状直接找原因与做法。

部署规划见 [生产部署指南](./deployment)，参数全集见 [Agent 与服务端配置](./configuration)，安全边界见 [安全机制](./security)。

---

## 1. 常见故障排查

### 1. 页面停留在“正在连接”或提示无法直连（对称 NAT / TURN）

- **原因**：访客（如手机 4G/5G 或公司网络）与内网 Agent 双方都处于严格对称 NAT 之后，P2P 直接打洞无法穿过。
- **解决办法**：在你的公网 VPS（可与 `signal` 跑在同一台机器）部署一个轻量的自建 `coturn` 中继。TURN 只转发端到端 DTLS 密文，看不到任何网页明文。

**第一步：在公网 VPS 启动最小 `coturn`（Docker Compose 示例）**

先在 VPS 防火墙放行 `3478/udp`、`3478/tcp`（以及中继端口段 `49152-49300/udp`；若启用 TLS 再放行 `5349/tcp`）：

```yaml
# docker-compose.turn.yml（将 198.51.100.10 替换为你的 VPS 公网 IP，密码替换为强随机串）
services:
  coturn:
    image: coturn/coturn:4.6-alpine
    container_name: webrtc-coturn
    restart: unless-stopped
    network_mode: host
    command:
      - -n
      - --listening-port=3478
      - --min-port=49152
      - --max-port=49300
      - --realm=turn.example.com
      - --external-ip=198.51.100.10
      - --lt-cred-mech
      - --user=turn_user:replace-with-strong-turn-secret
      - --no-cli
      - --no-multicast-peers
      - --denied-peer-ip=127.0.0.0-127.255.255.255
      - --denied-peer-ip=::1
```

**第二步：在内网 Agent 填入 TURN 地址与凭据**

```bash
SIGNAL_SECRET=replace-with-cluster-secret \
ACCESS_SECRET=replace-with-visitor-secret \
TURN_PASS=replace-with-strong-turn-secret \
./agent \
  -id myhome \
  -signal wss://portal.example.com/ws \
  -target http://127.0.0.1:8080 \
  -turn-url turn:turn.example.com:3478?transport=udp \
  -turn-user turn_user
```

访客也可在浏览器右下角悬浮球 → **「网络设置」** 中填写 TURN 地址（格式为 `turn:host:port`，不要写成 `turn://host:port`）：

- **刷新后需重填 TURN 密码**：为避免密码落盘，浏览器里的 TURN 密码仅保存在当前标签页内存；若勾选了“强制仅走 TURN 中继”，刷新页面后重新输入一次 TURN 密码即可；
- **勾选“强制 TURN 中继”却连不上**：这是因为 Agent 默认隐藏内网 IP（`-ice-mdns=true`）。如果只在浏览器配了 TURN 而内网 Agent 没配，双方找不到彼此——**给 Agent 也配上相同的 `-turn-url` / `-turn-user` / `TURN_PASS` 即可**（既能连上，又继续隐藏内网 IP）。

### 2. 服务端或 Agent 启动即退出（Fail-Closed 拒绝启动）

| 报错关键词 | 原因 | 解决方法 |
| :--- | :--- | :--- |
| `SIGNAL_SECRET (or node_secrets_file) is required` / `must be at least 16 bytes` | 信令端未配置准入密钥（或密钥少于 16 字节） | 设置不少于 16 字节的 `SIGNAL_SECRET` / `SIGNAL_SECRET_FILE` / `-node-secrets-file`，或本地开发显式加 `-allow-anonymous-agents` |
| `must not have leading or trailing whitespace` / `contains forbidden control characters` | `SIGNAL_SECRET`、`ACCESS_SECRET` 或 `TURN_PASS` 的密钥文件或环境变量首尾有多余空格、Tab 或不可见控制符 | 用 `printf '%s'` 重写密钥文件并检查多余空白（`*_FILE` 仅裁末尾换行；口令内部空格允许） |
| `non-loopback bind requires explicit -portal-origin and -sandbox-origin` | 监听非回环地址却未同时声明门户域与沙箱域 | 同时配置 `-portal-origin` 与 `-sandbox-origin`（单根域加 `-allow-same-site-sandbox`）；本地体验请绑定 `127.0.0.1` 并加 `-dev` |
| `ACCESS_SECRET is required` | Agent 未设访客密码且未声明公开 | 设置 `ACCESS_SECRET` / `ACCESS_SECRET_FILE`，或确需免密公开时加 `-allow-public` |
| `specify exactly ONE of -target, -dir, or -file` | 未指定或同时指定了多个工作模式 | 启动时在 `-target`、`-dir`、`-file` 中三选一 |
| `unknown field ...` | YAML 配置文件存在拼写错误或非法字段 | 对照 `configs/*.example.yaml` 修正字段名（或直接用配置生成器导出） |

### 3. 浏览器弹出红屏阻断：“节点身份密钥已发生变化”

- **原因**：内网 Agent 当前的 Ed25519 公钥与链接里的 `?pk=` 或浏览器上次记住的指纹不一致。
- **处理**：
  - 如果你**没有**重装或更换过 Agent 密钥，**立刻停止访问**，排查公网 VPS 或网络是否异常；
  - 如果是你主动重装/更换了 `-identity-key`（或用了 `-ephemeral-identity`）：普通 `#node` 链接可点红屏上的“重置信任并重连”；带 `?pk=` 的分享链接无法界面跳过，需重新生成新链接；
  - 若公网信令端拒绝新密钥注册（`NODE_OWNERSHIP_CONFLICT`），确认合法轮换后给 Agent 传入 `-force-rekey`（使用共享 `SIGNAL_SECRET` 时需在信令端显式开启 `-allow-force-rekey=true`）。

### 4. 浏览器或 Agent 报 `403 Forbidden` / `421 Misdirected Request`

- **`421 Misdirected Request`**：反代没有透传原始 `Host` 头，或直接用裸 IP 访问了服务。检查 Nginx 是否写了 `proxy_set_header Host $http_host;`。
- **`403 Forbidden`（反代后方）**：浏览器地址栏的协议/域名/端口与信令端配置的 `-portal-origin` 不完全一致；另记得把反代网段填进 `-trusted-proxies`。
- **直接打开沙箱域名返回 `404 Not Found` 或 `403 Forbidden`**：沙箱域名只供门户内嵌使用，采用两阶段拦截——浏览器尚未激活沙箱 Service Worker 时，裸请求直达信令端并返回 `404 Not Found`（`Cache-Control: no-store`）；沙箱 Service Worker 激活后，顶层导航直开由 SW 拦截并返回 `403 Forbidden`。请始终通过门户链接（`https://portal.example.com/#节点名`）打开。

### 5. Docker 容器内 Agent 无法访问宿主机 `127.0.0.1:8080`

- **Linux 宿主机**：为 Agent 容器设置 `network_mode: "host"` 即可直接访问宿主机回环服务；
- **macOS / Windows Docker Desktop**：改用默认 bridge 网络，加上 `extra_hosts: ["host.docker.internal:host-gateway"]`，把 `TARGET_URL` 改为 `http://host.docker.internal:8080`（配置生成器已内置一键勾选）。

### 6. 反代本地自签名 HTTPS 服务（如 Proxmox VE、NAS 面板）报 `502`

- Agent 默认校验目标 HTTPS 证书链，遇到自签证书会在日志中提示 TLS 校验失败；确认是可信内网服务后，加上 `-insecure-target`（环境变量 `INSECURE_TARGET=true`）即可。

### 7. 应用依赖虚拟主机 `Host` 头或多域名聚合

- 每个 Agent 只代理单一 `-target` 精确地址（不提供跨源代理）；
- 若目标跑在本机 Nginx / Caddy 虚拟主机后方，使用 `-upstream-host`（HTTPS 可配合 `-sni`）覆写上游 `Host`；
- 若应用拆分成多个子域或需要改写路径/补齐鉴权头，在 `-target` 后方搭一层本机 Nginx / Caddy 收口即可，完整配方见 [本地反代协作模式](./reverse-proxy-recipes.md)。

### 8. 通过脱敏日志快速定位线上故障

服务端与 Agent 均默认输出脱敏的生命周期与限频故障日志（绝不打印密码、能力令牌或内部查询串）：

- **信令端（`cmd/signal`）**：记录 Agent 上下线、所有权冲突，以及限频的 `421` Host 拒接、`403` Origin 拒接、`401` 密钥错误与 `429` 锁定日志；
- **Agent 端（`cmd/agent`）**：启动时打印 `Signal` 地址（配置 `-portal-url` 时同时打印钉扎链接），运行期记录访客连接/断开/认证拒绝、限频的上游 HTTP/WS 拨号与 TLS 报错（自签证书自动提示 `-insecure-target`）及 ICE 握手超时；
- **浏览器异常退出后的会话回收与响应头超时**：正常关闭标签页会立刻清理会话；若浏览器进程意外闪退或被强行关闭（`SIGKILL`），Agent 会在约 **30 秒** 内自动回收会话并释放连接计数。上游 HTTP 代理与 SW 响应头等待均默认设置 **120 秒** 超时（超出 120 秒仍未返回响应头时返回超时错误，正常流式慢滴响应不受总时长限制）。

---

## 2. 常见问题 (FAQ)

### Q: 访客设备需要安装客户端或插件吗？
不需要。用标准 Chrome、Edge、Safari 或 Firefox 打开链接即可直接连接。

### Q: 传输大文件会消耗公网信令服务器带宽吗？
不会。信令只交换极小的握手消息，建立直连后所有流量都在浏览器与内网之间点对点传输。只有在双方都是严格对称 NAT 且你配置了自建 TURN 时，才会走你自建的 TURN 流量。

### Q: 我有多个内网服务（NAS、Home Assistant、Jellyfin、PVE），怎么全部接入？
最省心的方法是**共用同一台公网信令 VPS，在内网为每个服务各跑一个轻量 Agent**，分别用 `-id nas`、`-id ha`、`-id jellyfin` 区分，访问时用 `https://portal.example.com/#nas` 等切换（每个服务天然完全隔离）。如果你更习惯按路径访问（如 `/ha`、`/nas`），也可以用本机 Nginx / Caddy 汇聚成一个本地入口再接单个 Agent。

### Q: 如何安全地临时分享某个页面或文件夹给朋友？
连上节点后，直接点浏览器右下角悬浮球 → **「分享链接」**，选有效期、路径前缀和是否只读即可一键复制（也可用命令行 `./agent -mint-link 24h -mint-path /public -mint-readonly` 离线生成）。随时可在同一弹窗一键撤销。

### Q: 手机在 Wi-Fi 和 4G/5G 之间切换会掉线刷新吗？
不会丢失页面。Portal 会在后台静默重建加密连接并用当前标签页内存凭据自动重认证，保持当前页面不刷新、不重弹密码框。

### Q: 为什么刷新浏览器或 `window.open(..., '_blank')` 会重新问网关密码？目标应用的登录态会丢吗？
- **为什么重输网关密码**：出于安全考虑，网关密码只在当前标签页内存中保存，刷新或新开标签页会清空它（因此新标签下载建议用普通链接或 `<a download>`，可直接流式下载不弹窗）；
- **存活标签页内目标应用的登录态会自动续用与共享**：对于管理员或公开会话，只要内网 Agent 进程未重启且同浏览器中仍有该节点的存活标签页，**同标签刷新或新开标签页**都会共享内存 `ProxyCookieJar` 并恢复目标应用的登录 Cookie（能力分享链接绝不跨链接共享）；但若**关闭该节点的全部标签页**、点击“重置节点沙箱”或**重启 Agent**，内存 CookieJar 会清空（混合使用 `localStorage` 与 `HttpOnly` Cookie 的应用可能需要重新登录）。

### Q: 提示“浏览器阻止了隔离沙箱”或 Linux 发行版 `chromium` 包连接失败怎么办？
微信/App 内置浏览器、隐私无痕模式以及部分 Linux 发行版打包的 `chromium` 会默认禁用跨站 iframe 内的 Service Worker。请改用官方 Google Chrome、Microsoft Edge、Safari 或 Firefox 正常窗口打开，或在浏览器设置中允许站点数据权限。

### Q: 目标应用提示 `SharedArrayBuffer` / 多线程 WASM 不可用怎么办？
普通管理员会话只需点击 Portal 顶部横幅的 **「切换至隔离模式」** 即可切换至 `/?coi=1`；由于跨源隔离必须由顶层响应头生效，点击后会**重载 Portal 页面并需重新输入一次网关访问密码**（若内网 Agent 未重启，应用登录 Cookie 会自动续用）。如果希望免点切换、或要通过**临时分享链接**访问这类应用，请在 Agent 启动配置中开启 `-cross-origin-isolated`（YAML `cross_origin_isolated: true`）。
