# Agent 与信令服务端配置参考

> [!TIP]
> **日常部署通常只需填写 5~6 个核心参数。** 推荐直接使用 [交互式配置生成器](./config-generator) 生成最小化配置文件，并用 `-check` 上线前校验；本页作为全量参数字典按需查阅。

WebRTC Gateway 采用统一配置加载器（`pkg/config`）：
- **优先级**：命令行参数 > `*_FILE` 密钥文件 > 同名环境变量 > 显式配置文件；
- **绝不自动加载当前目录配置文件**：仅当显式传入 `-config <path>` 或设置 `CONFIG_FILE` 时读取 YAML/JSON，并启用 `KnownFields(true)` 拒绝拼写错误或未知字段；
- **密钥文件优先**：支持 `SIGNAL_SECRET_FILE`、`ACCESS_SECRET_FILE`、`TURN_PASS_FILE`（适合 Docker Secrets / Kubernetes Secrets / systemd `LoadCredential`）；命令行传入密钥会打印进程列表可见性警告；
- **上线前只读校验**：两端均支持 `-check`，在**不绑定监听端口、不落盘创建密钥文件**的前提下校验全部配置字段、域名策略、目标/静态路径与 TLS 证书。

分层示例见 [`configs/agent.example.yaml`](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/configs/agent.example.yaml) 与 [`configs/server.example.yaml`](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/configs/server.example.yaml)，进阶运维模板见 [Agent 典型用例](./agent-use-cases) 与 [服务端部署用例](./server-use-cases)。

---

## 1. Agent 参数与环境变量 (`cmd/agent`)

### 1.1 核心常用参数（多数部署只需配这些）

| CLI 参数 | 环境变量 / 密钥文件 | YAML 字段 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `-config` | `CONFIG_FILE` | — | 空 | 显式 YAML/JSON 配置文件路径 |
| `-id` | `NODE_ID` | `node_id` | `homeserver` | 节点代号（自动按 DNS 规范转为小写；仅允许小写字母、数字、点、连字符，禁止 `sbx-` 前缀） |
| `-signal` | `SIGNAL_URL` | `signal_url` | `ws://127.0.0.1:8888/ws` | 信令服务基地址（携带密钥连非回环地址时默认要求 `wss://`） |
| `-signal-secret` | `SIGNAL_SECRET` / `SIGNAL_SECRET_FILE` | `signal_secret` | 空 | 信令集群或节点专属准入密钥（HTTP Upgrade Bearer，非空时强制不少于 16 字节，与服务端要求严格一致；经非回环明文 `ws://` 发送时默认拒绝；`*_FILE` 仅裁行尾换行且 Fail-Closed 拒绝首尾空格/Tab 与控制字符） |
| `-access-secret` | `ACCESS_SECRET` / `ACCESS_SECRET_FILE` | `access_secret` | 空 | 访客 DTLS 通道内 RFC 9383 SPAKE2+ 口令（未设且无 `-allow-public` 时拒绝启动；与 `-allow-public` 互斥；`*_FILE` 仅裁行尾换行且 Fail-Closed 拒绝首尾空格/Tab 与控制字符） |
| `-target` | `TARGET_URL` | `target_url` | 空 | 本地 HTTP/HTTPS 反代目标（与 `-dir`/`-file` 三选一，且拒绝与显式设置的静态专属参数 `-hide-dotfiles` / `-follow-symlinks` / `-file-inline-active` 混用；若带子路径如 `http://127.0.0.1:3000/grafana`，未含该前缀的请求会自动补齐前缀，全部路径与 WebDAV `Destination` 严格禁锢在该子路径内） |
| `-dir` / `-file` | `DIR_PATH` / `FILE_PATH` | `dir_path` / `file_path` | 空 | 只读静态目录或单文件分享（`os.Root` 适配器，与 `-target` 互斥） |
| `-insecure-target` | `INSECURE_TARGET` | `insecure_target` | `false` | 跳过本地自签 HTTPS 目标证书校验（如 TrueNAS / Proxmox / 路由器后台；仅 `https://` `-target` 有效，传入明文 `http://` `-target` 或 `-dir`/`-file` 时启动期 Fail-Closed 拒绝） |
| `-identity-key` | `IDENTITY_KEY` | `identity_key` | 用户配置目录 | 持久化 Ed25519 私钥 PEM 路径（自动以 `0600` 原子创建） |
| `-check` | — | — | `false` | 只读校验配置、凭据空白卫生、目标/静态路径与 `-metrics-addr` / `-portal-url` 语法，打印摘要后退出（不绑定系统端口，不创建文件） |

### 1.2 进阶、分享与运维参数（通常保持默认即可）

| CLI 参数 | 环境变量 / 密钥文件 | YAML 字段 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `-allow-public` | `ALLOW_PUBLIC` | `allow_public` | `false` | 显式允许无口令公开访问（仍强制 Ed25519 与 DTLS 证书验签；禁止与 `-access-secret` 同时配置） |
| `-allow-insecure-signal` | `ALLOW_INSECURE_SIGNAL` | `allow_insecure_signal` | `false` | 显式允许经非回环明文 `ws://` 发送 `SIGNAL_SECRET`（仅限隔离测试） |
| `-force-rekey` | `FORCE_REKEY` | `force_rekey` | `false` | 强制刷新信令端绑定的 Ed25519 公钥（需持有准入密钥且信令端允许） |
| `-state-file` | `STATE_FILE` | `state_file` | `<identity-key>.state.json`（临时身份为空） | 持久化能力令牌与吊销状态 JSON 路径（跨进程锁 + `0600` 原子并集合并，重启不丢失） |
| `-ephemeral-identity` | `EPHEMERAL_IDENTITY` | `ephemeral_identity` | `false` | 仅在内存生成临时身份密钥（重启后钉扎链接失效；不可与 `-identity-key` 或 `-mint-link` 同用） |
| `-hide-dotfiles` | `HIDE_DOTFILES` | `hide_dotfiles` | `true` | 隐藏点文件与点目录 |
| `-follow-symlinks` | `FOLLOW_SYMLINKS` | `follow_symlinks` | `false` | 显式允许在根目录与当前能力 `path_prefix` 边界内解析有限跳数符号链接（默认 Fail-Closed `O_NOFOLLOW` 拒绝一切软链） |
| `-file-inline-active` | `FILE_INLINE_ACTIVE` | `file_inline_active` | `false` | 允许静态文件内联执行脚本（关闭默认全文件 `CSP: sandbox`） |
| `-upstream-host` | `UPSTREAM_HOST` | `upstream_host` | 空 | 覆写上游虚拟主机 `Host` 头（RFC 9110 `host[:port]`，仅 `-target` 有效，同步作用于 `Origin`/`Referer`/`Location`/WebDAV `Destination` 与 `ProxyCookieJar`） |
| `-proxy` | `PROXY_URL` | `proxy_url` | 空 | 出站代理（仅支持 `http` / `https` / `socks5` / `socks5h` 且仅 `-target` 模式有效；非法 URL 或不支持协议启动即拒） |
| `-sni` | `SNI` | `sni` | 空 | HTTPS 目标服务的 TLS SNI 主机名覆盖（不含 `:port`，仅 `https://` `-target` 模式有效；传入明文 `http://` `-target` 或 `-dir`/`-file` 时启动期 Fail-Closed 拒绝） |
| `-ice-mdns` | `ICE_MDNS` | `ice_mdns` | `true` | 通过 mDNS 与 Fail-Closed 出站候选清洗隐藏内网 LAN/Docker/VPN 宿主 ICE IP |
| `-stun-servers` | `STUN_SERVERS` | `stun_servers` | `stun:stun.cloudflare.com:3478,stun:stun.l.google.com:19302` | 自定义 STUN 列表（逗号分隔，严格校验 RFC 7064 `stun:`/`stuns:` 语法并拒绝 `//` 与非法端口；设为 `none`/`off` 禁用） |
| `-turn-url` / `-turn-user` / `-turn-pass` | `TURN_URL` / `TURN_USER` / `TURN_PASS(_FILE)` | `turn_*` | 空 | 用户自建 TURN 中继配置（严格校验 RFC 7065 `turn:`/`turns:` 语法，拒绝 `//` 与非法 `transport`；设置 `-turn-url` 时须同时提供 `-turn-user` 与 `-turn-pass`，且 `TURN_PASS(_FILE)` 同样 Fail-Closed 拒绝首尾空格/Tab 与控制字符） |
| `-cross-origin-isolated` | `CROSS_ORIGIN_ISOLATED` | `cross_origin_isolated` | `false` | 显式宣告目标应用需要跨源隔离（Portal 在认证弹窗前自动切换至 `/?coi=1` 下发 `COOP`+`COEP: require-corp`，适配 `SharedArrayBuffer` / 多线程 WASM 应用） |
| `-max-streams` | `MAX_STREAMS` | `max_streams` | `512` | 全局并发 P2PMux V8 流上限 |
| `-metrics-addr` | `METRICS_ADDR` | `metrics_addr` | 空 | Prometheus `/metrics` 与 `/healthz` 监听地址（支持 `:0` 动态端口） |
| `-ready-file` | `READY_FILE` | `ready_file` | 空 | 本地初始化与指标口就绪后，以 `0600` 原子写入紧凑 JSON 就绪文件并在优雅退出时清理（拒绝尾部路径分隔符或目录；与 `-check`/`-health`/`-mint-link`/`-revoke-cap` 显式组合时 Fail-Closed 拒绝） |
| `-exit-on-stdin-eof` | — | — | `false` | **仅限 CLI Flag**（严禁入 YAML/环境变量）：当 `stdin` 遇到 EOF 时触发与 `SIGTERM` 一致的优雅停机（退出码 `0`），用于外部进程编排器或桌面 GUI 防止孤儿进程；与一次性命令互斥 |
| `-log-level` | `LOG_LEVEL` | `log_level` | `info` | 结构化日志级别（`debug` / `info` / `warn` / `error`，大小写不敏感；非法值启动期 Fail-Closed 拒绝） |
| `-log-format` | `LOG_FORMAT` | `log_format` | `text` | Go 标准库 `log/slog` 输出格式（`text` 或 `json` NDJSON；非法值启动期 Fail-Closed 拒绝） |
| `-portal-url` | `PORTAL_URL` | `portal_url` | 空 | 门户基地址（仅允许 `http://`/`https://` 源，拒绝内嵌凭据、路径或非法协议；用于输出钉扎与分享链接） |
| `-mint-link` | — | — | 空 | 离线签发 Ed25519 能力分享链接（默认读写，有效时长须 `>= 1s` 且 `<= 365d`，如 `2h`、`7d`；Portal 网页弹窗默认勾选只读）并退出；与 `-check` / `-health` / `-revoke-cap` 严格互斥 |
| `-mint-path` / `-mint-readonly` / `-mint-max-conns` | — | — | 空 / `false` / `0` | 能力令牌路径前缀（严格拒绝 `.`/`..`/`//`/反斜杠/控制字符）、显式只读开关与并发连接限制（未同时传入 `-mint-link` 时启动期 Fail-Closed 拒绝） |
| `-revoke-cap` | — | — | 空 | 按 JTI 离线吊销持久化状态文件中的能力令牌并退出（支持跨进程锁合并，绝不凭空创建 Ed25519 密钥；若状态文件尚不存在或 JTI 未知，仍写入离线墓碑并在 `stderr` 打印诊断警告提醒核对 `-id`/`-identity-key`/`-state-file`；不可与 `-ephemeral-identity`、`-check`、`-health` 或 `-mint-link` 同用） |
| `-version` / `-v` | — | — | `false` | 打印版本号并退出 |
| `-health` / `-health-url` | — / `HEALTH_URL` | — | `false` / 空 | 执行容器健康检查并校验 JSON `{"status":"ok"}` 响应体后退出（与 `-check` / `-mint-link` / `-revoke-cap` 严格互斥；未设 `-health` 时显式传入 `-health-url` 将 Fail-Closed 拒绝） |

---

## 2. 信令服务端参数与环境变量 (`cmd/signal`)

### 2.1 核心常用参数（多数部署只需配这些）

| CLI 参数 | 环境变量 / 密钥文件 | YAML 字段 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `-config` | `CONFIG_FILE` | — | 空 | 显式 YAML/JSON 配置文件路径 |
| `-addr` | `ADDR` | `addr` | `127.0.0.1:8888` | 监听地址（非回环地址必须配显式源，禁止与 `-dev` 同用） |
| `-portal-origin` | `PORTAL_ORIGIN` | `portal_origin` | 空 | 启动期显式 Portal 源（含协议与可选端口，如 `https://portal.example.com`） |
| `-sandbox-origin` | `SANDBOX_ORIGIN` | `sandbox_origin` | 空 | 启动期显式沙箱源：Tier 1 跨站通配符（`https://*.sandbox.example.net`）或 Tier 2 受限固定单域（`https://app.example.net`） |
| `-signal-secret` | `SIGNAL_SECRET` / `SIGNAL_SECRET_FILE` | `signal_secret` | 空 | Agent 集群默认注册密钥（不少于 16 字节；密钥文件仅裁行尾换行且 Fail-Closed 拒绝首尾空格/Tab；未设且无 `-node-secrets-file` / `-allow-anonymous-agents` 时拒绝启动） |
| `-allow-same-site-sandbox` | `ALLOW_SAME_SITE_SANDBOX` | `allow_same_site_sandbox` | `false` | 显式允许 Tier 2 单根域同站通配符沙箱（自动附加 `Origin-Agent-Cluster: ?1` 并展示警示条；仅当 `-portal-origin` 与通配符 `-sandbox-origin` 共享 `eTLD+1` 时有效，在 `-dev`、Tier 1 跨站通配符或 Tier 2 固定单域模式下传入将 Fail-Closed 拒绝） |
| `-bound-keys-file` | `BOUND_KEYS_FILE` | `bound_keys_file` | 空 | 持久化各 `node_id` Ed25519 公钥绑定表的 JSON 文件（经 `pkg/state` `LatestFileWriter` / `WriteAtomic` 原子写入，重启防抢注） |
| `-tls-cert` / `-tls-key` | `TLS_CERT` / `TLS_KEY` | `tls_cert` / `tls_key` | 空 | 正式 TLS 证书与私钥（`-check`、启动与热重载均校验有效期与配置源 SAN 覆盖；支持磁盘变更最长约 30 秒周期自动热重载，非法换证自动保留旧证书；前置 Nginx/Caddy 时留空） |
| `-dev` | `DEV_MODE` | `dev` | `false` | 显式启用本地回环开发模式（`localhost` + `*.localhost`，仅限回环 `-addr` 且按 IPv4/IPv6 地址族隔离；回环监听且未配显式源时与默认 LocalDev 等价，显式传入可作防误配非回环/显式源的断言） |
| `-check` | — | — | `false` | 校验配置、域名策略、`-addr` 与 `-metrics-addr` 静态端口冲突、外部 `-static` 完整性与 TLS 证书有效期/SAN，打印生效摘要后退出（不绑定系统端口，不检测外部进程占用） |

### 2.2 进阶、反代与安全微调参数（通常保持默认即可）

| CLI 参数 | 环境变量 / 密钥文件 | YAML 字段 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `-trusted-proxies` | `TRUSTED_PROXIES` | `trusted_proxies` | `127.0.0.0/8,::1/128` | 受信反代 IP/CIDR（从右向左剥离 XFF，不隐式信任 `X-Real-IP`；宿主机反代经 Docker 网桥访问容器时需加入网桥 CIDR） |
| `-client-ip-header` | `CLIENT_IP_HEADER` | `client_ip_header` | 空 | 可选单值客户端 IP 头（仅允许单个头名，兼容 `IP` 与 `IP:port`，如 `CF-Connecting-IP`、`Fastly-Client-IP`、`CloudFront-Viewer-Address`、`X-Real-IP`） |
| `-node-secrets-file` | `NODE_SECRETS_FILE` | `node_secrets_file` | 空 | 节点级专属密钥映射文件（YAML/JSON `node_id: secret`，每条不少于 16 字节，覆盖全局密钥且不回退） |
| `-allow-force-rekey` | `ALLOW_FORCE_REKEY` | `allow_force_rekey` | 自动（仅在配置 `-node-secrets-file` 且未设全局 `SIGNAL_SECRET` 时为 `true`，其余为 `false`） | 是否允许已鉴权 Agent 通过 `force_rekey` 轮换已绑定的 Ed25519 公钥 |
| `-allow-anonymous-agents` | `ALLOW_ANONYMOUS_AGENTS` | `allow_anonymous_agents` | `false` | 显式允许匿名 Agent 注册（仅限本机或隔离测试；与 `SIGNAL_SECRET` / `-node-secrets-file` 严格互斥，同时配置时 Fail-Closed 拒绝；监听非回环地址时输出启动 `WARNING`） |
| `-allow-all-origins` | `ALLOW_ALL_ORIGINS` | `allow_all_origins` | `false` | 放行任意 WebSocket Origin（仅限开发测试；安全边界：关闭针对信令 WebSocket 的跨站 WebSocket 劫持 CSWSH Origin 校验，允许任意第三方站点页面发起信令连接；监听非回环地址时启动摘要会输出醒目 `WARNING`，生产环境严禁开启） |
| `-tls-auto` | `TLS_AUTO` | `tls_auto` | `false` | 生成仅含回环与配置域名的自签证书（不泄露局域网 IP；与 `-tls-cert`/`-tls-key` 互斥） |
| `-max-ip-conns` / `-max-ip-msgs` | `MAX_IP_CONNS` / `MAX_IP_MSGS` | `max_ip_conns` / `max_ip_msgs` | `64` / `120` | 每 IP（IPv6 按 `/64` 聚合）并发 WS 上限与访客 `/ws/client` 每 10 秒消息上限（已鉴权 `/ws/agent` 走独立每会话 `2000/10s` 高吞吐限流器） |
| `-static` | `STATIC_DIR` | `static_dir` | 空 | 外部前端静态目录（未设时使用编译期内嵌 `web.DistFS`；显式传入时于 `-check` 与启动期 Fail-Closed 校验全部 8 个必需前端产物，含 `worker_esm_patch.<hash>.js`） |
| `-metrics-addr` | `METRICS_ADDR` | `metrics_addr` | 空 | Prometheus `/metrics` 与 `/healthz` 监听地址（不得与 `-addr` 冲突；支持 `:0` 动态端口） |
| `-ready-file` | `READY_FILE` | `ready_file` | 空 | 同步 `net.Listen` 绑定主监听与指标监听后，以 `0600` 原子写入紧凑 JSON 就绪文件并在优雅退出时清理（拒绝尾部路径分隔符或目录；与 `-check`/`-health` 显式组合时 Fail-Closed 拒绝） |
| `-exit-on-stdin-eof` | — | — | `false` | **仅限 CLI Flag**（严禁入 YAML/环境变量）：当 `stdin` 遇到 EOF 时触发与 `SIGTERM` 一致的优雅停机（退出码 `0`）；与 `-check`/`-health` 互斥 |
| `-log-level` | `LOG_LEVEL` | `log_level` | `info` | 结构化日志级别（`debug` / `info` / `warn` / `error`，大小写不敏感；非法值 Fail-Closed 拒绝） |
| `-log-format` | `LOG_FORMAT` | `log_format` | `text` | Go 标准库 `log/slog` 输出格式（`text` 或 `json` NDJSON；非法值 Fail-Closed 拒绝） |
| `-version` / `-v` | — | — | `false` | 打印版本号并退出 |
| `-health` / `-health-url` | — / `HEALTH_URL` | — | `false` / 空 | 探测 `/healthz` 并校验 JSON `{"status":"ok"}` 后退出（未设 `-health` 时显式传入 `-health-url` 将 Fail-Closed 拒绝） |

---

## 3. 守护进程就绪契约、`/healthz` 与 Prometheus 指标

面向进程管理器、容器与桌面 GUI 编排，两个二进制提供以下稳定契约：

- **单行版本输出**：`-version` / `-v` 输出单行 `webrtc-gateway-agent <version>` 或 `webrtc-gateway-signal <version>`；
- **机器可读就绪文件（`-ready-file`）**：采用 `pkg/state.WriteAtomic` 以 `0600` 权限原子写入单行紧凑 JSON，优雅退出时尽力删除；若监听地址使用 `:0`（动态端口），就绪文件会回填操作系统实际分配的地址：
  - `signal`：`{"component":"signal","version":"...","pid":1234,"addr":"127.0.0.1:41234","tls":false,"metrics_addr":"127.0.0.1:41235"}`（主监听与指标监听均已同步 `net.Listen` 就绪）；
  - `agent`：`{"component":"agent","version":"...","pid":1235,"node":"homeserver","pk_hash":"...","metrics_addr":"127.0.0.1:41236"}`（代表本地身份/代理初始化与指标口就绪；与信令服务器的实时在线注册态以 `/healthz` 为准）；
- **`/healthz` 响应**：
  - `signal`（主监听与 `-metrics-addr` 监听均提供）：HTTP `200` `{"status":"ok","version":"..."}`；
  - `agent`（`-metrics-addr` 提供）：已注册信令时返回 HTTP `200` `{"status":"ok","version":"...","node":"...","pk_hash":"..."}`，未注册/重连中返回 HTTP `503` `status:"connecting"`（绝不在 `/healthz` 暴露 `pinned_portal_url` 或任何私钥/口令）。

### 3.1 Prometheus 指标清单（`/metrics`）

| 组件 | 指标名 | 类型 | 说明 |
| :--- | :--- | :--- | :--- |
| Agent | `webrtc_agent_active_sessions` / `webrtc_agent_active_streams` | gauge | 当前活跃访客会话数 / 活跃代理流数 |
| Agent | `webrtc_agent_auth_success_total` / `webrtc_agent_auth_failure_total` | counter | 通道内认证成功 / 拒绝累计次数 |
| Agent | `webrtc_agent_streams_served_total` | counter | 累计处理的 HTTP/WebSocket 流总数 |
| Agent | `webrtc_agent_mux_inbound_bytes` | gauge | 进程全局入站多路复用缓冲字节数 |
| Agent | `webrtc_agent_tx_bytes_total` / `webrtc_agent_rx_bytes_total` | counter | WebRTC DataChannel（控制面 + 数据面）无锁累计收发字节数 |
| Agent | `webrtc_agent_signaling_connected` | gauge | 当前是否已注册到信令服务器（`0` 或 `1`） |
| Agent | `webrtc_agent_signaling_reconnects_total` | counter | 信令重连尝试累计次数 |
| Agent | `webrtc_agent_ice_failed_total` | counter | PeerConnection 进入 ICE `Failed` 状态的累计次数 |
| Agent | `webrtc_agent_upstream_errors_total` | counter | 上游 HTTP/WebSocket 传输或 502 失败累计次数 |
| Agent | `webrtc_agent_build_info{version="..."}` | gauge | Agent 构建版本元信息（固定值 `1`） |
| Signal | `webrtc_gateway_registered_nodes` / `webrtc_gateway_active_clients` | gauge | 当前在线节点数 / 活跃访客信令连接数 |
| Signal | `webrtc_gateway_signaling_messages_total` / `webrtc_gateway_ratelimit_rejected_total` | counter | 累计放行信令消息数 / 限流拒绝数 |
| Signal | `webrtc_gateway_agent_rejections_total{code="..."}` | counter | 按固定有界枚举码统计的 Agent 拒绝次数（`auth_failed`、`key_mismatch`、`rate_limited`、`invalid_node`、`capacity`、`protocol_error`） |
| Signal | `webrtc_gateway_build_info{version="..."}` | gauge | 信令服务端构建版本元信息（固定值 `1`） |
