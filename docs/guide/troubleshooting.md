# 故障排查与常见问题 (Troubleshooting & FAQ)

> 适合：连接失败、认证被拒或页面异常时按症状查找原因的使用者与运维者。

部署配置见 [生产部署指南](./deployment)，参数全集见 [Agent 与服务端配置](./agent-configuration)，密码学与隔离模型见 [安全机制](./security)。

---

## 1. 常见故障排查

### 1. 页面长时间停留在“正在连接”或 ICE 连接失败

- **原因**：访客与内网 Agent 双方均位于对称型 NAT（Symmetric NAT）之后，STUN 无法完成直接打洞。
- **处理**：配置用户自建的 TURN 服务器（TURN 仅转发端到端 DTLS 密文）：

```bash
SIGNAL_SECRET=replace-with-cluster-secret \
ACCESS_SECRET=replace-with-visitor-secret \
TURN_PASS=replace-with-turn-secret \
./bin/agent \
  -id myhome \
  -signal wss://portal.example.com/ws \
  -target http://127.0.0.1:8080 \
  -turn-url turn:turn.example.com:3478?transport=udp \
  -turn-user turn_user
```

在浏览器右下角 SmartPill 面板中打开“网络设置”，也可填写 RFC 7065 格式的 TURN URI（注意格式为 `turn:host:port`，不要写成 `turn://host:port`）：

- **TURN 凭据完整性与刷新后重填**：填写 TURN URI 时必须同时提供非空用户名与非空白密码（缺少凭据或孤立填写用户名/密码会被 Fail-Closed 拒绝保存）。为避免凭据落盘，TURN 密码仅驻留当前标签页内存、不写入 `localStorage`；若勾选了“强制 TURN 中继模式”，刷新页面后须在网络设置中重新输入 TURN 密码（否则连接会立即提示缺少凭据而非等待握手超时）；
- **强制 TURN 中继与默认 `-ice-mdns=true`**：在禁用组播或无 mDNS 解析的隔离容器/VPC 环境中，开启默认 `-ice-mdns=true` 的 Agent 会按 Fail-Closed 隐私策略丢弃明文内网 `host` 候选。若此时仅在浏览器勾选“强制 TURN 中继模式”而未为 Agent 配置 TURN，TURN 服务器按 RFC 5766 无法为未知对端地址建立转发许可（`CreatePermission`），Portal 会在握手超时诊断中明确提示收到 `0` 个远端候选；请为 Agent 同步配置 `-turn-url` / `-turn-user` / `TURN_PASS`（推荐，保持 `-ice-mdns=true` 不泄露内网 IP），或仅在完全受控的可信内网中显式传入 `-ice-mdns=false`。

### 2. 服务端或 Agent 启动即退出（Fail-Closed 拒绝启动）

| 报错关键词 | 原因 | 解决方法 |
| :--- | :--- | :--- |
| `SIGNAL_SECRET (or node_secrets_file) is required unless -allow-anonymous-agents is explicitly enabled` / `must be at least 16 bytes` | 信令端未配置准入密钥（或密钥少于 16 字节）且未开启匿名模式 | 设置不少于 16 字节的 `SIGNAL_SECRET` / `SIGNAL_SECRET_FILE` / `-node-secrets-file`，或仅限开发期显式加 `-allow-anonymous-agents` |
| `must not have leading or trailing whitespace` / `contains forbidden control characters` | `SIGNAL_SECRET` 或 `-node-secrets-file` 密钥包含首尾空白、换行或控制字符 | 检查密钥文件或环境变量（`*_FILE` 仅剥离末尾 `\r\n`），移除多余空格或不可见控制符 |
| `non-loopback bind requires explicit -portal-origin and -sandbox-origin` / `must be configured together` | 非回环 `-addr` 省略了显式源，或仅配置了 `-portal-origin` / `-sandbox-origin` 其中之一 | 生产环境同时配置 `-portal-origin` + `-sandbox-origin`（单根域同站需加 `-allow-same-site-sandbox`）；本地开发请绑定回环地址（默认启用 `*.localhost`，或显式传入 `-dev`） |
| `ACCESS_SECRET is required` | Agent 未配置访客密钥 | 设置 `ACCESS_SECRET` / `ACCESS_SECRET_FILE`，或确需公开时显式加 `-allow-public` |
| `specify exactly ONE of -target, -dir, or -file` | 未指定或同时指定了多个工作模式 | 启动时明确传入 `-target`、`-dir`、`-file` 三者之一 |
| `unknown field ...` | YAML 配置文件存在拼写错误或非法字段 | 对照 `configs/*.example.yaml` 修正字段名（配置加载启用了 `KnownFields(true)`） |

### 3. 浏览器弹出红屏阻断：“Agent 身份公钥发生变化”

- **原因**：远端 Agent 使用的 Ed25519 公钥与链接中钉扎的 `?pk=` 指纹或浏览器 `IndexedDB` 此前记录的 TOFU 指纹不一致。
- **处理**：
  - 若你**未**重装或轮换 Agent 密钥，**立即中止访问**，排查信令服务器或网络链路是否遭劫持；
  - 若你在宿主机主动更换了 `-identity-key`（或使用了 `-ephemeral-identity` 重启了 Agent）：对裸 `#node` 访问可点击红屏弹窗中的重置信任按钮；对带 `?pk=` 的钉扎分享链接须由 Agent 重新签发新链接（钉扎链接绝不允许界面绕过）；
  - 若信令端返回公钥冲突拒绝 Agent 注册，在确认合法轮换后为 Agent 传入 `-force-rekey`（注意：配置了共享 `SIGNAL_SECRET` 时服务端 `-allow-force-rekey` 默认 `false`；仅在单独使用逐节点 `-node-secrets-file` 且未设 `SIGNAL_SECRET` 时默认开启，否则须在服务端显式开启 `-allow-force-rekey=true`）。

### 4. 浏览器 WebSocket 握手报 `403 Forbidden` 或 `421 Misdirected Request`

- **`421 Misdirected Request`**：请求的 `Host` 头不在 `PORTAL_ORIGIN` / `SANDBOX_ORIGIN`（或 `-dev` 模式下的 `localhost` / `*.localhost`）白名单内。确认反向代理透传了原始 `Host` 头，且未通过裸 IP 或未授权域名直连。
- **`403 Forbidden`（反代后方）**：浏览器发送的 `Origin` 头与服务端启动期配置的 `-portal-origin`（含协议与端口）不完全一致。核对反代对外协议/端口是否与 `-portal-origin` 一致；若访客全部触发同一 IP 限流，再在 `-trusted-proxies` 中添加反代真实 CIDR。
- **`403 Forbidden`（直接访问沙箱域名）**：直接打开或外站探测沙箱域名会触发 SW W3C Fetch 抗 CSRF 门禁；请始终通过 Portal URL（如 `https://portal.example.com/#node`）接入。

### 5. Docker 容器内 Agent 无法访问宿主机 `127.0.0.1:8080`

- **Linux 宿主机**：使用 `network_mode: "host"` 直接访问宿主机回环服务；
- **macOS / Windows Docker Desktop**：改用 bridge 网络，添加 `extra_hosts: ["host.docker.internal:host-gateway"]`，并将 `TARGET_URL` 指向 `http://host.docker.internal:8080`。

### 6. 反代本地自签名 HTTPS 服务（如 Proxmox VE、NAS 面板）报 `502`

- Agent 默认校验目标服务的 TLS 证书链；对使用自签证书的内网目标显式传入 `-insecure-target`（环境变量 `INSECURE_TARGET=true`）。

### 7. 应用依赖虚拟主机 `Host` 头或多域名资源聚合

- 每个 Agent 严格限定为单一 `-target` 精确源（不提供外域跨源代理）；
- 若目标位于本机 Nginx / Caddy / Ingress 虚拟主机后方，按需配置 `-upstream-host`（配合 HTTPS `-sni`）覆写上游 `Host` 头与对应 `Origin`/`Location`/Cookie 域；
- 若应用强依赖多子域或分离式 API 聚合、响应体链接改写，在 `-target` 下游部署本机通用反向代理（Nginx / Caddy）统一收口到单一本地入口后再接入 Agent，完整配方见 [本地反代协作与典型适配模式](./reverse-proxy-recipes.md)。

### 8. 通过脱敏连接生命周期日志定位掉线与认证拒绝

服务端与 Agent 均会输出经过控制字符净化的脱敏连接生命周期日志（绝不记录口令、能力令牌正文或内部 URL 查询串）：

- **信令端（`cmd/signal`）**：记录 `[Signal] Agent online ... auth=<true|false>`、`[Signal] Agent rejected ... code=NODE_OWNERSHIP_CONFLICT|REGISTRY_FULL` 与 `[Signal] Agent offline ... reason=disconnected|replaced|shutdown uptime=...`（其中 `replaced` 表示同一 `node_id` 新连接上线顶替旧会话）；
- **Agent 端（`cmd/agent`）**：记录 `[Agent] Visitor connected ... role=owner|capability|public`（能力分享附带 `jti=...`）、`[Agent] Visitor auth rejected ... code=RATE_LIMITED|AUTH_FAILED|CAP_INVALID|CAP_REVOKED_OR_FULL` 与 `[Agent] Visitor disconnected ... duration=...`，可用于区分网络断连、速率限流与能力令牌失效；
- **浏览器异常强杀（`SIGKILL`）的 ICE 收敛窗口**：访客正常关闭标签页或退出页面时会话立即清理；若访客浏览器进程被异常强杀且未发出关闭帧，Pion ICE 按默认保活窗口在约 **30 秒**（5 秒失活探测 + 25 秒失败判定）内收敛关闭会话，随后 `webrtc_agent_active_sessions` 归零并输出 `[Agent] Visitor disconnected`。

---

## 2. 常见问题 (FAQ)

### Q: 访客设备需要安装客户端或插件吗？
不需要。使用标准现代浏览器（Chrome、Edge、Safari、Firefox）直接打开 Portal 链接或分享链接即可连接。

### Q: 传输大文件会消耗公网信令服务器带宽吗？
不会。信令服务器只交换少量 JSON 握手消息；建立直连后全部数据在访客浏览器与内网 Agent 之间点对点传输。仅当双方均处于对称 NAT 且配置了自建 TURN 时，才消耗用户自建 TURN 的流量。

### Q: 如何安全地临时分享某个子目录或只读页面给外部访客？
在已认证的 Portal 面板中打开“分享链接”弹窗（或使用命令行 `./bin/agent -portal-url https://portal.example.com -mint-link 2h -mint-path /public -mint-readonly`），生成带 `?pk=...&cap=...&path=%2Fpublic` 的 Ed25519 能力链接。访客无需密码即可在限定路径与只读权限内访问，Owner 可随时在面板中一键吊销该令牌（也可用 `./bin/agent -revoke-cap <jti>` 离线吊销）。

### Q: 手机在 Wi-Fi 与蜂窝网络之间切换会丢失当前页面吗？
Portal 的统一静默重连会在底层连接断开后自动新建 `RTCPeerConnection`，复用当前 Tab 内存派生的 SPAKE2+ 验证器完成重认证，整个过程保持 `appFrame` 挂载不刷新且不重弹密码框。

### Q: 为什么点击 `window.open(..., '_blank')` 下载附件或刷新整个浏览器标签页后会重新要求输入口令？刷新后会丢失目标应用的登录 Cookie 吗？
为守住防沙箱逃逸与零凭据落盘边界，SW 无条件阻断裸沙箱源顶层打开（`destination === 'document'`），并将 `_blank` 弹窗路由至新的 Portal 标签页；同时 SPAKE2+ 验证器仅驻留当前标签页内存且在页面离开时立即清零，因此新标签页或顶层刷新仍需重新输入网关口令。但只要 Agent 进程持续运行，同一标签页刷新后 Portal 会凭绑定 `(nodeId, verifiedPkHash, role)` 的 `sessionStorage` 不透明 `cookie_resume_token` 自动恢复目标应用的 `HttpOnly` 与可见 Cookie（点击“重置沙箱”或重启 Agent 进程会清空全内存 `ProxyCookieJar`）。应用若通过同页导航或 `<a download>` 触发下载，则会直接在当前会话内 O(1) 流式下载，无需重新输入口令；此外，在直接根 `appFrame` 中点击外域普通 HTTP(S) 链接会自动在新标签页（`noopener,noreferrer`）打开，而外域跨源 `302` 导航与跨源表单提交仍受 Portal 严格 `frame-src` CSP 阻断（属于单目标隔离安全边界）。

### Q: Linux 上使用发行版 `chromium` 包提示 `Timed out waiting for sandbox Service Worker bridge to initialize`？
部分发行版打包的 Chromium（如 Debian `chromium` 156）默认策略会拒绝跨站 iframe 内的第三方 Service Worker 注册（控制台可见 `The user denied permission to use Service Worker`）。请改用官方 Google Chrome、Chrome for Testing 或 Microsoft Edge，或在浏览器设置中允许对应沙箱站点使用站点数据与 Service Worker。

### Q: 目标应用依赖 `SharedArrayBuffer` 或多线程 WASM，提示 `crossOriginIsolated` 未开启怎么办？
常规/持有者（Owner）访客可在 Portal 出现跨源隔离提示横幅时点击“切换至隔离模式”跳转至 `/?coi=1`；**能力分享链接访客需由 Agent 端开启**（设置 `-cross-origin-isolated`、`CROSS_ORIGIN_ISOLATED=true` 或 `cross_origin_isolated: true`）后重新打开分享链接。开启 COI 后，Portal 与 SW 会为沙箱响应强制附加 `CORP: cross-origin` 与 `COEP: require-corp`（对缺失或 `credentialless` 的 COEP 响应归一化为 `require-corp` 以兼容 Safari），任何加载不受支持外部第三方子资源的页面仍会受浏览器 COEP 策略限制。
