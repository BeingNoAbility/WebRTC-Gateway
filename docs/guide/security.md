# 安全机制与权限控制 (Security & Authentication)

> 适合：需要评估安全边界、威胁模型与口令、能力令牌机制的使用者、评估者与贡献者。

WebRTC Gateway 采用明确划分信任根的纵深防御架构，覆盖结构化 SDP 合成、Ed25519 身份验签、DTLS 通道内 RFC 9383 SPAKE2+ 认证、跨站双域沙箱与代理边界校验。

---

## 1. 结构化 SDP、传输层加密与 Ed25519 节点身份

WebRTC DataChannel 通过 DTLS 1.2 加密（SCTP over DTLS，RFC 8261 / RFC 8831），信令服务器不中继业务数据。为从根源消除 SDP 解析差异、分隔符注入及信令侧中间人攻击，采用结构化 `SessionDescriptor` + 持久化 **Ed25519 Agent 身份密钥** + 远端真实 DTLS 证书校验：

```mermaid
flowchart LR
    Agent["Agent (持久化 Ed25519 私钥)"] -->|"签名长度前缀结构化 Offer/Answer 转录"| Signal["信令服务器 (零数据中继 / 前端静态资产 TCB)"]
    Signal -->|"转发结构化 Answer + pk + sig"| Portal["浏览器 Portal"]
    Portal -->|"验签 + pk=/TOFU + 合成 16 行 SDP + 校验真实 DTLS 证书"| Decision{"全部校验通过?"}
    Decision -->|"通过"| DTLS["DTLS 控制通道执行 SPAKE2+ / 能力令牌认证"]
    Decision -->|"任一失败"| Block["红屏硬阻断并中止 PeerConnection"]
```

- **诚实信任边界（前端 TCB 与零数据中继）**：信令服务器不中继任何应用层明文或业务流量，且无权读取或离线暴破 DTLS 内的访客口令；但在纯浏览器零客户端模式下，Go `signal` 负责向浏览器交付 Portal、Service Worker 与 `patch.js` 静态资产，因此信令主机及反代处于**前端静态资产 TCB** 内。Portal CSP 严格锁定 `connect-src 'self'` 并禁止运行时 `?signal=` 覆写，所有前端资产于启动期按清单预渲染并带内容哈希与 SHA-256 `ETag`；
- **零原始对端 SDP 传递**：信令仅传输严格校验的 `SessionDescriptor`（`fp`、`ice_ufrag`、`ice_pwd`、`setup`、`mid`、`sctp_port`、`max_msg_size`、`sdp_ver`），双方本地确定性合成最小 16 行 RFC 8841 DataChannel-only SDP，从结构上消除多 `m=` 节与双指纹解析差异；
- **全模式 Pure Ed25519 验签与真实 DTLS 证书绑定**：无论是否启用 `-allow-public`，Agent 对长度前缀转录（`p2pgw-v7:answer-v2:`）做 Pure Ed25519 签名；Agent 侧始终校验 Pion `GetRemoteCertificate()`，浏览器侧在支持 `RTCDtlsTransport.getRemoteCertificates()` 的引擎（Chromium / Firefox）上直接校验远端真实证书指纹（在不支持该 API 的 WebKit/Safari 上依赖浏览器内置 DTLS 栈对已签名 SDP 指纹行的校验）；
- **公钥钉扎与 Fail-Closed SSH 风格 TOFU**：
  - 带 `#node?pk=<22字符SHA256摘要>` 的链接执行强钉扎校验且不可绕过；若节点已在 `IndexedDB` 记录不同 TOFU 指纹，URL `?pk=` 不得静默覆盖既有信任；
  - 裸 `#node` 访问在完成 Ed25519 验签与通道认证后才提交 TOFU 记录；`IndexedDB` I/O 失败严格 Fail-Closed；公钥变更在建联前即弹出红屏阻断。

---

## 2. 控制面与 DTLS 通道内 RFC 9383 SPAKE2+ 认证

### 1. 控制面：信令集群准入 (`SIGNAL_SECRET` / `-node-secrets-file`)

- Go 信令在 **HTTP WebSocket Upgrade 阶段**先校验 Origin 与合法 Upgrade 请求头（浏览器始终附带不可剥离的 `Origin`，凡携带空值、多值、外域或沙箱源 `Origin` 一律 403 拒绝；非浏览器 CLI/Agent 可省略 `Origin`，并仍受 Host 白名单、Bearer 密钥或 DTLS 通道内 SPAKE2+/能力令牌认证与每 IP 限流约束；同时拒绝携带请求体的升级请求并强制静态读写超时），再执行 `Authorization: Bearer <secret>` 校验与速率限流；
- 全局 `SIGNAL_SECRET` 与逐节点隔离文件 `-node-secrets-file` 均强制最小 **16 字节**熵长度（命中逐节点密钥时禁止回退至全局密钥，且采用 `(IP, nodeID)` 分片锁定避免单节点误配连坐其他节点）；
- 非显式开启 `-allow-anonymous-agents` 时，未配置任何注册密钥直接 Fail-Closed 拒绝启动；
- 节点首次注册通过长度前缀 `p2pgw-v7:register-v2:` Ed25519 挑战绑定归属，支持 `-bound-keys-file` 经 `AtomicFileStore` 跨重启原子持久化；配置了共享 `SIGNAL_SECRET` 时默认关闭 `-allow-force-rekey`（仅在单独使用逐节点密钥且未设全局 `SIGNAL_SECRET` 时默认开启），轮换密钥需服务端允许且 Agent 持合法密钥传入 `-force-rekey`。

### 2. 数据面：DTLS `p2pctrl` 内 RFC 9383 SPAKE2+ 认证

- **零离线暴破预言机**：访客口令（`ACCESS_SECRET`，与 `-allow-public` 互斥，并存启动即拒）结合已校验的 `agent_pk` 与 `node_id` 经 1-Block `PBKDF2-HMAC-SHA256`（300,000 次迭代）+ `HKDF-SHA256`（`p2pgw-v7:spake2p-w0w1`）派生为 SPAKE2+ 验证子（`w0`, `L = w1·G`），并在 DTLS `p2pctrl` 内完成 **RFC 9383 SPAKE2+（P-256）双向零知识认证**（验证双方 `confirm_p` 与 `confirm_v`，严格要求完成远端证书指纹核验并下发挑战后方受理 `AUTH_RESPONSE`，拒绝降级与认证前任何数据通道业务帧）；
- **先输入口令后建联与单连接单次尝试**：Portal 在收到 `JoinedDTO` 后先展示口令弹窗，待用户输入完毕再建立 `RTCPeerConnection`，避免人类输入耗时触发 10 秒 `UnauthSessionTimeout`；每条连接严格仅允许 1 次认证尝试；认证完成后 Portal 立即关闭信令 WebSocket；
- **抗 IPv6 轮换、单 IP 串行化与全局 Fail-Closed 限流**：`VisitorAuthLimiter` 先对 IPv4-mapped IPv6 调用 `Unmap()` 再将真实 IPv6 归一至 `/64` 前缀，同时执行单 IP 并发握手上限（`4`）、单 IP 认证尝试串行化、活跃 5 分钟锁定永不驱逐的 LRU 表、表满 Fail-Closed 及全局失败速率上限（60 次/分钟），且对信令传入的 `ClientIP` 严格按 `netip.ParseAddr` 校验；
- **统一静默重连与同标签刷新 Cookie 续用边界**：断连时按需重连信令、新建 `RTCPeerConnection` 并复用当前 Tab 内存派生的 `(w0, w1)` 静默完成完整 SPAKE2+ 重认证，不落盘明文口令且保活 `appFrame`；`owner` / `public` 会话可将服务端签发的不透明 `cookie_resume_token` 按 `(nodeId, verifiedPkHash, role)` 严格绑定存入当前标签页 `sessionStorage`（能力分享永不写入，重置沙箱即清空），使得同标签顶层刷新且 Agent 进程未重启时可续用内存中的 `ProxyCookieJar`（SPAKE2+ 凭据仍仅驻留内存并在 `pagehide` 清零，Agent 进程重启仍清空全内存 Cookie 池）。

---

## 3. Ed25519 能力分享令牌与持久化吊销

临时外部分享采用由 Agent Ed25519 私钥签名的结构化能力令牌（Capability Token）：

```json
{
  "v": 7,
  "jti": "unique-token-id",
  "node": "homeserver",
  "exp": 1795752000,
  "path_prefix": "/public",
  "readonly": true,
  "max_conns": 4
}
```

- **零密码再输入签发、跨进程锁合并与实时持续吊销**：Owner 可在 Portal 分享弹窗内经分片 `p2pctrl` 的 `CAP_REQ` 签发、列举并即时吊销能力令牌（未认证连接静默丢弃，已认证非 Owner 角色返回有界 `CAP_RESP` 显式拒绝且绝不修改状态文件），也可用 CLI `./bin/agent -mint-link 24h -mint-readonly -mint-path /public` 离线签发或 `./bin/agent -revoke-cap <jti>` 离线吊销；`-state-file` 经跨进程文件锁 + `AtomicFileStore` 读盘并集合并（`revoked` 只增不减）原子持久化——Owner 在线吊销与新访客认证校验均立即生效，存在活跃能力会话时运行中 Agent 每 **1 秒**执行轻量文件 `stat` 检查并在文件变更后约 1 秒内主动断开已吊销会话（空闲无活跃能力会话时维持 15 秒周期）；Portal 载入分享链接后立即使用 `history.replaceState` 清洗地址栏中的 `cap=` 参数；
- **后置双层路径范围与独立会话隔离**：Agent 在 `DestinationPolicy.Resolve` 同时校验解码规范路径与字面 `/` 分段线路径（确保 `%2F`、`..%2F`、空格及非 ASCII UTF-8 前缀既不被错误折叠，也无法突破 `TargetSubpath` 与 `path_prefix` 边界），并校验 `readonly`（剥离 `X-HTTP-Method-Override`）与运行时过期，同时为每个能力访客分配独立 `guestPool` 随机 `ProxyCookieJar`（`cap:<jti>:<rand>`），杜绝同链访客共享 `HttpOnly` 会话；
- **安全声明说明**：分享链接本质为持有者令牌（Bearer Capability），请为外部分享设置短有效期、最小路径前缀与只读权限，并在不需要时即时吊销。

---

## 4. 两档沙箱隔离、W3C Fetch 抗 CSRF 门禁与统一 Cookie 保护

- **启动期显式源与两档沙箱隔离**：信令非回环部署要求启动期显式配置 `-portal-origin` 与 `-sandbox-origin`（本地回环省略双源时默认启用 `*.localhost` 本地开发模式，也可显式加 `-dev`；不再从运行时 `X-Forwarded-Proto` 猜测协议）：
  - **Tier 1 跨站通配符隔离（推荐）**：Portal 与 `-sandbox-origin https://*.sandbox.example.net` 位于不同 eTLD+1，按节点与能力盐派生独立 `sbx-<24hex>` 源，同时隔离 Portal、不同节点与不同能力访客的 Storage / Service Worker；
  - **Tier 2 受限隔离**：固定单域跨站（`-sandbox-origin https://app.example.net`，Portal 与 App 跨站但多节点与能力访客共享单一沙箱源）或单根域同站通配符（`-allow-same-site-sandbox` + `Origin-Agent-Cluster: ?1`）。两种 Tier 2 模式下 Portal 顶部均显示非遮挡且可按本次会话手动关闭的受限隔离警示条（状态面板抽屉内持续保留 Tier 2 标识）；
- **零时间重叠桥接、外置 `boot.js`、响应安全头接管与 `appFrame` 沙箱**：引导用 `bridge.html` 仅在挂载 `appFrame` 之前短暂存活并附带 `sandbox="allow-scripts allow-same-origin"`，完成端口移交即从 DOM 移除（零时间重叠）；`/__p2p_gw__/sw.js` 要求 `Service-Worker: script` 或 `Sec-Fetch-Dest: serviceworker` 且带 `Cross-Origin-Resource-Policy: same-origin`；`/__p2p_gw__/boot.js` 仅响应 `destination === 'script'` 的已绑定脚本加载请求，拒绝普通 `fetch()` 读取；`bridge.js` 与 `patch.js` 拒绝 Service Worker 注册请求；HTML 响应注入外置 `<script src="/__p2p_gw__/boot.js">` + `patch.js`（零内联脚本），SW 通过指令级 CSP 重写保留上游策略并自动传递脚本 `nonce`；按需跨源隔离（`/?coi=1`）仅在隔离会话中下发 `COEP: require-corp` 与 `CORP: cross-origin` 并严格保留 `frame-ancestors` 与 SW 抗 CSRF 约束；为防止不可信上游污染或破坏沙箱源，代理与 SW 强制剥离上游 `Strict-Transport-Security`、`X-Frame-Options`、`Content-Security-Policy-Report-Only`、`Report-To`、`NEL`、`Clear-Site-Data`、`Alt-Svc`、`Service-Worker-Allowed` 与 `Origin-Agent-Cluster`（Tier 2 同站模式由网关统一重设 `?1`），缺失 `Referrer-Policy` 时补充 `same-origin`；`appFrame` 强制设置 `sandbox` 属性阻断 `top.location` 跳转；
- **W3C Fetch 抗 CSRF 门禁、受控子上下文绑定与单次下载令牌**：Portal CSP 锁定 `style-src 'self'`、`connect-src 'self'`、`form-action 'self'` 与 `frame-ancestors 'none'`，返回 `404` 拒绝 `/__p2p_gw__/sw.js` 与 `/__p2p_gw__/bridge.html`；SW 校验绑定 `(tabId, nextPath)` 且限 `GET`/`navigate`/`iframe` 的一次性 128 位 `enterNonce`，**无条件拦截全部 `destination === 'document'` 逃逸请求**（即使 `clientId` 已绑定），拦截全部未绑定空 `clientId` 子资源、跨站 POST 及跨站/空 Referrer 未绑定 `iframe`（仅经 W3C `replacesClientId`、已绑定根 `appFrame` 发出的单次短时 `P2P_EXPECT_NAV` 令牌、已绑定父窗口或根帧登记并校验浏览器强制同源证明（`Origin`、`Sec-Fetch-Site: same-origin` 或经验证的同源非网关 `referrer`，缺失全部同源证明或跨站/外源均立即 Fail-Closed 拒绝，且仅根帧同帧提交可延续 `isRoot = true`）的单次 `SW_EXPECT_CHILD_NAV` 令牌，或严格匹配唯一已绑定非网关 `WindowClient` 的同源 Referrer 放行合法导航，并在 Tier 2 多标签歧义下 Fail-Closed 拒绝）；`blob:<swOrigin>/...` Worker 与 `about:srcdoc` 继承子上下文仅在验证归属唯一活跃会话后以 `isRoot = false` 绑定，同源 `about:blank` / `about:srcdoc` 子 frame 同时由 `patch.js` 自动继承跨 Realm 兼容桥接（含 `navigator.serviceWorker` 保护）而不放宽抗 CSRF 门禁或跨域/不透明 `sandbox` iframe 隔离；同源 `<a download>` 经已绑定客户端申领一次性 128 位令牌走 `/__p2p_gw__/download`（仅限 `GET`/`navigate`/`iframe`，拒绝外域 3xx 跳转并限 5 跳，非 `2xx` 错误统一按沙箱纯文本隔离或 `204` 保活），杜绝浏览器绕过 SW 向信令暴露业务下载路径；按单标签页独立隔离 `clientToTab` 配额并保护 `rootClientId` 不被子 iframe 泛洪驱逐，且对导航与 HTML 响应强制下发 `Content-Security-Policy: frame-ancestors 'self' <portalOrigin>`；
- **统一单表 RFC 6265bis `ProxyCookieJar` 与内存 `CookieMirror` / `cookieStore`**：浏览器侧同时将 `Document.prototype.cookie` 与 W3C `window.cookieStore` 覆写为纯内存镜像且绝不写入真实浏览器 Cookie；Agent 侧 `ProxyCookieJar` 以统一单表配合 `httpOnly` / `visible` 独立配额隔离受保护 Cookie——服务端下发 `HttpOnly` Cookie 时清扫同域同名更特异路径上的客户端 Cookie，并经 Response TLV `opFlags` bit 6（`0x40`）下发**严格无值（`value == ""`）的 `HttpOnly` 占位守卫**，使浏览器侧 `document.cookie` 与 `window.cookieStore` 按 RFC 6265bis §5.7 同步静默拒绝同名 JS 覆写而不暴露任何 `HttpOnly` 敏感值；双端统一遵循 RFC 6265bis §5.6 单条 Cookie `len(name) + len(value) <= 4096` 字节上限、W3C 潜在可信回环源的 `Secure`/`__Host-`/`__Secure-` 语义、`credentials: 'omit'`、Mozilla PSL、Leave Secure Cookies Alone、`SameSite` 与 400 天 `MaxAge` 上限，经 P2PMux V8 行内 TLV 双向同步（SW 仅在 `REQ_ACK` 后提交变更并拒绝页面侧非信任 `SW_COOKIE_SYNC` 消息）。

---

## 5. 单目标代理边界、Fail-Closed mDNS、客户端 IP 透传与 `O_NOFOLLOW` 静态沙箱

- **严格单目标精确源、线路径保真与 WS 握手硬校验**：每个 Agent 仅允许转发至管理员显式配置的单一 `-target` 精确 `(scheme, host, port)` 及可选子路径，将安全判定用规范路径与线路径解耦以原样保留无字面点段的 `%2F`、`..%2F`、`//`、保留字符与空 `?` 查询，同时 Fail-Closed 拒绝 `/__p2p_proxy__/`、`//` 同源开放重定向、原始控制字符、反斜杠与 `..;` 穿越；消费 P2PMux V8 `FetchCtx` 位域（未置位 `SameOriginClient` 一律 Fail-Closed 判跨站）；`-upstream-host` 仅覆写虚拟主机 `Host`/源语义及默认 HTTPS SNI，不改变实际拨号目标；WebSocket 拨号禁用 302 重定向，并由 Go `WSProxy` 与 Portal `TunnelBridge` 双端严格校验 WHATWG / RFC 6455 `Sec-WebSocket-Protocol` 单一精确匹配（拒绝缺失、不匹配、未请求或重复子协议头）；Portal CSP 始终保持严格的 `frame-src <sandboxOrigin>` 约束，不对外部跨源 `302` 导航或跨源表单提交放宽策略；
- **Fail-Closed mDNS 候选清洗与可信代理从右向左剥离**：启用 `-ice-mdns=true`（默认）时，Agent 在出站 `OnICECandidate` 阶段强制丢弃一切非 `.local` 的 `typ host` 候选，并按 RFC 8828 §5.2 将 `srflx`/`relay` 中的 `raddr`/`rport` 置零，即使宿主禁用了 IPv6 或组播也绝不泄露内网真实 IP；Go 信令对 `r.URL.EscapedPath()` 做单次规范化解码防二次编码绕过，默认 `-trusted-proxies` 仅信任回环地址并从右向左剥离 `X-Forwarded-For`；
- **默认 Fail-Closed `O_NOFOLLOW` 的 Go `os.Root` 静态适配器**：`-dir` / `-file` 逐级调用 `os.Root.OpenRoot` 加 `O_RDONLY|O_NONBLOCK|O_NOFOLLOW` 打开，**默认拒绝全部符号链接**、点文件与 FIFO 阻塞（仅在显式启用 `-follow-symlinks` 时允许有限跳数解析，且目标真实路径必须严格位于根目录与当前能力 `path_prefix` 边界内），并默认对**全部**静态文件（含无扩展名文件）下发 `Content-Security-Policy: sandbox`。
