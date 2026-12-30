# 安全机制与权限控制 (Security & Authentication)

> 适合：想快速确认“信令服务器能不能看到我的数据/密码”的使用者，以及需要核验密码学与隔离边界的安全评估者和贡献者。

---

## 安全速览：谁能看到什么？

| 角色 / 场景 | 能看到什么 | 看不到 / 做不到什么 | 建议做法 |
| :--- | :--- | :--- | :--- |
| **公网信令服务器 (`signal`)** | 节点上线状态、访客 IP、双方握手参数；向浏览器交付门户与脚本资产（前端页面本身需信任该服务器） | **看不到**任何网页内容、文件与登录 Cookie；**看不到**也无法离线暴破你的访问密码 | 保护好 VPS 权限，开启 HTTPS 与 `-bound-keys-file` |
| **自建 TURN 中继（仅严苛 NAT 时启用）** | 加密后的 UDP/TCP 数据包外层地址、流量大小与时间 | **看不到**任何明文内容（转发的全是端到端 DTLS 密文） | 仅使用自己部署的 `coturn`，不依赖陌生公共 TURN |
| **持有临时分享链接的访客** | 仅限链接允许的路径前缀、有效期与只读权限 | 无法越权访问其他路径，也看不到管理员密码和其他访客的登录态 | 设短有效期、最小路径与只读，用完即撤销 |
| **被代理的内网应用本身** | 自己独立沙箱源内的页面与 Cookie | 无法读取门户控制权限，也无法偷取其他内网节点的 Cookie（Tier 1 跨站完全隔离） | 多服务或对外分享优先使用 Tier 1 双域通配符 |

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

- **诚实信任边界（前端 TCB 与零数据中继）**：信令服务器不中继任何应用层明文或业务流量，且无权读取或离线暴破 DTLS 内的访客口令；但在纯浏览器零客户端模式下，Go `signal` 负责向浏览器交付 Portal、Service Worker 与 `patch.js` 静态资产，因此信令主机及反代处于**前端静态资产 TCB** 内。Portal CSP 严格锁定 `connect-src 'self'` 并禁止运行时 `?signal=` 覆写，所有前端资产于启动期按清单预渲染并带内容哈希与 SHA-256 `ETag`。
- **零原始对端 SDP 传递**：信令仅传输严格校验的 `SessionDescriptor`（`fp`、`ice_ufrag`、`ice_pwd`、`setup`、`mid`、`sctp_port`、`max_msg_size`、`sdp_ver`），双方本地确定性合成最小 16 行 RFC 8841 DataChannel-only SDP，从结构上消除多 `m=` 节与双指纹解析差异。
- **全模式 Pure Ed25519 验签与真实 DTLS 证书绑定**：无论是否启用 `-allow-public`，Agent 对长度前缀转录（`p2pgw-v7:answer-v2:`）做 Pure Ed25519 签名；Agent 侧始终校验 Pion `GetRemoteCertificate()`，浏览器侧在支持 `RTCDtlsTransport.getRemoteCertificates()` 的引擎（Chromium / Firefox）上直接校验远端真实证书指纹（在不支持该 API 的 WebKit/Safari 上依赖浏览器内置 DTLS 栈对已签名 SDP 指纹行的校验）。
- **公钥钉扎与 Fail-Closed SSH 风格 TOFU**：
  - 带 `#node?pk=<22字符SHA256摘要>` 的链接执行强钉扎校验且不可绕过；若节点已在 `IndexedDB` 记录不同 TOFU 指纹，URL `?pk=` 不得静默覆盖既有信任；
  - 裸 `#node` 访问在完成 Ed25519 验签与通道认证后才提交 TOFU 记录；`IndexedDB` I/O 失败严格 Fail-Closed；公钥变更在建联前即弹出红屏阻断。
- **后量子传输现状与演进边界**：内置信令 HTTPS/WSS 与上游代理 TLS 客户端基于 Go 1.26 标准库，默认启用 TLS 1.3 混合 ML-KEM 密钥交换（`X25519MLKEM768`、`SecP256r1MLKEM768`、`SecP384r1MLKEM1024`）抵御“先截获、后解密（HNDL）”；WebRTC DataChannel 当前使用 DTLS 1.2，将随上游 `pion/webrtc/v5`（`pion/dtls/v4`）稳定后平滑升级至 DTLS 1.3 + 混合 `X25519MLKEM768`。Ed25519 签名仅用于在线防伪造与能力鉴权（不涉及历史流量回溯解密），SPAKE2+ 认证全程嵌套于 DTLS 密文通道内；长期算法敏捷性路线见 [演进规划](../TODO)。

---

## 2. 控制面与 DTLS 通道内 RFC 9383 SPAKE2+ 认证

### 1. 控制面：信令集群准入 (`SIGNAL_SECRET` / `-node-secrets-file`)

- **严格 WebSocket Upgrade 预检**：Go 信令在 HTTP Upgrade 阶段先校验 Origin 与合法升级头（拒绝空值、多值、外域或沙箱源 `Origin`，拒绝带请求体的升级请求并设静态读写超时），再执行 `Authorization: Bearer <secret>` 校验与速率限流。
- **最小熵长与逐节点隔离**：全局 `SIGNAL_SECRET` 与逐节点 `-node-secrets-file` 均强制最小 **16 字节**；命中逐节点密钥时禁止回退全局密钥，并按 `(IP, nodeID)` 分片锁定避免单节点误配连坐其他节点；未设密钥且未显式开启 `-allow-anonymous-agents` 时拒绝启动。
- **节点所有权绑定与轮换**：首次注册通过 `p2pgw-v7:register-v2:` Ed25519 挑战绑定归属，支持 `-bound-keys-file` 经 `pkg/state`（`LatestFileWriter` / `WriteAtomic`）跨重启原子持久化；使用共享 `SIGNAL_SECRET` 时默认关闭 `-allow-force-rekey`（仅在单独使用逐节点密钥且未设全局密钥时默认开启），轮换密钥需服务端允许且 Agent 传入 `-force-rekey`。

### 2. 数据面：DTLS `p2pctrl` 内 RFC 9383 SPAKE2+ 认证

- **零离线暴破预言机**：访客口令（`ACCESS_SECRET`，与 `-allow-public` 互斥）结合已校验的 `agent_pk` 与 `node_id` 经 `PBKDF2-HMAC-SHA256`（300,000 次）+ `HKDF-SHA256` 派生为 SPAKE2+ 验证子（`w0`, `L = w1·G`），并在 DTLS `p2pctrl` 内完成 **RFC 9383 SPAKE2+（P-256）双向零知识认证**，拒绝降级与认证前任何数据通道业务帧。
- **先输密码后建联与短生命周期信令**：Portal 在建联前弹出密码框避免人类输入触发 10 秒 `UnauthSessionTimeout`；每条连接严格限 1 次认证尝试；认证完成后立即关闭信令 WebSocket。
- **抗 IPv6 轮换与 Fail-Closed 限流**：`VisitorAuthLimiter` 先对 IPv4-mapped IPv6 调用 `Unmap()` 再将 IPv6 归一至 `/64`，同时实施单 IP 并发握手上限（`4`）、单 IP 认证串行化、单 IP 累计 **10 次**认证失败触发活跃 **5 分钟**锁定（锁定期内不驱逐，Offer 阶段即返回 `RATE_LIMITED` 与剩余等待秒数）、表满 Fail-Closed 与全局失败上限（60 次/分钟）。
- **静默重连与存活标签页 Cookie 续用**：断连时复用当前标签页内存 `(w0, w1)` 静默完成 SPAKE2+ 重认证且不刷新 `appFrame`；`owner`/`public` 会话在同浏览器已打开的存活标签页间可通过 Portal 同源内存通道与绑定 `(nodeId, verifiedPkHash, role)` 的 `sessionStorage` 不透明 `cookie_resume_token` 共享或同标签刷新续用 Agent 内存 `ProxyCookieJar`（绝不写入 `localStorage`，能力分享链接永不共享，口令永不落盘）。关闭该节点的全部标签页或重启 Agent 后，内存 CookieJar 即清空（同时依赖 `localStorage` 与 `HttpOnly` Cookie 的混合应用可能需要重新登录）。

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

- **在线/离线签发与即时吊销**：管理员可在 Portal 面板一键签发/列举/吊销（或用 `./agent -mint-link` / `-revoke-cap` 离线操作）；`-state-file` 经 `pkg/state`（`WithFileLock` 跨进程锁 + `WriteAtomic` 并集合并）持久化，运行中 Agent 在存在活跃能力会话时每 **1 秒**轻量检查文件变更并断开已吊销连接；Portal 载入分享链接后立即使用 `history.replaceState` 清洗地址栏 `cap=`。
- **双层路径边界与独立访客 Cookie 池**：Agent 在 `DestinationPolicy.Resolve` 同时校验规范解码路径与字面 `/` 线路径（同时对 WebDAV `Destination` 强制执行 `TargetSubpath` 与 `path_prefix` 禁锢），校验 `readonly`（剥离 `X-HTTP-Method-Override`）与过期时间，并为每位能力访客分配独立 `ProxyCookieJar`（`cap:<jti>:<rand>`）防止会话共享。
- **使用建议**：分享链接本质为持有者令牌（Bearer Capability），请尽量设置短有效期、最小路径前缀与只读权限，并在使用完毕后及时撤销。

---

## 4. 两档沙箱隔离、W3C Fetch 抗 CSRF 门禁与双池 Cookie 保护

- **启动期显式源与两档沙箱**：非回环部署必须显式声明 `-portal-origin` 与 `-sandbox-origin`：
  - **Tier 1 跨站通配符（推荐）**：Portal 与 `*.sandbox.example.net` 位于不同主域，按节点/能力派生独立 `sbx-*` 源实现全跨站隔离；
  - **Tier 2 受限隔离**：固定单域跨站或 `-allow-same-site-sandbox` 同站通配符（附 `Origin-Agent-Cluster: ?1`），Portal 顶部均显示可按会话关闭的提示条并在状态抽屉保留标识。
- **零时间重叠引导与沙箱响应头接管**：
  - 引导页 `bridge.html` 仅在挂载 `appFrame` 前短暂存在，端口移交完成立即移除；`sw.js` 与 `boot.js` 校验请求目标与来源；HTML 仅注入外置 `<script src="/__p2p_gw__/boot.js">` + `patch.js` 并按最小权限重写上游 CSP（绝不将 `script-src 'none'` / `default-src 'none'` 放宽为 `'self'`，仅精确放行两个网关脚本 URL 或每响应随机 `nonce`），同时在导航与 HTML 响应层下发交集策略 `object-src blob: data:`（绝不放宽上游 `object-src 'none'`）以零字节阻断 `<object>`/`<embed>` 绕过 SW 泄密；
  - 代理与 SW 强制剥离上游 `Strict-Transport-Security`、`X-Frame-Options`、`Content-Security-Policy-Report-Only`、`Report-To`、`NEL`、`Clear-Site-Data`、`Alt-Svc`、`Service-Worker-Allowed` 与 `Origin-Agent-Cluster`，缺失 `Referrer-Policy` 时补充 `same-origin`；`appFrame` 强制启用 `sandbox` 阻断 `top.location` 跳转，并在任意 Portal 弹窗打开时对 `appFrame` 启用 `inert` 防止焦点劫持。
- **W3C Fetch 抗 CSRF 门禁与受控子上下文**：
  - 严格校验一次性 128 位 `enterNonce`，**无条件阻断全部 `destination === 'document'` 顶层逃逸**，拦截未绑定子资源与跨站 POST；
  - 合法刷新与同源表单 POST 经 `replacesClientId`、`P2P_EXPECT_NAV` 或带浏览器同源证明（`Origin` / `Sec-Fetch-Site: same-origin` / 同源非网关 `referrer`）的 `SW_EXPECT_CHILD_NAV` 放行；
  - `blob:` Worker 与 `about:srcdoc` 仅在归属唯一活跃会话后以 `isRoot = false` 绑定；同源 `<a download>` 经一次性 128 位令牌走 `/__p2p_gw__/download` 执行 O(1) 流式下载；按标签页隔离 `clientToTab` 配额防止子 iframe 驱逐根帧。
- **双表独立配额 RFC 6265bis `ProxyCookieJar` 与纯内存 `CookieMirror`**：
  - 浏览器侧将 `document.cookie` 与 `window.cookieStore` 覆写为纯内存镜像，绝不写入真实浏览器 Cookie；
  - Agent 侧 `ProxyCookieJar` 以 `httpOnly` / `visible` **双表独立配额**（`httpOnly` 与服务端 `visible` 各设独立 256 条 / 64 KiB 上限，前端 JS 写另设独立 128 条 / 16 KiB 上限；池满时在各自独立池内按 LRU / 创建序确定性淘汰并向浏览器同步淘汰增量，可见 Cookie 洪泛永不驱逐 `HttpOnly`）隔离受保护 Cookie，并严格依据虚拟目标源（`-target` 或 `-upstream-host`，而非浏览器沙箱域）校验 `Set-Cookie Domain` 属性，通过响应 TLV `opFlags` 位 6（`0x40`）仅下发**无值（`value == ""`）占位守卫**阻止同名 JS 覆写而不泄露任何 `HttpOnly` 值；双端统一执行 RFC 6265bis §5.6 单条 4096 B 上限、`credentials: 'omit'`、PSL、`SameSite` 与 400 天 `MaxAge` 上限。

---

## 5. 单目标代理边界、Fail-Closed mDNS、客户端 IP 透传与 `O_NOFOLLOW` 静态沙箱

- **严格单目标精确源、解压炸弹防护与 WS 硬校验**：每个 Agent 严格限定单一 `-target` 精确源及可选子路径，规范路径与线路径解耦以拒绝开放重定向、控制字符、反斜杠与 `..;` 穿越；WebDAV `Destination` 对全部目标（含无子路径根目标）统一强制校验精确同源（仅放行单斜杠相对路径、`TargetOrigin()`、`EffectiveOrigin()` 或同源客户端 `virtualOrigin`，其余 Fail-Closed 403）并禁锢于 `TargetSubpath` 与能力 `path_prefix` 边界内；双端流式解压均实施 **输出 ≥ 16 MiB 且膨胀比 > 1024×** 的解压炸弹拦截阈值（并非 16 MiB 文件体积上限，普通 GB 级流式下载不受限制）；WS 拨号禁用 302 重定向、强制单会话 `64` 连接服务端上限与 `Sec-WebSocket-Protocol` 单一精确匹配。
- **Fail-Closed mDNS 候选清洗与可信代理剥离**：默认 `-ice-mdns=true` 在出站候选阶段强制丢弃非 `.local` 的 `typ host` 候选并按 RFC 8828 §5.2 将 `raddr`/`rport` 置零，防止泄露内网 IP；信令端单次规范化路径并从右向左按 `-trusted-proxies` 剥离 `X-Forwarded-For`。
- **默认 Fail-Closed `O_NOFOLLOW` 静态适配器**：`-dir` / `-file` 逐级调用 Go `os.Root.OpenRoot` 加 `O_RDONLY|O_NONBLOCK|O_NOFOLLOW`，默认拒绝全部符号链接、点文件与 FIFO 阻塞，并对全部静态文件默认下发 `Content-Security-Policy: sandbox`。
