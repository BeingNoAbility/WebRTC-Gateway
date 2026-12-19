# 系统架构与核心设计 (Architecture & Design)

> 适合：想理解组件分工、数据流与沙箱隔离设计的评估者与贡献者；只想部署的读者可先跳过。

WebRTC Gateway 由三大解耦组件构成：
1. **Browser Client（模块化浏览器运行时）**：包含独立 Portal（内容哈希 `/__p2p_gw__/portal.<hash>.js` 与 `portal.<hash>.css`）、一次性引导桥接页（`/__p2p_gw__/bridge.html` 与 `/__p2p_gw__/assets/bridge.<hash>.js`）、模块化 Service Worker（`/__p2p_gw__/sw.js`）、外置启动脚本（`/__p2p_gw__/boot.js`）、纯兼容层模块化 DOM 与内存 `CookieMirror` 补丁（`/__p2p_gw__/assets/patch.<hash>.js`）以及 TypeScript P2PMux V8；
2. **Signaling Server（单一权威 Go 信令）**：单二进制 `cmd/signal`（`-tags embedweb` 于启动期预渲染内容哈希前端资产与 SHA-256 ETag），仅撮合结构化 `SessionDescriptor` Offer/Answer 与 ICE 候选，绝不中继或解码业务数据；
3. **Agent Daemon（内网守护进程）**：持久化 Ed25519 身份、RFC 9383 SPAKE2+ DTLS 通道内认证、单 PC 12 通道统一多路复用 P2PMux V8 与 Pure Pipe HTTP / 16 KiB 流式 WebSocket / `O_NOFOLLOW` `os.Root` 代理。

---

## 1. 端到端系统交互时序

```mermaid
sequenceDiagram
    autonumber
    actor Visitor as 访客浏览器 (Portal Origin)
    participant Signal as 信令服务 (Go Signal)
    participant Agent as 内网 Agent (Ed25519 Identity)
    participant Target as 本地服务 / os.Root 静态目录

    Agent->>Signal: Upgrade Bearer SIGNAL_SECRET + Ed25519 register-v2 注册节点
    Visitor->>Signal: 连接 /ws/client/{node_id}，获取 agent_pk 并先校验 pk=/TOFU
    Visitor->>Signal: 发送结构化 SessionDescriptor Offer + 32B Nonce
    Signal->>Agent: 转发 Offer（覆盖写入权威客户端 IP）
    Agent->>Signal: 回复结构化 Answer + Pure Ed25519 长度前缀签名
    Signal->>Visitor: 转发 Answer
    Note over Visitor,Agent: 双端确定性合成 16 行 SDP，并在 DTLS 建连后校验远端证书指纹

    Visitor<<->>Agent: 单 PeerConnection + 分片 p2pctrl + 12 条有序多路复用 DC（HTTP & WS）
    Visitor<<->>Agent: p2pctrl 内完成 RFC 9383 SPAKE2+ 双向零知识认证或能力令牌校验
    Note over Visitor,Agent: 业务数据仅在端到端 DTLS 加密通道内传输

    Visitor->>Agent: 跨站沙箱 SW -> Transferable 流桥接 -> P2PMux V8 TLV 请求
    Agent->>Target: 经 DestinationPolicy + ProxyCookieJar 转发 HTTP/WS
    Target-->>Agent: 响应头与流式 Body
    Agent-->>Visitor: 多路复用通道回传（原生流式 Gzip 压缩 + 内存 CookieMirror 同步）
```

---

## 2. 单 PC 统一多路复用数据面与原生流式 Gzip

- **信道拓扑**：每个访客会话仅维持 1 条 `RTCPeerConnection`，通过 `{ negotiated: true, ordered: true }` 预协商 1 条支持 `FlagMore` 分片的控制通道 `p2pctrl`（`id=0`）与 12 条有序多路复用业务通道 `p2p_01..p2p_12`（`id=1..12`），按单调递增的 `StreamID`（会话内统一递增分配并保证所属有序通道内严格递增）统一承载 HTTP 与流式 WebSocket（零动态 DCEP 建道）。详细线格式与校验规则见 [P2PMux V8 协议规范](./protocol-specification)。
- **低队头阻塞与纯载荷字节流控**：并发请求均衡调度到 12 条独立有序 SCTP 通道，同一流的头帧、数据帧与流控帧保持严格因果顺序；线协议 `CREDIT` 仅计算纯载荷字节并按 `128 KiB` 或 `256` 分片回补，彻底消除槽位复用竞态与海量小包 SSE 窗口耗尽问题。
- **原生流式 Gzip 压缩与非协商内容编码有界解压**：Service Worker 通过 `FetchCtx` 声明客户端原生解压能力，Agent 对携带 `Range` 的上游请求显式强制设置 `Accept-Encoding: identity` 使字节范围留在明文空间，对其余可压缩响应使用 Go 标准库 `compress/gzip` 流式压缩并在每次写入后立即 `Flush`（`x-gzip` 归并透传；SSE、非完整分段 `206 Partial Content`、`Cache-Control: no-transform` 与空体自动旁路并保留强 `ETag`；原始未压缩响应启用透明隧道 Gzip 时保留精确明文 `Content-Length`），通过 `RespFlag.DECOMPRESS_GZIP` 通知浏览器调用原生 `DecompressionStream('gzip')`（支持未拉取前立即取消上游、`decompWriter.ready` 背压同步、首块 0B 窥探、≤ 64 KiB `Z_SYNC_FLUSH` 无尾 gzip 响应经 `deflate-raw` 校验回退以及 ≥ 16 MiB 起算 1024× 膨胀比炸弹上限保护）；对上游无视 `Accept-Encoding` 返回的非协商、多达 4 层堆叠编码（含顽固上游返回的完整表示 `206`，即单条 `Content-Range: bytes 0-(N-1)/N`，解压同时按 RFC 9110 §8.8.3.3 / §14.4 剥离压缩态 `Content-Range`、将强 `ETag` 弱化为 `W/...` 并把状态码归一化为 `200 OK`，而截断或非零偏移分段仍旁路）`br`、`deflate`（含 RFC 1951 raw deflate 回退）、`zstd` 或旧浏览器场景下的 `gzip`/`x-gzip`，Agent 侧以同样 1024× 膨胀比炸弹上限执行 O(1) 多层流式解压后再下发，避免 SW 合成 `Response` 将压缩字节当作明文交付；
- **短生命周期信令、响应头超时与统一静默重连**：DTLS 通道认证完成后 Portal 立即关闭信令 WebSocket（初始 ICE 失败时同样关闭）；Agent 上游 HTTP 代理与 SW 响应头等待默认均为 **120 秒**（流式响应体发出响应头后不受总时长限制）；ICE/PC/控制通道断开后，Portal 按需重连信令并建立新 `RTCPeerConnection`，复用当前 Tab 内存派生的 SPAKE2+ `(w0, w1)` 静默完成重认证，保持 `appFrame` 挂载不重载且不重弹密码框；在同标签页顶层刷新 Portal 或网络闪断重连时，若 Agent 持续在线，`owner`/`public` 会话可凭绑定 `(nodeId, verifiedPkHash, role)` 的 `sessionStorage` 不透明 `cookie_resume_token` 续用同一 `ProxyCookieJar`（不落盘任何口令或能力令牌；若 Agent 进程重启则纯内存 Cookie 池随之清空）。

---

## 3. 两档沙箱隔离与模块化浏览器运行时

### 1. 启动期显式源、一次性引导桥接 (`/__p2p_gw__/bridge.html`) 与一次性 `enterNonce`

- **启动期显式源、两档沙箱隔离与按需跨源隔离（COI）**：信令非回环部署要求启动期显式配置 `-portal-origin` 与 `-sandbox-origin`（本地回环省略双源时默认启用 `*.localhost` 本地开发模式，也可显式使用 `-dev`），不依赖运行时 `X-Forwarded-Proto` 猜测；**Tier 1 跨站通配符隔离**（不同 eTLD+1 派生本机私有盐 HMAC `sbx-<24hex>` 源，能力分享访客按 Tab 分配 128 位随机 `sbx-<32hex>` 源）提供完整站点与节点隔离；**Tier 2 受限隔离**包含固定单域跨站与 `-allow-same-site-sandbox` 同站通配符（下发 `Origin-Agent-Cluster: ?1`），两种 Tier 2 模式下 Portal 顶部均显示可按本次会话手动关闭的受限警示条（状态面板抽屉内持续保留 Tier 2 标识）；为支持 `SharedArrayBuffer` / 多线程 WASM 等 COI 应用，Portal 与 `bridge.html` 下发 `Cross-Origin-Opener-Policy: same-origin`（`bridge.html` 附带 `CORP: cross-origin`），并在 Agent 启用 `-cross-origin-isolated` 或用户点击 Portal 横幅切换至 `/?coi=1` 后，由 Signaling 为 `/` 与 `bridge.html?tab=...&coi=1` 附加 `Cross-Origin-Embedder-Policy: require-corp`、`appFrame` 携带 `allow="clipboard-write; fullscreen; cross-origin-isolated"`，且 SW 在 COI 会话中为沙箱导航与响应强制补全/规范化 `CORP: cross-origin` 与 `COEP: require-corp`；
- **零时间重叠引导、Transferable 流桥接与 W3C Fetch 抗 CSRF 门禁**：Portal 源拒绝服务 `/__p2p_gw__/sw.js` 与 `/__p2p_gw__/bridge.html`（返回 `404`），CSP 严格锁定 `style-src 'self'`、`connect-src 'self'`、`form-action 'self'` 与 `frame-ancestors 'none'`；沙箱侧 `/__p2p_gw__/sw.js` 要求 `Service-Worker: script` 或 `Sec-Fetch-Dest: serviceworker` 并带 `Cross-Origin-Resource-Policy: same-origin`；`bridge.js` 与 `patch.js` 拒绝 Service Worker 注册请求；Portal 仅在未挂载 `appFrame` 时短暂挂载带 `sandbox="allow-scripts allow-same-origin"` 的 `/__p2p_gw__/bridge.html?tab=<tabId>` 完成 SW 注册与 `bridgePort` 移交，收到 `P2P_BRIDGE_READY` 后**立即从 DOM 移除 `bridgeFrame`** 再创建 `appFrame`；SW 与 Portal 间优先通过原生 Transferable `ReadableStream` 零拷贝桥接 HTTP 请求/响应体（在不支持流转移的 Safari 17–26.x 自动回退同端口 `ArrayBuffer` 拉取分块流控，并在 Firefox `request.body === undefined` 时自动回退 `arrayBuffer()`）；挂载 `appFrame` 前经 `bridgePort` 向 SW 注册绑定 `(tabId, nextPath)` 的一次性 128 位 `enterNonce`（Gecko/Firefox 引擎通过无脚本 `200 <meta http-equiv="refresh">` 过渡以规避 SW 3xx 导航误报，并配合精确路径绑定的 `expectRedirectTarget` 继承根会话），SW 无条件阻断一切 `destination === 'document'` 逃逸（即使 `clientId` 已绑定）、拦截未绑定子资源与跨站 POST、通过 W3C `replacesClientId` 或（在省略该字段的引擎中经有界 `80 ms` 的 `waitForExpectedRootNav` 等待并校验浏览器级同源证明）由已绑定根 `appFrame` 发出的单次短时 `P2P_EXPECT_NAV` 令牌放行合法刷新与历史导航（若 Firefox `location.reload(true)` 绕过 SW 造成未受管子帧，Portal 联合 SW 在 `load` 时检测未消耗窗口并自动经新 `enterNonce` 恢复控制器）、按单标签页独立隔离 `clientToTab` 配额并下发 `frame-ancestors 'self' <portalOrigin>`；
- **不可信租户防御**：Portal `TunnelBridge` 与 Go Agent 将整个沙箱源视为不可信租户——请求头在边界处剥离伪造转发头（TLV 控制面强制单包 64 KiB 上限、至多 1024 条头与 256 条 Cookie 增量），下载补窗 `ackConsumed` 严格受限于已投递载荷字节，WebSocket 与 HTTP 待写队列强制字节与并发上限（16 MiB 单消息上限），且 `HttpOnly` / `Secure` Cookie 由 Agent 内存中的 RFC 6265bis `ProxyCookieJar`（单条 4096 B 上限，按 `httpOnly` `256 条 / 64 KiB`、服务端 `visible` `256 条 / 64 KiB` 与客户端 JS `visible` `128 条 / 16 KiB` 三个隔离配额池分别限额，并通过响应 TLV `opFlags` 位 6 `0x40` 仅以 `valLen=0` 同步 `HttpOnly` 占位标记而永不把秘密值下发给沙箱 JS）集中保护。

### 2. 流式 HTML5 头部注入、外置 `boot.js` 与内存 `CookieMirror`

- **字节级 HTML5 分词器、外置 `boot.js` 与指令级 CSP 重写**（`web/src/sw/html_injector.ts`、`csp_rewriter.ts`、`fetch_router.ts`）：完整处理 HTML5 注释、未加引号属性、`<template>`/`<svg>`/`<math>` 嵌套与自闭合（含异域自闭合 `<title/>` 与 `<![CDATA[...]]>`）、UTF-16 BOM 旁路与跨块 UTF-8 BOM；遇到无 `<head>` 文档或先于 `<head>` 出现的可执行 `<script>` 时严格在首段 `<script>` 之前注入；HTTP 头省略 `charset=` 时在 `<head>` 内最多前窥 1024 字节避免将 `<meta charset>` 挤出预扫描窗口，仅注入约 140 字节的外置 `<script src="/__p2p_gw__/boot.js">` + `patch.js`（零内联脚本文本）；SW 响应 `/__p2p_gw__/boot.js` 并在保留上游 CSP 的前提下按最小权限指令级重写：精确匹配 `backendOrigin` 改写为 `'self'`、带路径的 `backendOrigin/path`（及 `connect-src` 下的 `ws(s)://backend/path`）按大小写原样改写为沙箱同源路径 `${swOrigin}/path`（Fail-Closed 阻断 userinfo / 后缀 / 端口伪造，且 `object-src` `blob:` 合成严格限定整源放行）、并仅精确放行两个网关脚本 URL 或传递/生成每响应随机 `nonce`（绝不将 `script-src 'none'` / `default-src 'none'` 放宽为 `'self'`），对发生转换的响应剥离强 `ETag`；
- **内存 `CookieMirror`、W3C `cookieStore` 与 `EventSource`**：模块化 `web/src/patch/` 同时将 `Document.prototype.cookie` 与 W3C `window.cookieStore` 覆写为纯内存镜像且绝不写入真实浏览器 Cookie，经 P2PMux V8 行内请求/响应 TLV 与 Agent `ProxyCookieJar` 双向同步增删（采用非破坏性窥探与 `REQ_ACK` 确认后提交，严格遵守 `credentials: 'omit'` 并拒绝页面侧 `SW_COOKIE_SYNC`）；内置零依赖 WHATWG HTML §9.2 Fetch 驱动的 `EventSource` 包装层以规避 Chromium SW 丢失重连 `Last-Event-ID` 的平台缺陷；
- **同源导航、`<object>`/`<embed>` 白名单、Worker 兼容与外域链接拦截**：在 Gecko/Firefox 引擎中对同源 `fetch(..., { keepalive: true })` 自动剥离 `keepalive` 标志并在跨源改写重建 `Request` 时通过 `arrayBuffer()` 保留非 GET/HEAD 正文；在 WebKit 引擎中仅对并发派生相同 URL 的 `#2..N` 同源 HTTP `Worker` 附加内部查询参数 `__p2p_gw_wk`（由 SW 在 `destination === 'worker'` 时剥离），防止 WebKit 请求合并绕过 SW；`object_embed_patch.ts` 对同源 `<object>`/`<embed>` 执行严格 Fail-Closed 白名单校验（仅放行非活动文档 MIME 或精确 `image/svg+xml`，拒绝活动 HTML/XML、空 MIME 嗅探与 `X-Frame-Options: DENY`），在保留子资源响应头完整性的前提下通过 `blob:` URL 渲染 PDF/SVG/媒体；将直接根 `appFrame` 中未取消的同帧外域 HTTP(S) 链接点击改以新标签页（`noopener,noreferrer`）打开而不放宽 Portal `frame-src` CSP；由同源父帧对 `<form method="POST">` 等非 GET 同源子帧导航预登记 `SW_EXPECT_CHILD_NAV`（严格要求浏览器级同源证明：无证明 0 ms Fail-Closed，有证明最多等待 200 ms 完成绑定）；拦截同源 HTTP(S) `<a download>`（含离屏 `a.click()`）并经单次 128 位令牌路由至 `/__p2p_gw__/download` 执行 O(1) 流式下载（自动补齐 RFC 6266 §4.3 ASCII `filename` 回退；遇上游严格 `frame-src 'none'` CSP 自动回退当前帧流式导航，避免 Chromium 绕过 SW 将下载路径泄漏给信令服务器）；
- **Fetch 元数据合成、WebDAV 改写、子上下文归属与 PWA 盾护**：在 SW 边界为缺失头部的请求按可信上下文合成 `User-Agent` 与 `Sec-Fetch-*`（Agent 端无客户端 UA 时设为空串以抑制 `Go-http-client/1.1`），并在同源客户端 WebDAV 请求中将沙箱 `Destination` 重写为后端源（非 Owner 会话中 Agent 将 `http://<nodeID>.internal` 翻译为 `EffectiveOrigin()`）；为同源子 `<iframe>` 与继承同源子上下文（`blob:` Classic/Module Worker、`about:srcdoc`）建立受 `tabId` 约束的父窗口登记与已绑定 `WindowClient` 归属绑定（统一 `isRoot = false`）；并私有保存真实 `navigator.serviceWorker` 句柄对外屏蔽 `/__p2p_gw__/sw.js` 的 `register`/`unregister`/`getRegistrations` 调用，防止内网 PWA 误卸载隧道 SW；
- **会话活跃回收与 SW 休眠重建（与 ICE 静默重连的语义区分）**：SW 在新会话接入与定期清理时通过 `BRIDGE_PING`（3000 ms）主动探测并删除已关闭/刷新标签的失效会话；若浏览器在空闲期回收 SW，SW 按标签页向存活同源嵌套 `appFrame` 发送 `P2P_SW_EVICTED`，Portal 经 `PORTAL_PING` 核实端口失效后先卸下 `appFrame`、重新执行零时间重叠的短暂 `bridgeFrame` 引导后再重建 `appFrame` 文档（保留应用 Cookie 与存储，但会重置页内 `window` 内存态）；与此相对，底层 ICE / DataChannel 断线重连不会拆卸或重载 `appFrame`，页内状态完整保留且 `VirtualEventSource` 通过内部 `x-p2p-tunnel-unavailable` 标记自动无缝重连。

### 3. 前端模块分层 (`web/src/`)

- `web/src/protocol/`：P2PMux V8 线协议帧编解码、二进制 TLV 编解码与 12 通道统一多路复用器；
- `web/src/shared/`：严格类型 Transferable 流 IPC 契约、WebCrypto / HKDF、RFC 9383 SPAKE2+、Fail-Closed Ed25519 TOFU 存储、结构化 SDP 抽取/合成、两档沙箱源推导、严格 URL / WebDAV `Destination` 重写与 `Accept-Language` / `User-Agent` 合成；
- `web/src/portal/`：薄入口 `app.ts`、可依赖注入单测的 `PortalController`（`portal_controller.ts`）与 `SandboxMountManager`（`sandbox_mount.ts`）、配置与 RFC 7065 ICE 校验、信令客户端、单 PC 传输与静默重连、3 态认证状态机、遥测采集、跨站 Transferable 桥接、舞台恢复与模态 `inert`/焦点管理（`stage_recovery.ts`）、零依赖纯 TS 内联 SVG 二维码编码器（`ui/qr_svg.ts`）、外置样式与轻量 UI；
- `web/src/bridge/`、`web/src/sw/` 与 `web/src/patch/`：一次性引导桥接页、无环 DAG 模块化 Service Worker（可单测运行时工厂 `sw.ts`、`fetch_router.ts` 编排层、`csp_rewriter.ts`、`response_headers.ts`、`request_headers.ts`、`fetch_auth.ts`、`gateway_pages.ts`、`tunnel_exec.ts`、`download_handler.ts`、`session_registry.ts`、Transferable 流桥接、原生 Gzip 解压、字节级 HTML5 外置注入与内存 `CookieMirror`）以及仅作兼容层的 DOM / Fetch / XHR / WebSocket / EventSource / Navigation / 子帧桥接（`child_iframe_patch.ts`）与 `<object>`/`<embed>` 白名单补丁（`object_embed_patch.ts`）。

---

## 4. 两档沙箱部署形态对比

| 维度 | Tier 1 跨站双域通配符（推荐） | Tier 2 受限隔离：固定单域跨站 | Tier 2 受限隔离：单根域同站通配符 |
| :--- | :--- | :--- | :--- |
| **域名与证书** | 两个不同 eTLD+1 域，沙箱侧泛域证书 | 两个不同 eTLD+1 固定主机，普通单域证书 | 单根域 + 通配符子域证书 |
| **关键参数** | `-portal-origin` + `-sandbox-origin https://*.sandbox.example.net` | `-portal-origin` + `-sandbox-origin https://app.example.net` | `-portal-origin` + `-sandbox-origin https://*.sbx.example.com` + `-allow-same-site-sandbox` |
| **隔离特性** | Portal、多节点与能力访客全跨站独立源隔离（无警示条） | Portal 与应用跨站，但多节点/能力访客共享单一沙箱源（显示 Tier 2 警示条） | 节点独立源 + `Origin-Agent-Cluster: ?1`，与 Portal 同站（显示 Tier 2 警示条） |
| **适用场景** | 多节点生产环境与企业内网（推荐默认） | 暂无通配符证书、单节点或互信自用场景 | 仅有单域名且仅穿透互信自用应用 |

---

## 5. Go 后端包分层与并发锁序不变量

### 1. 无环包依赖分层 (`cmd/` & `pkg/`)

| 层级 | 包路径 | 职责与允许依赖方向 |
| :--- | :--- | :--- |
| **基础原语层** | `pkg/protocol`、`pkg/config`、`pkg/state` | 零业务依赖：`pkg/protocol`（仅标准库，帧与 TLV 编解码）、`pkg/state`（单写者原子持久化与跨平台文件锁）、`pkg/config`（严格 YAML/环境配置、`log/slog` 日志初始化与基于 `pkg/state` 的优雅停机/就绪文件辅助）。 |
| **传输与代理层** | `pkg/mux`、`pkg/proxy` | 仅依赖基础层：`pkg/mux` 依赖 `pkg/protocol` 实现 P2PMux V8 多路复用与多层内存预算；`pkg/proxy` 依赖 `pkg/mux` 与 `pkg/protocol` 实现单目标 HTTP / 流式 WS / `os.Root` 静态代理与双池 `ProxyCookieJar`。 |
| **控制与编排层** | `pkg/signaling`、`pkg/agent` | `pkg/signaling` 依赖 `pkg/config` 与 `pkg/state` 承担信令撮合、Origin/CSP/限流与内嵌资产分发；`pkg/agent` 组合 `pkg/config`、`pkg/mux`、`pkg/protocol`、`pkg/proxy`、`pkg/signaling` 与 `pkg/state` 完成 Ed25519 身份、WebRTC 握手、DTLS 通道认证与流路由。 |
| **二进制入口层** | `cmd/signal`、`cmd/agent` | 模块化拆分（`main.go` / `config.go` / `commands.go` / `runtime.go`），仅负责 CLI/配置装配、只读预检 (`-check`)、就绪文件与优雅停机（`-ready-file` / `-exit-on-stdin-eof`）、`/metrics` 与 `/healthz` 以及内嵌 `web.DistFS` 注入（`cmd/signal`）；`cmd/agent` 复用了 `pkg/signaling` 中的共享校验与 DTO 原语。 |

### 2. 并发锁层级与无锁取消不变量

改动 Go 并发状态机时必须严格遵守以下锁获取顺序，禁止反转或跨阻塞 I/O 持锁：

| 模块 | 强制锁获取顺序 | 无锁取消与 I/O 边界 |
| :--- | :--- | :--- |
| **`pkg/agent`** | `Agent.sessMu` → `VisitorSession.mu`（严禁持 `sess.mu` 回取 `a.sessMu`）；`VisitorAuthLimiter` 分片锁（`LockKey`）→ `CapabilityStore.mu`（仅作内存叶锁，严禁反转；`CapabilityStore.MaybeReload()` 必须运行于 `LockKey`/`sessMu` 之外）；`SessionCookieManager.mu` 与上述锁互不嵌套 | 信令发送（`sigMu.RLock`）、`PeerConnection`/`Mux` 关闭与日志输出均在释放 `sessMu`/`sess.mu` 后执行；每会话 WS 并发上限（`activeWS`）采用无锁原子 CAS 计数。 |
| **`pkg/mux`** | `dataLane.openMu` → `dataLane.mu` → `Stream.hdrMu`（`idleReaperLoop` 持 `lane.mu` 检查 `st.isStale()`）；本地开流发头顺序 `dataLane.openMu` → `Stream.writeMu` → `dataLane.sendMu`；双向关闭回收顺序 `Stream.writeMu` → `dataLane.mu`（`maybeDetachIfBothClosed()`） | `Stream.Reset()` / `abortLocal()` 必须先调用 `purgeInbound(err)` 与 `s.cancel()` 再获取 `s.writeMu`，无锁唤醒阻塞中的 `Read()`/`Write()` 与 SCTP 背压等待并交付确切错误；`hdrMu`、`inMu`、`winMu` 为叶锁，且 `dataLane.mu` 与叶锁绝不跨 `dc.Send()` 持有。 |
| **`pkg/signaling`** | `SignalBroker.mu` → `Session.stateMu`；TLS 热重载遵循 `reloadMu` → `mu` | `Session.Close()`、WebSocket 写操作与 `boundKeysStore.Save()` 必须在释放 `SignalBroker.mu` 后执行。 |
| **`pkg/state`** | `LatestFileWriter.writeMu` → `LatestFileWriter.mu` | 磁盘写入、`fsync` 与原子重命名仅在 `writeMu` 下执行，绝不持有 `mu`。 |
