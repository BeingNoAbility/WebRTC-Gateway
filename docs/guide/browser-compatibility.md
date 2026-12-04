# 浏览器兼容性矩阵 (Browser Compatibility Matrix)

> 适合：需要确认访客浏览器是否受支持，或排查浏览器特有行为的使用者与运维者。

WebRTC Gateway 基于标准 Web 规范（WebRTC DataChannel、Service Worker、Fetch、Streams 与 WebCrypto Ed25519）运行，无需浏览器插件或私有根证书。本页说明各浏览器的支持分级、验证依据与平台限制。

---

## 1. 浏览器支持分级

| 浏览器系列 | 内核引擎 | 支持等级 | 验证方式 | 备注说明 |
| :--- | :--- | :---: | :--- | :--- |
| **Google Chrome** | Chromium / Blink | **Tier 1** | CI 自动化 CDP E2E | Linux CI 持续运行基于内嵌 `web.DistFS` 的跨站 OOPIF 端到端测试（Chrome 137+ 使用原生 WebCrypto `Ed25519`，Chrome 87–136 自动无缝回退至内置零依赖纯 JS RFC 8032 Ed25519 验签） |
| **Microsoft Edge** | Chromium / Blink | **Tier 1** | 与 Chrome 共用 CDP 套件 | Edge 87+（137+ 原生 WebCrypto `Ed25519`，更早版本自动纯 JS 回退）；本地可通过 `EDGE_BIN` 或 `BROWSER_BIN` 指定二进制运行 |
| **Brave / Vivaldi / Opera** | Chromium / Blink | Tier 2 | 社区验证 | Chromium 87+ 内核（自动适配原生或纯 JS Ed25519 回退）；部分隐私扩展若禁用 WebRTC 本地候选，可能需配合 TURN 中继 |
| **Mozilla Firefox** | Gecko | Tier 2 | 社区验证 | Firefox 103+（129+ 原生 WebCrypto `Ed25519`，更早版本自动纯 JS 回退）；SW 对未提交导航客户端提供 15 秒清理宽限窗口，并在 `FetchEvent.request.body === undefined` 时自动回退 `arrayBuffer()` 读取请求体 |
| **Apple Safari (macOS / iOS)** | WebKit | Tier 2 | 社区验证 | 需 Safari 17+（原生 WebCrypto `Ed25519`；Safari 27+ 走原生 Transferable `ReadableStream`，Safari 17–26.x 自动回退同端口 `ArrayBuffer` 拉取分块流控桥接）；受 iOS 后台冻结与 `getRemoteCertificates()` 差异约束，见下文 |
| **Android Chromium 浏览器** | Chromium / Blink | Tier 2 | 社区验证 | Chrome Android、Edge Mobile 等现代版本 |

> [!NOTE]
> **Tier 1** 表示每次 CI 均通过 `test/e2e/browser_suite.test.mjs` 自动化实测验证（包含 Chrome CDP 回归：Safari 17–26.x `Transferable ReadableStream` 分块回退、请求体 `Content-Length` 与 `FormData` XHR 上传进度、`Accept-Language` / `User-Agent` 与 `Sec-Fetch-*` 合成、同源 WebDAV `Destination` 重写、RFC 5987 附件 `filename` ASCII 回退、原生 `<form method="POST">`、子路径入口、非协商 `br`/`deflate` 解压、`blob:` Worker/`srcdoc`/同源子 iframe 与 `about:blank`/`about:srcdoc` 跨 realm 桥接（含加载前同步注入）、`window.cookieStore`、3xx 带可见 `Set-Cookie` 跳转、流式 `<a download>`、线路径原样透传、多值响应头与标准 `statusText`、同标签刷新 Cookie 续用、WS 子协议严格校验 / `1009` 超限与自定义原因保留 / 双向空 Close `1005` / 单帧 `FIN=1`、SSE `Last-Event-ID` 断线重连、外域链接 `_blank` 及 Portal ICE/TURN Fail-Closed 校验）；**Tier 2** 表示基于标准 Web API 预期可用但独立引擎不直接纳入 Linux CI 自动执行。

---

## 2. 跨引擎边界与休眠恢复机制

### 1. 后台冻结与 Service Worker `P2P_SW_EVICTED` 端口热恢复

- **系统表现**：浏览器空闲约 30 秒或移动端切入后台锁屏后可能终止空闲 Service Worker 进程，或触发 WebRTC 连接降级。
- **网关保活与恢复流程**：
  1. 引导用 `/__p2p_gw__/bridge.html` 仅在挂载 `appFrame` 前短暂存在，端口移交完成即从 DOM 移除（零时间重叠）；
  2. 顶层 `appFrame` 处于可见状态或持有活跃 `VirtualWebSocket` 期间，`patch.js` 每 **20 秒**向受控 Service Worker 发送轻量 `ExtendableMessageEvent`（`P2P_SW_KEEPALIVE`），重置浏览器 30 秒空闲回收计时器，避免纯 WebSocket SPA 在活跃浏览期间因 SW 误回收而重建 `appFrame`；
  3. 若标签页进入后台休眠仍导致 Service Worker 被终止，沙箱内发起新请求时 SW 发现 `bridgePort` 缺失或在 **3000 ms** 内未收到 Portal 的 `REQ_ACK` 响应（经 **3000 ms** `BRIDGE_PING` 探活确认端口失效），立即按标签页淘汰失效端口并向所属 `appFrame` 广播 `P2P_SW_EVICTED`；
  4. 注入在 `appFrame` 内的 `patch.js` 收到 `P2P_SW_EVICTED` 后经 `window.parent.postMessage` 通知 Portal，由 Portal 重新短暂挂载 `bridge.html` 向 Service Worker 移交新的 `MessagePort`（不调用 `location.reload()` 或依赖 `sessionStorage` 刷新守卫，从结构上避免 Safari ITP / Firefox ETP 刷新死循环）；
  5. 若 WebRTC 传输断开，Portal 通过统一静默重连新建 `RTCPeerConnection` 并复用当前 Tab 内存派生的 SPAKE2+ 验证器 `(w0, w1)` 静默完成重认证，期间保持 `appFrame` 挂载不销毁且不重弹密码框。

### 2. 存储分区、Transferable 流与引擎限制

- **跨站 Cookie 与会话保持**：目标应用的 `HttpOnly` Cookie 完全由 Agent 内存中的 `ProxyCookieJar` 维护，不依赖浏览器第三方 Cookie，因此不受 Safari ITP 拦截；
- **纯内存 `CookieMirror` 与 W3C `window.cookieStore`**：非 `HttpOnly` Cookie 不会写入真实浏览器 Cookie（杜绝跨节点污染与第三方上下文 `Cookie was malformed` 报错），`patch.js` 在沙箱内存中同时接管 `Document.prototype.cookie` 与 `window.cookieStore` 并经 P2PMux V8 行内请求/响应 TLV 双向同步；
- **原生 Transferable `ReadableStream`、精确 `Content-Length` 恢复、Safari 分块回退、XHR 上传进度恢复、流式 `<a download>` 与流式解压**：Service Worker 与 Portal 间优先通过可转移 `ReadableStream` 零拷贝传递请求/响应体；在不支持转移 `ReadableStream` 的浏览器（如 Safari 17–26.x）上自动经同一单请求 `MessagePort` 透明回退为拉取流控的 `ArrayBuffer` 分块传输（在 Firefox `FetchEvent.request.body === undefined` 场景自动分块流式回退）；针对浏览器依 WHATWG Fetch §4.5 在 SW 拦截之后才附加 `Content-Length` 的平台行为，对已知精确长度的请求体（任意大小 `string`/`ArrayBuffer`/TypedArray/`Blob`/`File`/`URLSearchParams`）经三层剥离的内部长度头零拷贝恢复 `Content-Length`，对未知长度体（`<form>`、`FormData`、`Request`）在 SW 侧按单请求 `2 MiB` / 全局 `8 MiB` / `50 ms` 有界预读自动合成精确 `Content-Length`（超限或交互式流自动无损流式 `chunked` 转发）；针对 Chromium 在 SW 拦截下抑制 `xhr.upload.onprogress` 的平台限制，`patch.js` 与 SW 为 Window 及常规 `DedicatedWorker` 中的同源异步 XHR（含 `FormData`）恢复受背压驱动的 W3C `xhr.upload` 进度事件，并通过 `XhrUploadProgressTracker` 在快速 `2xx`/`3xx` 上传时保证 `xhr.upload` 终态事件先于 `xhr.onload` 触发（若引擎已原生派发 `isTrusted` 进度事件则自动让位，合成事件按 W3C DOM 规范 `isTrusted === false`，且内部关联头严格在 SW、Portal 与代理层剥离）；针对 Chromium 点击 `<a download>` 绕过 SW 直连网络的问题，`patch.js` 拦截同源 HTTP(S) 锚点与离屏 `a.click()` 并经 `/__p2p_gw__/download` 单次令牌执行 O(1) 流式下载（在默认无脚本 `-dir`/`-file` 静态沙箱下请使用 `?download=1` 附件链接）；同时使用浏览器原生 `DecompressionStream('gzip')` 解压隧道压缩流（零第三方 JS 压缩库依赖），上游非协商单层/叠层（最多 4 层）`br`/`deflate`/`gzip` 响应与完整表示 `206`（`Content-Range: bytes 0-(N-1)/N`）压缩响应由 Agent 侧按统一 `1024×` 膨胀比上限流式解压（截断或非零偏移的 `206` 压缩字节分片按 RFC 9110 §14.2 保持透传）；
- **多值响应头、标准 `statusText`、RFC 6266 附件回退、SSE `Last-Event-ID` 与 WebSocket 协议一致性**：SW 对除 RFC 9110 单值头（`Location`、`Content-Location`、`Content-Type` 等）外的全部响应头使用 `Headers.append()` 保留多值合并语义，并按 IANA 状态码表合成标准 `Response.statusText` / `XHR.statusText`（RFC 9110 §15.1 / HTTP/2 场景下不回传自定义 reason-phrase，非标准状态码如 `599` 返回空串）；对仅含 RFC 5987 `filename*=` 而缺少 `filename=` 的 `Content-Disposition` 响应头，SW 按 RFC 6266 §4.3 自动补齐保留扩展名的 ASCII `filename="..."` 回退（避免 WebKit 对 `application/octet-stream` 误加 `.html` 扩展名），并在根帧收到 `204`/`205` 或附件下载等非提交响应时保护原 `rootClientId` 不被覆写；针对 Chromium 在 SW 拦截下丢弃 `EventSource` 自动重连 `Last-Event-ID` 头的平台缺陷，`patch.js` 提供基于 `fetch()` 的 WHATWG HTML §9.2 `EventSource` 包装层并在 SW 侧还原 UTF-8 事件 ID，保证重连游标无损且支持 `503 x-p2p-sw-evicted` 节流恢复；WebSocket 严格校验子协议单一精确匹配、保留上游 `1009` 自定义关闭原因并在入站单消息超过 `16 MiB` 上限时直接返回 `1009`（`frame exceeds 16 MiB`）、双向透传空 Close 帧为 `1005`（`wasClean: true`、空 `reason`）、对单分片客户端消息走单帧 `FIN=1` 快路径，且默认不协商 `permessage-deflate` 扩展（避免每连接滑动窗口内存放大与解压炸弹风险）；
- **`User-Agent`、`Accept-Language`、`Sec-Fetch-*`、同源 `Origin` 与 WebDAV `Destination` 规范化**：因浏览器依据 WHATWG Fetch §4.5 在 Service Worker `fetch` 拦截之后才附加部分标准请求头（且跨引擎对 Firefox/Safari 请求、Chrome Worker 脚本及 WebSocket 握手省略 `User-Agent`），当请求缺失对应头部时，SW 与 Portal `TunnelBridge` 会从 `navigator.userAgent` / `navigator.languages` 合成净化后的 `User-Agent` 与 RFC 9110 §12.5.4 `Accept-Language`（Agent 侧同步抑制 Go 默认 `Go-http-client/1.1` 泄漏），由 SW 依据可信的 `sameOriginClient`、`request.mode` 与 `request.destination` 合成 `Sec-Fetch-Site`、`Sec-Fetch-Mode`、`Sec-Fetch-Dest` 以及非 `GET`/`HEAD` 同源请求的 `Origin`（经 Agent 重写为目标有效源，绝不伪造 `Sec-Fetch-User` 或跨站 `same-origin`，绝不覆写已有 `Origin: null` 或显式请求头），并将精确匹配沙箱源的 RFC 4918 WebDAV 绝对/协议相对 `Destination` 头重写为目标有效源（原样保留线路径与查询串交由 Agent 校验，跨源 `Destination` 保持原样由上游拒绝）；
- **根 `appFrame` 跨域导航防锁死**：根 `appFrame` 遭遇上游跨域 `3xx Location` 重定向时，SW 在完成 `Set-Cookie` 同步后返回零脚本沙箱提示页（仅对 `http:`/`https:` 提供 `_blank noopener,noreferrer` 外链与同源返回按钮），避免撞上 Portal 严格 `frame-src` CSP 导致页面永久停留在错误页；`patch.js` 亦将根 `appFrame` 的跨域 `<a download>` 导向 `_blank noopener,noreferrer`；
- **同源 `about:blank` / `about:srcdoc` 子 `<iframe>` 跨 Realm 桥接**：`patch.js` 拦截 `HTMLIFrameElement.prototype.contentWindow` / `contentDocument` 访问并配合捕获阶段 `load` 兜底，在零 HTML 字符串改写的前提下，为动态创建的同源 `about:blank` / `about:srcdoc` 子 frame（含 `document.open()`/`document.write()`、初始 `about:blank` → `about:srcdoc` 复用 Window 过渡及多层嵌套）同步桥接 `fetch`、`XMLHttpRequest`、`WebSocket`、`EventSource`、共享内存 `CookieMirror` / `window.cookieStore` 与 `navigator.serviceWorker` 保护，避免未受 SW 控制的 `about:blank` 请求越过沙箱落到信令端，同时严格维持 SW 抗 CSRF 门禁与跨域/不透明 `sandbox` iframe 隔离；
- **按需跨源隔离（Cross-Origin Isolation / `SharedArrayBuffer`）**：Portal 根入口默认不下发 `COEP`，避免阻断普通应用嵌入无 `CORP` 的第三方图片、脚本或 `<iframe>`；当目标应用依赖 `SharedArrayBuffer` / 多线程 WASM 时，可在 Agent 启用 `-cross-origin-isolated`（YAML `cross_origin_isolated: true`），Portal 在认证弹窗前自动切换至 `/?coi=1`（下发 `COOP: same-origin` + `COEP: require-corp`，以 `&coi=1` 引导 `bridge.html`，为 `appFrame` 授予 `allow="...; cross-origin-isolated"`，并由 SW 为 `/__p2p_gw__/enter` 跳转、iframe 导航及 Worker 脚本补齐 `CORP: cross-origin` 与兼容 `COEP`），在 Chrome、Firefox 与 Safari 均支持 `crossOriginIsolated === true`；若未配置该开关而上游根响应同时携带 `COOP: same-origin` 与 `COEP`，Public 节点会自动切至 `/?coi=1`，口令保护节点会在 Portal 顶部展示一键切换提示条；
- **已知引擎与安全边界**：
  - WebKit/Safari 若未暴露 `RTCDtlsTransport.getRemoteCertificates()`，浏览器侧依赖底层 DTLS 栈对已签名 SDP 指纹行的绑定校验（Agent 侧始终直接校验远端真实 DTLS 证书）；
  - **`window.top !== window.self` 嵌套帧平台边界**：由于目标应用运行在 Portal 的跨站 `appFrame` 内，HTML 规范将 `window.top`、`window.parent` 与 `window.frameElement` 定义为 `[LegacyUnforgeable]` 只读属性，无法在不改写应用源码的前提下伪造 `window.top === window.self`；主动执行 JS 反嵌入（frame-busting）检测的应用需关闭自身反嵌套校验，或改用本地反代接入；
  - `patch.js` 仅注入窗口文档上下文，常规 `DedicatedWorker` 与 `blob:` Classic/Module Worker 均可经 Service Worker 正常发起 `fetch` / XHR 请求，但不具备 `window` 级 `WebSocket` 隧道补丁（`new WebSocket()` 需由主窗口或经主窗口中转）；另因 Chromium 在**嵌套 Worker**（Worker 内再创建 URL Worker）发起 `fetch` 时向 SW 传递空 `event.clientId`，抗 CSRF 门禁不会为此放宽空 `clientId` 子资源拦截；
  - 在 Chromium 中，未受 Service Worker 控制的 `about:blank` 子 frame 通过原生 HTML 标签（如 `<img src>`、`<script src>`、`<link rel="stylesheet">`）加载的同源子资源，以及在父窗口尚未访问其 `contentWindow`/`contentDocument` 前于 `srcdoc` 解析期直接运行的内联脚本对 `WebSocket`/`document.cookie` 的同步调用，受引擎控制器继承边界限制无法在零 HTML 改写前提下完全拦截；子 frame 内的脚本网络请求（`fetch` / XHR / `WebSocket` / `EventSource`）与 Cookie 读写均由跨 Realm 桥接覆盖；
  - **HTTP Basic Auth（`401` + `WWW-Authenticate`）原生弹窗边界**：网关全程完整透传 `401`、`WWW-Authenticate` 与显式 `Authorization` 头（应用脚本主动携带 `Authorization` 的 API/RPC 均正常工作）；但按 W3C Service Worker 规范与现代浏览器跨站 iframe 反钓鱼策略，SW `FetchEvent.respondWith()` 合成的 `401` 响应不会触发浏览器原生 HTTP Basic Auth 登录弹窗，也不会自动重试浏览器凭据缓存。对于仅支持 HTTP Basic Auth 的内网应用，建议改用应用内置登录表单或通过本机反代注入静态认证头（见 [本地反代协作模式 4](./reverse-proxy-recipes.md#模式-4-上游协议头补齐与自定义鉴权头注入)）；
  - **沙箱响应安全头接管与同任务 Cookie 时序边界**：为防止不可信上游破坏沙箱源隔离、清空隧道 SW、阻断 `appFrame` 嵌入或泄露私有 `sbx-*` 源，代理与 SW 蓄意剥离 `Strict-Transport-Security`、`X-Frame-Options`（改由 `CSP: frame-ancestors 'self' <portalOrigin>` 保护）、`Content-Security-Policy-Report-Only`、`Report-To`、`NEL`、`Clear-Site-Data`、`Alt-Svc` 与 `Service-Worker-Allowed`，按 Tier 2 模式统一接管 `Origin-Agent-Cluster`，并在上游未设 `Referrer-Policy` 时补充 `same-origin`；另因 `patch.js` 在发起 `fetch()` / `xhr.send()` 时同步快照待同步 Cookie 变更，紧随调用之后在同一同步任务内再写入 `document.cookie`（本身属 WHATWG Fetch §4.5 未保证竞态）不会附带到已发出的该请求上；
  - **Firefox / WebKit 原生 `<form method="POST">` 与 `no-referrer` 边界**：`nav_patch.ts` 在 `window` 冒泡阶段及 `HTMLFormElement.prototype.submit` 为同源同帧及命名子帧 `<form method="POST">`（含 `multipart/form-data`）同步登记单次 `SW_EXPECT_CHILD_NAV` 期望，SW 结合浏览器强制同源证明（`Origin`、`Sec-Fetch-Site: same-origin` 或同源非网关 `referrer`）放行；若上游显式下发 `Referrer-Policy: no-referrer` 且访客引擎在 `FetchEvent` 中同时省略 `Origin` 与 `Sec-Fetch-Site`，抗 CSRF 门禁仍坚持 Fail-Closed 返回 `403`（默认及网关补齐的 `Referrer-Policy: same-origin` 场景均正常工作）；
  - **Firefox 同源 `fetch(..., { keepalive: true })` 防绕过降级**：由于 Gecko 的 `fetch(..., { keepalive: true })` 会直接绕过 Service Worker 发往网络并导致业务路径与请求体直达信令服务器，`patch.js` 与 Worker 补丁仅在 Gecko 引擎上对**同源** `fetch` 将 `keepalive` 降级为 `false`（不影响 Chromium/WebKit 与跨源请求）；若需在 Firefox 页面卸载期保底发送上报，请改用经 SW 正常穿透的 `navigator.sendBeacon()`；
  - **WebKit 嵌套 iframe 内 `inline` PDF 平台行为**：在跨站嵌套 iframe 中，WebKit 对 `Content-Disposition: inline` 的 `application/pdf` 默认内联渲染而不触发下载事件；需要强制下载时请在服务端下发 `Content-Disposition: attachment` 或使用 `<a download>`；
  - 受 `destination === 'document'` 防沙箱逃逸不变量与单标签页纯内存凭据模型约束，页面内通过 `window.open(url, '_blank')` 触发的新标签下载会打开新 Portal 标签并提示输入口令（推荐使用同页导航或 `<a download>` 触发无弹窗流式下载）；
  - 部分 Linux 发行版定制包（如 Debian `chromium` 156）默认策略可能拒绝跨站第三方 iframe 注册 Service Worker，导致引导超时；此时请改用官方 Chrome / Chrome for Testing / Edge 或调整浏览器第三方站点数据策略。

### 3. 安全上下文要求 (Secure Context)

- 按 W3C 规范，`navigator.serviceWorker` 与 `crypto.subtle` 仅在安全上下文中可用：
  - 本地开发：启动 `signal -dev` 后访问 `http://localhost:<port>` 与自动派生的 `http://sbx-*.localhost:<port>`（RFC 6761）；
  - 局域网与公网部署：**必须使用 HTTPS / WSS**（启动期显式配置 `-portal-origin` 与 `-sandbox-origin` 及正式 TLS 证书，或开发期使用 `-tls-auto`）。

---

## 3. 移动端使用建议

- 下载大文件或长时间播放视频时，建议保持浏览器处于前台，避免系统强制休眠标签页中断 SCTP 传输。
- 若浏览器升级后页面仍残留旧缓存，可在站点设置中清理对应沙箱源数据后重新打开 Portal 链接。
