# 浏览器兼容性矩阵 (Browser Compatibility Matrix)

> 适合：想知道“Chrome / Safari / Firefox / 手机浏览器能不能用、有哪些实际注意点”的使用者与运维者。

WebRTC Gateway 完全基于浏览器原生标准能力（WebRTC、Service Worker、Fetch、Streams、WebCrypto）运行，**访客无需安装任何插件、客户端或自签证书**。

---

## 1. 浏览器支持速览

| 浏览器系列 | 内核引擎 | 支持等级 | 验证方式 | 使用说明 |
| :--- | :--- | :---: | :--- | :--- |
| **Google Chrome** | Chromium / Blink | **Tier 1** | 每次 CI 自动 E2E | 推荐首选（Chrome 87+ 均可用，137+ 走原生 Ed25519，旧版自动无感回退内置纯 JS 实现） |
| **Microsoft Edge** | Chromium / Blink | **Tier 1** | 与 Chrome 共用 E2E | 与 Chrome 体验一致（Edge 87+）；本地测试可通过 `EDGE_BIN` 指定 |
| **Brave / Vivaldi / Opera** | Chromium / Blink | Tier 2 | 社区验证 | Chromium 87+ 内核可用；若开启强隐私拦截屏蔽 WebRTC，可配自建 TURN |
| **Mozilla Firefox** | Gecko | Tier 2 | 社区验证 | Firefox 103+ 可用（避免使用无痕隐私模式，无痕模式会禁用隔离沙箱所需的 Service Worker） |
| **Apple Safari (macOS / iOS)** | WebKit | Tier 2 | 社区验证 | Safari 17+ 可用（自动适配 Safari 17–26.x 流式分块回退，不受 ITP 第三方 Cookie 限制） |
| **Android Chromium 浏览器** | Chromium / Blink | Tier 2 | 社区验证 | Chrome Android、Edge Mobile 等现代版本可用 |

> [!NOTE]
> **Tier 1** 表示每次 CI 均通过真实无头 Chrome 端到端测试（`test/e2e/browser_suite.test.mjs`，覆盖跨站沙箱、HTTP/206 音视频、大文件上传进度、WebSocket、SSE、WebDAV、Cookie 隔离、下载、Safari 回退路径以及 390px 移动端视口与键盘无障碍 CDP 断言）；跨引擎 Playwright 冒烟套件（`test/e2e/cross_engine_smoke.test.mjs`）额外在 Linux 上验证 Chromium、Firefox 与 WebKit（含 WebKit 2 MiB 二进制 HTTP 下载与 2.5 MiB WebSocket 流式完整性/延迟门禁），而真机 macOS / iOS Safari 与移动端浏览器仍作为社区验证的 **Tier 2** 平台维护。

---

## 2. 日常使用中会感知到的 8 个边界

下面的限制来自浏览器安全规范本身（非应用特定问题），提前了解可以少走弯路：

1. **必须使用 HTTPS（本机体验用 `localhost` 除外）**：浏览器仅在安全上下文开放 Service Worker 与加密接口；局域网直接用 `http://192.0.2.x` 访问会被浏览器阻止，请通过配置好 HTTPS 的域名访问（或本机用 `http://localhost:8888`）。
2. **不支持原生浏览器 HTTP Basic Auth 弹窗**：如果某个老旧内网应用只靠浏览器弹出系统级账号密码框登录（`401 + WWW-Authenticate`），在 Service Worker 跨站沙箱下浏览器不会弹窗（应用自带登录页或脚本带 `Authorization` 头的 API 均不受影响）。解决方法见 [本地反代协作模式 4](./reverse-proxy-recipes.md#模式-4-上游协议头补齐与自定义鉴权头注入)。
3. **禁止被 iframe 嵌入的应用需关闭自身防嵌套检测**：内网应用运行在 Portal 的独立沙箱框架中，浏览器规范不允许伪造 `window.top === window.self`。如果目标应用自带前端“反嵌入（frame-busting）”脚本，请在其设置中关闭。
4. **点击 `window.open(..., '_blank')` 或刷新整个标签页会重新验证网关密码**：出于安全设计，网关密码只在当前标签页内存中保留；但对于管理员/公开会话，只要内网 Agent 未重启且同浏览器中仍有该节点的存活标签页，**同标签刷新或新开标签页均可共享内存 `ProxyCookieJar` 自动续用目标应用的登录 Cookie**（能力分享链接绝不跨链接共享）；若关闭该节点的全部标签页或重启 Agent，内存 CookieJar 会清空（混合使用 `localStorage` 与 `HttpOnly` Cookie 的应用可能需要重新登录）。普通同页下载或 `<a download>` 会在当前会话内直接流式下载，无需重输密码。
5. **需要 `SharedArrayBuffer` / 多线程 WASM 的应用**：当应用请求跨源隔离时，口令访问会在 Portal 顶部弹出提示条，点击**「切换至隔离模式」**会刷新页面并重输一次网关密码（应用登录 Cookie 会自动续用）；`-allow-public` 公开节点会自动无感切换。如需免点击生效或用于**临时分享链接**，请在 Agent 启动时开启 `-cross-origin-isolated`。
6. **微信/App 内置浏览器与部分 Linux 发行版 `chromium` 包**：内置 WebView 或部分发行版定制 `chromium` 默认禁用跨站 Service Worker，连接时会直接提示沙箱被拦截；请改用系统自带的官方 Chrome / Edge / Safari / Firefox 打开。
7. **极少数使用“主线程同步请求”的陈旧网页在所有主流浏览器上都会被拦截**：在 Chrome / Edge / Safari 中主线程同步请求会绕过安全沙箱隔离导致泄密，在 Firefox 中则会阻塞顶层门户主线程引发隧道死锁与超时；因此网关在所有浏览器主线程统一阻断该写法（现代异步网页与后台 Web Worker 内同步请求均不受影响）。
8. **目标应用自带的独立 Service Worker 会被屏蔽**：同一隔离沙箱源仅能由网关自身的 Service Worker 接管，且嵌套注册请求按 W3C 规范会绕过隧道；因此网关屏蔽应用内的 `navigator.serviceWorker.register(...)` 调用。常见 PWA（如 Nextcloud、Excalidraw、Dozzle）会自动优雅降级为在线模式；极少数强依赖自定义 Service Worker 渲染局部子视图的功能（如 `code-server` 内置 Markdown 预览 Webview）在该子视图中不可用。

---

## 3. 后台休眠恢复与跨引擎机制说明

### 1. 后台休眠、网络切换与自动恢复

- **切后台 / 锁屏后自动恢复**：浏览器空闲约 30 秒或移动端切入后台可能暂停 Service Worker 或 WebRTC。页面活跃期间网关会每 20 秒发送轻量保活；若后台仍被系统回收，再次操作时 Portal 会在无刷新循环的前提下自动重建沙箱通道。
- **Wi-Fi 与蜂窝网络漫游**：底层连接断开后，Portal 会在后台静默重建 WebRTC 连接并复用当前标签页内存中的认证材料完成重连，**页面不刷新、也不重弹密码框**。若仅发生网络闪断且内网 Agent 持续运行，内存 `ProxyCookieJar` 中的应用登录 Cookie 会完整保留；但若**内网 Agent 进程重启**，纯内存 Cookie 池会被清空（静默重连仍可恢复隧道，但目标应用需按需重新登录）。

### 2. 跨引擎兼容与安全边界细节（供排障与评估参考）

- **Cookie 与存储隔离**：`HttpOnly` Cookie 仅保存在 Agent 内存（不受 Safari ITP 影响）；普通前端可读写 Cookie（`document.cookie` 与 `window.cookieStore`，其中 `cookieStore` 镜像对服务端条目默认报告 `sameSite: 'lax'`，而 Agent 侧 `ProxyCookieJar` 严格按上游真实 `SameSite` 规则执行）在纯内存镜像中维护并经加密隧道同步，绝不写入真实浏览器 Cookie。
- **Cookie 三池配额与淘汰同步**：服务端 `ProxyCookieJar` 按 `httpOnly`（256 条 / 64 KiB）、服务端 `visible`（256 条 / 64 KiB）与前端 JS 写（128 条 / 16 KiB）实施三池独立限额与确定性 LRU/创建序淘汰，浏览器可见镜像上限 256 条（另含最多 256 条无值 `HttpOnly` 守卫）；对于管理员/公开会话，同浏览器内指向同一节点的存活标签页共享内存 `ProxyCookieJar`（绝不跨能力分享链接共享），关闭该节点的全部标签页或重启 Agent 后内存 CookieJar 即清空（混合 `localStorage` + `HttpOnly` 应用可能需要重新登录）。
- **按需 COI 与 UTF-16 BOM HTML 旁路**：未预先启用 `-cross-origin-isolated` 时，若上游返回 `COOP + COEP` 响应头，Portal 会触发 `/?coi=1` 按需切换流程；采用 UTF-16 BOM（`FE FF` / `FF FE`）编码的 HTML 文档由流式分词器按设计旁路注入（页面正常渲染且服务端继续携带 `ProxyCookieJar` Cookie，但该页不挂载前端 `CookieMirror` / DOM 补丁）。
- **上传进度、大文件下载与流式解压**：针对 SW 拦截差异，网关自动恢复请求 `Content-Length`、未压缩响应经透明隧道 Gzip 后的明文 `Content-Length`（恢复 `XHR.lengthComputable`）、Chromium `xhr.upload.onprogress`、`<a download>` 流式下载、RFC 5987 附件名回退（避免 Safari 误加 `.html`）、SSE `Last-Event-ID` 与断线自动重连，以及原生 Gzip（含 ≤ 64 KiB `Z_SYNC_FLUSH` 无尾响应安全回退）与上游非协商 `br` / `deflate` / `zstd` 有界流式解压。WebSocket 代理层不透传 `permessage-deflate`（握手边界剥离 `Sec-WebSocket-Extensions`）。
- **请求头规范化、非 ASCII 响应头与 WebDAV**：对浏览器在 SW 之后补齐的 `User-Agent`、`Accept-Language`、`Sec-Fetch-*` 与同源 WebDAV `Destination` 头，网关按可信上下文自动补齐或改写（抑制 `Go-http-client/1.1`）。非 ASCII 响应头按标准 W3C Fetch ByteString 透传（`Content-Disposition` 保持 RFC 6266 / 5987 规范化，`Location` 保留 RFC 3986 ASCII 百分号编码防 3xx 双编码；Chromium 上 SW Mojo IPC 会对 `0x80..0xFF` 响应头字节做 UTF-8 编码，与原生直通 `respondWith(fetch())` SW 一致）。
- **Blink / WebKit / Gecko 专项引擎边界**：
  - 主线程 Window 发起同源 `XMLHttpRequest.open(..., false)` 同步 XHR 在所有主流浏览器引擎统一执行 Fail-Closed 拦截并抛出 `DOMException('NetworkError')`（Chromium 与 Safari 会绕过 SW 导致路径与请求体直达信令服务器，Firefox 虽经 SW 但会冻结共享的顶层 Portal 主线程引发 3 s–15 s 死锁与解冻后补发写副作用；异步 XHR/`fetch` 与 Web Worker 内同步 XHR 在全部三大引擎均正常经 SW 隧道转发）；
  - `<object data>` 与 `<embed src>` 在 Chromium、WebKit 与 Gecko 三大引擎中按 W3C SW 规范均会绕过 Service Worker。网关在导航与 HTML 响应层下发交集策略 `Content-Security-Policy: object-src blob: data:`（绝不放宽上游 `object-src 'none'`）于网络层零字节阻断外泄，同时由前端兼容层将同源及 `backendOrigin` 的 `<object>`/`<embed>` 经 SW 有界 `fetch()`（单对象上限 32 MiB、总活体上限 128 MiB）转为 `blob:` URL 渲染，并在替换、节点移除或非 BFCache `pagehide` 时自动 `revokeObjectURL`。为防止响应安全语义在同源 `blob:` 文档中降级，SW 仅对导航请求（`mode === 'navigate'`）剥离 `X-Frame-Options` 与重写 `frame-ancestors`（子资源 `fetch()` 原样保留安全头），且兼容层执行严格 Fail-Closed MIME 白名单——仅放行非插件图片/媒体等被动 MIME 或精确 `image/svg+xml`，拒绝一切活动 HTML/XML、空 MIME 嗅探、`X-Frame-Options: DENY`、跨源 3xx 重定向、`Content-Disposition: attachment` 以及带限制性 CSP 的响应（含脚本的同源 `image/svg+xml` 属于已知边界，仍受上游 CSP 与非导航策略约束）。**原生浏览器 PDF 插件边界**：因 `appFrame` 强制启用 `<iframe sandbox>` 以阻止顶层劫持，按 WHATWG HTML §4.8.5（规范不提供 `allow-plugins`），浏览器会在 `<object>`、`<embed>` 与 `<iframe>` 中阻断原生 PDF 插件；非插件图片/音视频/`image/svg+xml`、应用内置的 JS PDF 查看器（如 PDF.js）以及 `<a download>` / `Content-Disposition: attachment` 均正常工作；
  - 跨源沙箱 `<iframe>` 内的 HTML `autofocus` 受 WHATWG HTML §6.6.7 规范限制默认不生效，网关亦不向不可信应用授予 `focus-without-user-activation` 权限策略；Portal 在任意门户弹窗（访问密码、TOFU 告警、分享链接、网络设置）打开时对所有非 `#modalHost` 的同级容器（含 `#hudHost` 悬浮胶囊与 `appFrame`）统一启用 `inert` 并绑定捕获阶段 `Tab`/`Escape` 焦点陷阱，防止键盘逃逸绕过不可关闭告警，并在无弹窗且焦点未落于门户控件时于首次加载完成执行一次性 `appFrame.focus()` 委托（相关 390px 移动端布局与 `Tab`/`Shift+Tab`/`Enter`/`Escape`/`Space` 键盘交互由 Chrome CDP 套件持续回归验证）；
  - 应用内 `navigator.serviceWorker.register(...)` 统一返回 `DOMException('SecurityError')`（W3C 规范不支持链式 Service Worker，且 SW 脚本拉取本身会绕过当前 SW 直达信令服务器）；
  - Firefox（Gecko）专项适配：同源 `fetch(..., { keepalive: true })` 会绕过 SW 直连网络，网关仅在 Gecko 上将其降级为 `keepalive: false`；同时兼容层在主窗口及同源 `about:blank`/`about:srcdoc` 子 iframe 中均按 W3C Beacon §3.1 补丁 `navigator.sendBeacon()`（校验 HTTP(S) URL、`ReadableStream` 拒斥与 64 KiB 配额，改写 `backendOrigin` 并将同源/子帧上报委托至受控 `fetch(..., { keepalive: true })` 同步携带内联 Cookie 变更、零字节触达信令，真跨源上报则直通原生且不附带任何内部头——在 Gecko 上因同源 `keepalive` 降级，页面卸载阶段的同源 `sendBeacon` 呈尽力投递语义而非强保活）；跨源改写重建非 `GET`/`HEAD` `Request` 时（含子 iframe 与 ESM Worker），因 Gecko 的 `Request.prototype.body` 为 `undefined` 且不支持流式请求体构造，网关在 Gecko 上经 `arrayBuffer()` 物化正文确保请求体完整；Gecko 对 SW 合成的 `new Response(...)` 会额外以 SW 脚本地址 `/__p2p_gw__/sw.js` 执行二次 CSP 校验，网关仅在 Gecko 上向含同源路径级 HTTP(S) 源且未被宽泛源覆盖的 Fetch 指令（排除 `object-src`、`form-action`、`base-uri`）以及非 Worker 的 `default-src 'none'` 等受限脚本策略最小权限放行精确的 `${swOrigin}/__p2p_gw__/sw.js`（Blink 与 WebKit 保持零变更）；沙箱入口 `/__p2p_gw__/enter` 在 Gecko 上返回无脚本 `200 <meta http-equiv="refresh">` 以规避 Gecko 对 SW 返回 3xx 导航重定向的误报错误日志（当被代理应用自身在受 SW 控制的 iframe 内执行 `3xx` 重定向，例如 Django PRG `POST -> 302 -> GET` 时，Firefox/Gecko 仍会在控制台记录一条无害的空 URL `sw.js:8` 提示，但全部请求均正常完成）；针对应用调用非标准 `location.reload(true)` 导致 Firefox 绕过 SW 直击信令端（信令沙箱 404 已附带 `Cache-Control: no-store` 防止污染缓存），Portal 联合 SW 会在 `appFrame` `load` 时检测未消耗的 `beforeunload` 窗口与未受管嵌套客户端并自动经新 `enterNonce` 无感恢复控制权（不重建 WebRTC 隧道；如有特殊前置脚本需求，亦可配合本机 Nginx `sub_filter` 将 `location.reload(true)` 规范化为 `location.reload()`，见 [本地反代协作模式 3](./reverse-proxy-recipes.md#模式-3-硬编码内网地址改写与路径前缀剥离)）；
  - 同源新上下文导航与表单防泄密：按 WHATWG HTML §7.1.2 校验可导航目标，同源与 `backendOrigin` 的 `<form target="_blank">`、`_`-前缀目标、未匹配到当前沙箱内已有子帧的命名目标、以及 `<a>` 的 `Shift`/中键点击与 `window.open` 均不会开启裸沙箱顶级标签页——其中 `GET` 表单按 HTML §4.10.21.3 序列化字段后经 Portal `#hash` 弹窗打开（门户地址不可用时 Fail-Closed 回退 `_self`）；`POST` 表单对新上下文目标在提交期临时重定为 `_self`，并对全部同源 `POST` 表单（含当前帧、已有命名子帧与新上下文重定路径）在提交窗口临时剥离表单 `rel` 中的 `noreferrer` 令牌及临时抬升 `<meta name="referrer" content="no-referrer|never">` 为 `same-origin`，通过原生流式提交完成附件下载或页内渲染，随后经守卫式双轮宏任务还原原 DOM 属性；外部跨源链接/表单与 `<form method="dialog">` 原样透传。兼容层同时覆盖经 `attachShadow(...)` 创建的 open / closed Shadow DOM 与开放式声明 Shadow DOM（`<template shadowrootmode="open">`），但解析器创建的闭合式声明 Shadow DOM（`<template shadowrootmode="closed">`）按 DOM 规范对标准页面脚本不可访问。为在不放宽抗 CSRF 同源证明门禁的前提下兼容携带 `Referrer-Policy: no-referrer` 的应用，SW 按 W3C Referrer Policy §8.1 解析多值响应头并在有效策略为 `no-referrer` 时于沙箱响应改写为 `same-origin`（按 WHATWG Fetch 跨源 POST 仍发送 `Origin: null` 且不发 `Referer`，零外部隐私退化），同时为嵌套 iframe 与 COI 场景下的 `403` 导航错误卡片补齐 `frame-ancestors` 允许门户源与 COI 头，确保拦截提示页正常渲染；
  - 浏览器端绑定 `Host` 头的密码学请求签名：若目标应用在浏览器前端直接对 `Host` 请求头计算签名（例如部分对象存储控制台的客户端 AWS SigV4），由于单目标代理会按安全边界将 `Host` 改写为配置的上游主机名，签名校验会失配；此类场景应当使用服务端代签控制台，或在固定单主机 `-sandbox-origin` 部署中配置与固定沙箱主机名一致且获上游接受的 `-upstream-host`（通配 `sbx-*` 沙箱模式不适用）；
  - Safari/WebKit 在支持内联预览的嵌套框架中对 `Content-Disposition: inline` 的 PDF 默认尝试内联处理（受 `appFrame` `<iframe sandbox>` 限制时原生插件仍会被拦截）；需稳定下载时请由上游返回 `attachment` 或使用 `<a download>`；
  - 若 WebKit 未暴露 `RTCDtlsTransport.getRemoteCertificates()`，浏览器端依赖底层 DTLS 栈校验签名 SDP 指纹（Agent 侧始终直接校验真实远端证书）；
  - 常规 `DedicatedWorker` 与 `blob:` Worker 均支持经 SW 发起 `fetch`/XHR，但不支持在 Worker 内直接 `new WebSocket()`（需经主窗口转发）；在 WebKit 上并发派生多个相同 URL 的同源 HTTP `Worker` 会因内核在途请求合并导致 `#2..N` 绕过 SW，网关仅在 WebKit 且发生并发同 URL 冲突时为 `#2..N` 在 `#hash` 前附加私有参数 `__p2p_gw_wk`（由 SW 仅在 `destination === 'worker'` 时安全剥离，单次/串行 Worker 与 `SharedWorker` 均不改写 URL）；Chromium 下“Worker 内再嵌套 URL Worker”因引擎传递空 `clientId` 会被抗 CSRF 门禁拦截；
  - 网关仅对导航响应剥离 `X-Frame-Options` 并统一剥离 `HSTS`、`Clear-Site-Data` 等可能破坏沙箱的响应头，默认补齐 `Referrer-Policy: same-origin`；同源 `about:blank`/`about:srcdoc` 动态子 frame 会在初始内联脚本执行前完成跨 Realm 桥接，覆盖脚本请求、Worker 与 Cookie 读写（若对已挂载且已脚本化的 `about:blank` 子 frame 事后覆写 `.srcdoc`，按 HTML 规范会创建新 `Window`，该极少数后置覆写场景不在预桥接范围内；子 frame 内的 `<form>`/`<a>` 导航补丁暂未覆盖；同源 `blob:` 子 frame 亦在 `load` 后执行纵深桥接，但其中的同步内联脚本会在 `load` 前执行）。

---

## 4. 移动端使用建议

- 下载大文件或长时间播放视频时，建议保持浏览器处于前台，避免手机系统冻结后台标签页中断传输。
- 若网关升级后个别页面残留旧缓存，可在浏览器站点设置中清理对应沙箱域名的数据后重新打开门户链接。
