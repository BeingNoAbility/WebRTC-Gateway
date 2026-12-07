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
| **Mozilla Firefox** | Gecko | Tier 2 | 社区验证 | Firefox 103+ 可用（已内置首载宽限与 `keepalive` 防绕过适配；注意避免无痕隐私模式禁用 SW） |
| **Apple Safari (macOS / iOS)** | WebKit | Tier 2 | 社区验证 | Safari 17+ 可用（自动适配 Safari 17–26.x 流式分块回退，不受 ITP 第三方 Cookie 限制） |
| **Android Chromium 浏览器** | Chromium / Blink | Tier 2 | 社区验证 | Chrome Android、Edge Mobile 等现代版本可用 |

> [!NOTE]
> **Tier 1** 表示每次 CI 均通过真实无头 Chrome 端到端测试（`test/e2e/browser_suite.test.mjs`，覆盖跨站沙箱、HTTP/206 音视频、大文件上传进度、WebSocket、SSE、WebDAV、Cookie 隔离、下载与 Safari 回退路径）；**Tier 2** 基于标准 Web API 可用，但不直接在 Linux CI 中运行非 Chromium 引擎。

---

## 2. 日常使用中会感知到的 7 个边界

下面的限制来自浏览器安全规范本身（非应用特定问题），提前了解可以少走弯路：

1. **必须使用 HTTPS（本机体验用 `localhost` 除外）**：浏览器仅在安全上下文开放 Service Worker 与加密接口；局域网直接用 `http://192.0.2.x` 访问会被浏览器阻止，请通过配置好 HTTPS 的域名访问（或本机用 `http://localhost:8888`）。
2. **不支持原生浏览器 HTTP Basic Auth 弹窗**：如果某个老旧内网应用只靠浏览器弹出系统级账号密码框登录（`401 + WWW-Authenticate`），在 Service Worker 跨站沙箱下浏览器不会弹窗（应用自带登录页或脚本带 `Authorization` 头的 API 均不受影响）。解决方法见 [本地反代协作模式 4](./reverse-proxy-recipes.md#模式-4-上游协议头补齐与自定义鉴权头注入)。
3. **禁止被 iframe 嵌入的应用需关闭自身防嵌套检测**：内网应用运行在 Portal 的独立沙箱框架中，浏览器规范不允许伪造 `window.top === window.self`。如果目标应用自带前端“反嵌入（frame-busting）”脚本，请在其设置中关闭。
4. **点击 `window.open(..., '_blank')` 或刷新整个标签页会重新验证网关密码**：出于安全设计，网关密码只在当前标签页内存中保留；但只要内网 Agent 未重启，**同一标签页刷新后目标应用的登录 Cookie 会自动续用**。普通同页下载或 `<a download>` 会在当前会话内直接流式下载，无需重输密码。
5. **需要 `SharedArrayBuffer` / 多线程 WASM 的应用**：请在内网 Agent 启动时加上 `-cross-origin-isolated`（临时分享链接需在 Agent 端预先开启）；若未显式开启，当上游返回 `COOP + COEP` 响应头时，口令认证会话会在 Portal 顶部弹出「切换至隔离模式」横幅供手动切换，而 `-allow-public` 会话会自动无感跳转至 `/?coi=1`。
6. **微信/App 内置浏览器与部分 Linux 发行版 `chromium` 包**：内置 WebView 或部分发行版定制 `chromium` 默认禁用跨站 Service Worker，连接时会直接提示沙箱被拦截；请改用系统自带的官方 Chrome / Edge / Safari / Firefox 打开。
7. **主线程同步 XHR（`XMLHttpRequest.open(..., false)`）在 Chromium / Safari 上不可用**：Chrome、Edge 与 Safari 在主线程 Window 发起同步 XHR 时会直接绕过 Service Worker（W3C/引擎限制）。为严守零数据中继、避免请求路径/正文/Cookie 变更外泄至公网信令服务器，网关在 Chromium 与 Safari 主线程上对同源同步 XHR 执行 Fail-Closed 拦截并抛出 `NetworkError`（异步 XHR/`fetch`、Web Worker 内同步 XHR 以及 Firefox 主线程同步 XHR 均正常经 SW 隧道转发）。

---

## 3. 后台休眠恢复与跨引擎机制说明

### 1. 后台休眠、网络切换与自动恢复

- **切后台 / 锁屏后自动恢复**：浏览器空闲约 30 秒或移动端切入后台可能暂停 Service Worker 或 WebRTC。页面活跃期间网关会每 20 秒发送轻量保活；若后台仍被系统回收，再次操作时 Portal 会在无刷新循环的前提下自动重建沙箱通道。
- **Wi-Fi 与蜂窝网络漫游**：底层连接断开后，Portal 会在后台静默重建 WebRTC 连接并复用当前标签页内存中的认证材料完成重连，**页面不刷新、也不重弹密码框**。若仅发生网络闪断且内网 Agent 持续运行，内存 `ProxyCookieJar` 中的应用登录 Cookie 会完整保留；但若**内网 Agent 进程重启**，纯内存 Cookie 池会被清空（静默重连仍可恢复隧道，但目标应用需按需重新登录）。

### 2. 跨引擎兼容与安全边界细节（供排障与评估参考）

- **Cookie 与存储隔离**：`HttpOnly` Cookie 仅保存在 Agent 内存（不受 Safari ITP 影响）；普通前端可读写 Cookie（`document.cookie` 与 `window.cookieStore`，其中 `cookieStore` 镜像对服务端下发条目默认报告 `sameSite: 'lax'`，而 Agent 侧 `ProxyCookieJar` 仍严格按上游真实 `SameSite` 规则执行）在纯内存镜像中维护并通过加密隧道同步，绝不写入真实浏览器 Cookie。服务端 `ProxyCookieJar` 按 `httpOnly`（256 条 / 64 KiB）、服务端 `visible`（256 条 / 64 KiB）与前端 JS 写（128 条 / 16 KiB）实施三池独立限额与确定性 LRU/创建序淘汰，浏览器可见镜像上限 256 条（另含最多 256 条无值 `HttpOnly` 守卫）；同一节点在不同浏览器标签页间维持各自独立的 Cookie 池（同标签刷新可凭内存态续用，Agent 重启则清空内存池）。
- **UTF-16 BOM HTML 文档旁路**：采用 UTF-16 BOM（`FE FF` / `FF FE`）编码的 HTML 文档会由流式分词器按设计旁路注入（`boot.js` / `patch.js` 不改写文档字节，页面可正常渲染，但该页内的前端 `CookieMirror` / 兼容补丁不会挂载，服务端仍继续自动携带 `ProxyCookieJar` Cookie）。
- **上传进度、大文件下载与流式解压**：针对浏览器 SW 拦截差异，网关自动恢复请求 `Content-Length`、未压缩响应经透明隧道 Gzip 后的明文 `Content-Length`（恢复 `XHR.lengthComputable` 进度条）、Chromium `xhr.upload.onprogress` 上传进度、`<a download>` 流式下载、RFC 5987 附件名回退（避免 Safari 误加 `.html`）、SSE `Last-Event-ID` 与数据面断线自动重连，以及原生 Gzip（含 ≤ 64 KiB `Z_SYNC_FLUSH` 无尾响应安全回退）与上游非协商 `br` / `deflate` / `zstd` 有界流式解压。WebSocket 代理层不透传 `permessage-deflate` 扩展（`Sec-WebSocket-Extensions` 于握手边界剥离）。
- **请求头规范化、非 ASCII 响应头与 WebDAV**：对浏览器在 SW 之后才补齐的 `User-Agent`、`Accept-Language`、`Sec-Fetch-*` 与同源 WebDAV `Destination` 头，网关会按可信上下文自动补齐或改写，避免暴露 Go 默认 UA。非 ASCII 响应头按标准 W3C Fetch ByteString 透传（`Content-Disposition` 仍按 RFC 6266 / 5987 规范化，`Location` 保留 RFC 3986 ASCII 百分号编码以防跨 SW 重定向双编码；在 Chromium 上，浏览器自身的 Service Worker Mojo IPC 会对所有 `0x80..0xFF` 响应头字节做一次 UTF-8 编码，与原生直通 `respondWith(fetch())` SW 表现完全一致）。
- **Firefox / WebKit 专项边界**：
  - Firefox 下同源 `fetch(..., { keepalive: true })` 会绕过 SW 直连网络，因此网关仅在 Gecko 上将其降级为 `keepalive: false`（页面卸载上报请用 `navigator.sendBeacon()`）；
  - Firefox / WebKit 的原生 `<form method="POST">` 依赖浏览器同源证明放行；若目标应用显式下发 `Referrer-Policy: no-referrer` 且浏览器同时省略 `Origin` / `Sec-Fetch-Site`，抗 CSRF 门禁会 Fail-Closed 返回 `403`；
  - Safari/WebKit 在嵌套框架中对 `Content-Disposition: inline` 的 PDF 默认内联渲染；需强制下载时请由上游返回 `attachment` 或使用 `<a download>`；
  - 若 WebKit 未暴露 `RTCDtlsTransport.getRemoteCertificates()`，浏览器端依赖底层 DTLS 栈校验签名 SDP 指纹（Agent 侧始终直接校验真实远端证书）；
  - 常规 `DedicatedWorker` 与 `blob:` Worker 均支持经 SW 发起 `fetch`/XHR，但不支持在 Worker 内直接 `new WebSocket()`（需经主窗口转发）；Chromium 下“Worker 内再嵌套 URL Worker”因引擎传递空 `clientId` 会被抗 CSRF 门禁拦截；
  - 网关对沙箱响应主动剥离 `X-Frame-Options`、`HSTS`、`Clear-Site-Data` 等可能破坏沙箱的响应头，并默认补齐 `Referrer-Policy: same-origin`；同源 `about:blank`/`about:srcdoc` 动态子 frame 由跨 Realm 桥接覆盖脚本请求与 Cookie 读写。

---

## 4. 移动端使用建议

- 下载大文件或长时间播放视频时，建议保持浏览器处于前台，避免手机系统冻结后台标签页中断传输。
- 若网关升级后个别页面残留旧缓存，可在浏览器站点设置中清理对应沙箱域名的数据后重新打开门户链接。
