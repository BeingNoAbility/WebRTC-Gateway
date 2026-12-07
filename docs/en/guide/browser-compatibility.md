# Browser Compatibility Matrix

> Audience: users and operators checking whether Chrome, Safari, Firefox, or mobile browsers are supported and what real-world caveats to expect.

WebRTC Gateway runs strictly on standard browser APIs (WebRTC, Service Worker, Fetch, Streams, WebCrypto) — **visitors never install clients, browser extensions, or custom root certificates**.

---

## 1. Support Overview

| Browser Family | Engine | Tier | Verification | Practical Notes |
| :--- | :--- | :---: | :--- | :--- |
| **Google Chrome** | Chromium / Blink | **Tier 1** | Automated CI E2E | Primary choice (Chrome 87+ supported; 137+ uses native Ed25519, older builds fall back automatically to built-in pure JS) |
| **Microsoft Edge** | Chromium / Blink | **Tier 1** | Shared CI E2E | Matches Chrome behavior (Edge 87+); select locally via `EDGE_BIN` |
| **Brave / Vivaldi / Opera** | Chromium / Blink | Tier 2 | Community verified | Chromium 87+ works; aggressive WebRTC blockers may require a self-hosted TURN server |
| **Mozilla Firefox** | Gecko | Tier 2 | Community verified | Firefox 103+ supported (includes first-load commit grace and `keepalive` bypass protection; avoid Private Browsing where SW is disabled) |
| **Apple Safari (macOS / iOS)** | WebKit | Tier 2 | Community verified | Safari 17+ supported (automatic chunked stream fallback on Safari 17–26.x; immune to ITP third-party cookie blocking) |
| **Android Chromium Browsers** | Chromium / Blink | Tier 2 | Community verified | Modern Chrome Android and Edge Mobile work cleanly |

> [!NOTE]
> **Tier 1** browsers run automated headless Chrome E2E tests on every CI build (`test/e2e/browser_suite.test.mjs`, covering cross-site sandboxing, HTTP/206 media, XHR upload progress, WebSockets, SSE, WebDAV, cookie isolation, downloads, and Safari stream fallback); **Tier 2** engines rely on standard Web APIs without dedicated non-Chromium Linux CI runners.

---

## 2. Seven Practical Limits You May Notice

These boundaries come from browser security specifications rather than app-specific quirks:

1. **HTTPS is required (except `localhost` for local testing)**: Browsers only expose Service Workers and WebCrypto in Secure Contexts. Visiting a plain LAN IP like `http://192.0.2.x` will be blocked; use your HTTPS domain (or `http://localhost:8888` locally).
2. **Native browser HTTP Basic Auth popups do not appear**: Legacy apps relying solely on browser-native `401 + WWW-Authenticate` dialogs will not trigger a popup inside a Service Worker cross-origin iframe (app login forms and scripted `Authorization` headers work normally). Workaround: see [Local Reverse-Proxy Pattern 4](./reverse-proxy-recipes.md#pattern-4-adjusting-forwarding-headers-and-injecting-upstream-auth-headers).
3. **Apps with JS frame-busting (`window.top !== window.self`)**: Proxied apps run inside Portal's isolated iframe, and the HTML spec forbids spoofing `window.top`. Disable anti-framing checks in the target app if needed.
4. **`window.open(..., '_blank')` or full tab refresh prompts for the gateway password again**: Gateway passwords stay strictly in tab RAM and are wiped on unload; however, **as long as the Agent stays running, refreshing the same tab automatically restores the target app's login cookies**. Normal links and `<a download>` stream inside the current tab without re-prompting.
5. **Apps requiring `SharedArrayBuffer` / multi-threaded WASM**: Start the Agent with `-cross-origin-isolated` (required upfront for capability share links); if not pre-enabled and the upstream returns `COOP + COEP` headers, password-authenticated sessions show the "Enable Isolated Mode" banner in Portal while `-allow-public` sessions auto-switch seamlessly to `/?coi=1`.
6. **In-app WebViews and certain Linux distro `chromium` packages**: Messaging in-app browsers (WeChat/Telegram) and some distro-packaged `chromium` builds block cross-site Service Workers by default. Open the link in official Chrome, Edge, Safari, or Firefox instead.
7. **Main-thread synchronous XHR (`XMLHttpRequest.open(..., false)`) is unavailable on Chromium / Safari**: Chrome, Edge, and Safari bypass Service Workers for main-thread Window synchronous XHRs. To uphold zero data relay and prevent leaking request paths, bodies, or cookie mutations to the public signaling server, the gateway blocks same-origin main-thread sync XHR Fail-Closed with `NetworkError` on Chromium and Safari (async XHR/`fetch`, Web Worker sync XHR, and Firefox main-thread sync XHR all route through the SW tunnel normally).

---

## 3. Sleep Recovery and Cross-Engine Technical Notes

### 1. Background Suspension, Roaming, and Automatic Recovery

- **Idle / background tab recovery**: Browsers may stop idle Service Workers after ~30 seconds or freeze mobile background tabs. While active, the gateway sends a lightweight keepalive every 20 seconds; if the SW is still evicted in the background, Portal transparently re-bootstraps the sandbox port without reload loops.
- **Wi-Fi ↔ cellular roaming**: When the underlying transport drops, Portal silently establishes a new WebRTC connection in the background and re-authenticates using the tab's in-memory credentials — **keeping the app mounted without reloading or asking for your password again**. Across transient network drops while the intranet Agent stays running, in-memory `ProxyCookieJar` app cookies remain intact; if the **Agent process itself restarts**, the RAM-only cookie jar resets (silent reconnect still restores the tunnel, and the proxied app may ask to sign in again).

### 2. Cross-Engine Compatibility and Security Details (Reference)

- **Cookie and storage isolation**: `HttpOnly` cookies live exclusively in the Agent's RAM `ProxyCookieJar` (unaffected by Safari ITP); script-visible cookies (`document.cookie` and `window.cookieStore`, where mirrored `cookieStore` entries default to `sameSite: 'lax'` while the Agent's `ProxyCookieJar` still enforces the upstream's exact `SameSite` policy) run in an in-memory mirror synced over the encrypted tunnel without writing real browser cookies. Server-side `ProxyCookieJar` enforces independent quotas for `httpOnly` (256 / 64 KiB), server-authored `visible` (256 / 64 KiB), and client JS writes (128 / 16 KiB) with deterministic LRU/creation-order eviction, while the browser visible mirror holds up to 256 visible entries (plus up to 256 value-less `HttpOnly` guards); separate tabs targeting the same node maintain independent cookie jars (same-tab refreshes resume the tab's jar while the Agent stays running, whereas restarting the Agent clears RAM jars).
- **UTF-16 BOM HTML passthrough**: HTML documents starting with a UTF-16 BOM (`FE FF` / `FF FE`) intentionally bypass streaming script injection (`boot.js` / `patch.js` are not inserted so bytes remain intact; the page renders normally and server-side `ProxyCookieJar` cookies still attach, while in-page `CookieMirror`/DOM patches do not mount on that document).
- **Upload progress, streaming downloads, and decompression**: Across SW interception differences, the gateway automatically restores request `Content-Length`, plaintext `Content-Length` on transparently tunnel-gzipped uncompressed responses (preserving `XHR.lengthComputable`), Chromium `xhr.upload.onprogress`, streaming `<a download>`, RFC 5987 ASCII `filename` fallbacks (preventing Safari from appending `.html`), SSE `Last-Event-ID` and data-plane outage auto-reconnects, and bounded streaming decompression for native Gzip (including a bounded <= 64 KiB `Z_SYNC_FLUSH` trailerless fallback) plus non-negotiated upstream `br`, `deflate`, and `zstd`. WebSocket proxying does not forward `permessage-deflate` (`Sec-WebSocket-Extensions` is stripped at the handshake boundary).
- **Header normalization, non-ASCII response headers, and WebDAV**: Standard headers added by browsers after SW interception (`User-Agent`, `Accept-Language`, `Sec-Fetch-*`) and same-origin WebDAV `Destination` headers are normalized from trusted context while suppressing Go's default `Go-http-client/1.1` user agent. Non-ASCII response headers pass through as standard W3C Fetch ByteStrings (`Content-Disposition` retains RFC 6266 / 5987 normalization and `Location` retains RFC 3986 ASCII percent-encoding so 3xx redirects never double-encode across SW IPC; on Chromium, Blink's Service Worker Mojo IPC UTF-8-encodes `0x80..0xFF` response header bytes identically to a native `respondWith(fetch())` passthrough Service Worker).
- **Firefox / WebKit engine boundaries**:
  - Gecko routes `fetch(..., { keepalive: true })` around the SW directly to the network, so the patch downgrades same-origin Gecko fetches to `keepalive: false` (use `navigator.sendBeacon()` for unload telemetry);
  - Native Firefox / WebKit `<form method="POST">` relies on browser-enforced same-origin proof; if an app explicitly sends `Referrer-Policy: no-referrer` while the engine omits both `Origin` and `Sec-Fetch-Site`, the anti-CSRF gate stays Fail-Closed (`403`);
  - WebKit renders `Content-Disposition: inline` PDFs inline inside nested iframes; use `attachment` or `<a download>` when a forced download is desired;
  - On WebKit builds lacking `RTCDtlsTransport.getRemoteCertificates()`, the browser relies on its native DTLS stack checking the signed SDP fingerprint (Agent always checks the live remote certificate directly);
  - Standard `DedicatedWorker` and `blob:` Workers support `fetch`/XHR through the SW, but `new WebSocket()` must originate in (or relay through) the window context; Chromium nested URL Workers pass an empty `clientId` and remain blocked by the anti-CSRF gate;
  - The gateway strips sandbox-disrupting response headers (`X-Frame-Options`, `HSTS`, `Clear-Site-Data`, etc.) and defaults missing `Referrer-Policy` to `same-origin`; dynamically created same-origin `about:blank`/`about:srcdoc` child frames are covered by the cross-realm bridge for scripted requests and cookies.

---

## 4. Mobile Usage Tips

- Keep the browser tab in the foreground during large file downloads or long media playback so the OS does not freeze background transfers.
- If a cached app behaves unexpectedly after an upgrade, clear site data for the sandbox domain in browser settings and reopen the Portal link.
