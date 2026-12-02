# Browser Compatibility Matrix

> Audience: users and operators who need to confirm which visitor browsers are supported or to debug browser-specific behavior.

WebRTC Gateway runs strictly on standard Web APIs (WebRTC DataChannel, Service Worker, Fetch, Streams, and WebCrypto Ed25519) with no browser extensions or custom root CAs. This page summarizes support tiers, verification coverage, and platform limits.

---

## 1. Support Tiers

| Browser Family | Engine | Tier | Verification | Notes |
| :--- | :--- | :---: | :--- | :--- |
| **Google Chrome** | Chromium / Blink | **Tier 1** | Automated CI CDP E2E | Linux CI runs cross-site OOPIF E2E against the embedded `web.DistFS` binary (Chrome 137+ uses native WebCrypto `Ed25519`; Chrome 87–136 automatically fall back to built-in zero-dependency pure-JS RFC 8032 Ed25519 verification) |
| **Microsoft Edge** | Chromium / Blink | **Tier 1** | Shared CDP E2E suite | Edge 87+ (native WebCrypto `Ed25519` on 137+, automatic pure-JS fallback on earlier builds); select locally via `EDGE_BIN` or `BROWSER_BIN` |
| **Brave / Vivaldi / Opera** | Chromium / Blink | Tier 2 | Community verified | Chromium 87+ base (native WebCrypto or automatic pure-JS Ed25519 fallback); aggressive WebRTC privacy blockers may require TURN relay |
| **Mozilla Firefox** | Gecko | Tier 2 | Community verified | Firefox 103+ (native WebCrypto `Ed25519` on 129+, automatic pure-JS fallback on earlier builds); SW applies a 15 s commit grace window for pending navigations and falls back to `arrayBuffer()` when `FetchEvent.request.body === undefined` |
| **Apple Safari (macOS / iOS)** | WebKit | Tier 2 | Community verified | Requires Safari 17+ (native WebCrypto `Ed25519`; Safari 27+ uses native Transferable `ReadableStream`, while Safari 17–26.x automatically fall back to pull-throttled `MessagePort` `ArrayBuffer` chunk streaming); subject to iOS suspension and `getRemoteCertificates()` limits below |
| **Android Chromium Browsers** | Chromium / Blink | Tier 2 | Community verified | Modern Chrome Android and Edge Mobile |

> [!NOTE]
> **Tier 1** browsers are verified on every CI run via `test/e2e/browser_suite.test.mjs` (including Chrome CDP regressions covering Safari 17–26.x `Transferable ReadableStream` chunked-port fallback, XHR upload progress ordering, `Accept-Language` synthesis, subpath entry alignment, non-negotiated `br`/`deflate` decoding, `blob:` Workers/`srcdoc`/same-origin child iframes and `about:blank`/`about:srcdoc` realm bridging, `window.cookieStore`, streaming `<a download>`, exact wire path preservation, multi-value headers and standard `statusText`, same-tab Portal reload cookie resume, strict WS subprotocol checks and empty Close `1005`, SSE `Last-Event-ID` reconnects, external link `_blank` handling, and Portal ICE/TURN Fail-Closed validation); **Tier 2** engines rely on standard Web APIs without native non-Chromium CI runners.

---

## 2. Cross-Engine Boundaries and Sleep Recovery

### 1. Background Suspension and `P2P_SW_EVICTED` Port Recovery

- **Platform behavior**: Browsers may terminate idle Service Workers after ~30 seconds of no fetch/message events, or suspend sockets when mobile tabs are backgrounded.
- **Gateway keepalive and recovery path**:
  1. Bootstrap `/__p2p_gw__/bridge.html` exists strictly before `appFrame` mounts and is removed immediately upon `P2P_BRIDGE_READY` (zero temporal overlap);
  2. While the direct root `appFrame` is visible or owns an active `VirtualWebSocket`, `patch.js` sends a lightweight `ExtendableMessageEvent` (`P2P_SW_KEEPALIVE`) every **20 seconds** to reset the browser's 30 s idle Service Worker timer, preventing WebSocket-driven SPAs from losing SW state mid-session;
  3. If background suspension still terminates the Service Worker, any subsequent sandbox request that finds no attached `bridgePort` or receives no `REQ_ACK` from Portal within **3000 ms** (confirmed dead via a **3000 ms** `BRIDGE_PING`) evicts that tab's stale port and broadcasts `P2P_SW_EVICTED` to the tab's nested `appFrame` clients;
  4. `patch.js` inside `appFrame` relays `P2P_SW_EVICTED` to `window.parent` (Portal), and Portal spawns an ephemeral `bridge.html` to hand off a fresh `MessagePort` (never invoking `location.reload()` or `sessionStorage` reload guards, avoiding Safari ITP / Firefox ETP reload loops);
  5. If WebRTC disconnects, Portal runs unified silent reconnect over a fresh `RTCPeerConnection` reusing the tab's in-memory `(w0, w1)` SPAKE2+ verifier, keeping `appFrame` mounted without re-prompting for a password.

### 2. Storage Partitioning, Transferable Streams, and Engine Limits

- **Session cookies**: Backend `HttpOnly` cookies live exclusively in the Agent's `ProxyCookieJar` and do not depend on browser third-party cookies, remaining unaffected by Safari ITP;
- **In-memory `CookieMirror` and W3C `window.cookieStore`**: Non-`HttpOnly` cookies are never written to real browser storage (preventing cross-node leakage and third-party iframe `Cookie was malformed` errors); `patch.js` backs both `Document.prototype.cookie` and `window.cookieStore` in memory and synchronizes them bidirectionally via P2PMux V8 inline request/response TLVs;
- **Native Transferable `ReadableStream`, Safari chunked fallback, XHR upload progress restoration, streaming `<a download>`, and streaming decompression**: Service Worker and Portal prefer zero-copy Transferable `ReadableStream`s for request/response bodies, transparently falling back on browsers without Transferable `ReadableStream` support (such as Safari 17–26.x) to pull-throttled `ArrayBuffer` chunk streaming over the same per-request `MessagePort` (and to chunked `arrayBuffer()` streaming on Firefox when `FetchEvent.request.body === undefined`); to compensate for Chromium suppressing `xhr.upload.onprogress` under Service Worker interception, `patch.js` and the SW restore backpressure-paced W3C `xhr.upload` progress events for same-origin async XHRs in both Windows and classic `DedicatedWorker`s, with `XhrUploadProgressTracker` finalizing `xhr.upload` terminal events before `xhr.onload` on fast `2xx`/`3xx` uploads (stepping aside automatically whenever an engine fires native `isTrusted` progress events, while stripping the internal tracking header before forwarding upstream); to prevent Chromium `<a download>` clicks from bypassing the SW straight to the network, `patch.js` intercepts same-origin HTTP(S) download anchors (including detached `a.click()`) and routes them through single-use `/__p2p_gw__/download` tokens for O(1) streaming downloads; tunnel compression uses native `DecompressionStream('gzip')` with zero third-party JS dependencies, while non-negotiated upstream `br`/`deflate` responses are decoded streamingly on the Agent;
- **Multi-value response headers, standard `statusText`, SSE `Last-Event-ID`, and WebSocket parity**: SW preserves all non-singleton response headers via `Headers.append()` (limiting overwrite semantics strictly to RFC 9110 singletons such as `Location`, `Content-Location`, and `Content-Type`) and synthesizes standard IANA reason phrases for `Response.statusText` / `XHR.statusText` (custom reason phrases are intentionally omitted per RFC 9110 §15.1 / HTTP/2); to work around Chromium dropping `Last-Event-ID` on `EventSource` auto-reconnects before Service Worker `FetchEvent` dispatch, `patch.js` provides a fetch-backed WHATWG HTML §9.2 `EventSource` wrapper with UTF-8 ID normalization in the SW and throttled `503 x-p2p-sw-evicted` recovery; WebSocket enforces strict single exact-match subprotocol validation and preserves peer empty Close frames as `1005` (`wasClean: true`, empty `reason`);
- **Synthetic `Accept-Language` content negotiation**: Per WHATWG Fetch §4.5, browsers append `Accept-Language` after Service Worker `fetch` interception; whenever an intercepted request or `VirtualWebSocket` handshake omits it, the SW and Portal `TunnelBridge` synthesize a sanitized RFC 9110 §12.5.4 `Accept-Language` header from `navigator.languages` / `navigator.language` (preserving caller-supplied headers);
- **Same-origin `about:blank` / `about:srcdoc` child `<iframe>` realm bridge**: `patch.js` hooks `HTMLIFrameElement.prototype.contentWindow` and `contentDocument` access with a capture-phase `load` fallback to bridge `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, shared in-memory `CookieMirror` / `window.cookieStore`, and `navigator.serviceWorker` protection into same-origin `about:blank` / `about:srcdoc` child frames (including `document.open()`/`document.write()` and nested frames) with zero HTML string mutation, preventing uncontrolled `about:blank` requests from leaking to the signaling server while strictly preserving the SW anti-CSRF gate and opaque/cross-origin `sandbox` iframe isolation;
- **Known engine and security boundaries**:
  - On WebKit/Safari builds that do not expose `RTCDtlsTransport.getRemoteCertificates()`, the browser relies on the underlying DTLS stack matching the signed SDP fingerprint line (Agent always verifies the live remote DTLS certificate directly);
  - `patch.js` injects into window document contexts only: standard `DedicatedWorker`s and `blob:` Classic/Module Workers can issue `fetch` / XHR through the Service Worker normally, but do not receive the window-level `WebSocket` tunnel patch (`new WebSocket()` must originate from or be proxied through the window context); furthermore, because Chromium passes an empty `event.clientId` to the SW for `fetch()` calls from **nested URL Workers** (a Worker spawned from another Worker), the anti-CSRF gate intentionally does not relax empty-`clientId` subresource blocking;
  - In Chromium, native HTML tag subresources (`<img src>`, `<script src>`, `<link rel="stylesheet">`) inside an uncontrolled `about:blank` iframe, as well as synchronous `WebSocket` or `document.cookie` calls from an inline `srcdoc` script executing before the parent accesses `contentWindow`/`contentDocument`, cannot be intercepted without mutating HTML strings due to Chromium's controller-inheritance boundary; scripted network calls (`fetch`, XHR, `WebSocket`, `EventSource`) and cookie access inside dynamically created child frames are covered by the realm bridge;
  - Because `destination === 'document'` sandbox escapes are blocked Fail-Closed and visitor credentials stay RAM-only per tab, triggering a download via `window.open(url, '_blank')` opens a new Portal tab and prompts for authentication on secret-protected nodes (prefer same-frame navigation or `<a download>` for seamless streaming downloads);
  - Some Linux distro packages (such as Debian `chromium` 156) may block third-party cross-site iframe Service Worker registration by default, causing bridge initialization timeouts; use official Google Chrome, Chrome for Testing, or Microsoft Edge, or adjust third-party site-data policy accordingly.

### 3. Secure Context Requirement

- Per W3C specifications, `navigator.serviceWorker` and `crypto.subtle` require a Secure Context:
  - Local development: start `signal -dev` and visit `http://localhost:<port>` with automatically derived `http://sbx-*.localhost:<port>` (RFC 6761);
  - LAN and public production: **HTTPS / WSS is mandatory** (explicit startup `-portal-origin` and `-sandbox-origin` with TLS certificates, or `-tls-auto` for local testing).

---

## 3. Mobile Usage Tips

- Keep the browser tab in the foreground during large file downloads or long media playback to prevent OS-level background throttling from stalling SCTP streams.
- If a cached app behaves unexpectedly after an upgrade, clear site data for the sandbox origin and reload the Portal link.
