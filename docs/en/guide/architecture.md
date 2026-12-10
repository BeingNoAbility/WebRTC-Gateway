# Architecture and Core Design

> Audience: evaluators and contributors who want to understand component roles, data flow, and sandbox isolation; readers who only want to deploy can skip this page at first.

WebRTC Gateway consists of three decoupled components:
1. **Browser Client (Modular Web Runtime)**: Independent Portal (content-hashed `/__p2p_gw__/portal.<hash>.js` and `portal.<hash>.css`), ephemeral bootstrap bridge (`/__p2p_gw__/bridge.html` and `/__p2p_gw__/assets/bridge.<hash>.js`), modular Service Worker (`/__p2p_gw__/sw.js`), external bootstrap script (`/__p2p_gw__/boot.js`), modular pure-compatibility DOM and in-memory `CookieMirror` patch (`/__p2p_gw__/assets/patch.<hash>.js`), and TypeScript P2PMux V8;
2. **Signaling Server (Single Authoritative Go Signal)**: Standalone Go binary (`cmd/signal`, pre-rendering embedded content-hashed frontend assets and SHA-256 ETags at startup under `-tags embedweb`) that brokers structured `SessionDescriptor` Offer/Answer payloads and ICE candidates without ever relaying or decoding application traffic;
3. **Agent Daemon (Intranet Service)**: Persistent Ed25519 identity, RFC 9383 SPAKE2+ in-DTLS authentication, single-PC 12-lane unified P2PMux V8 multiplexing, and Pure Pipe HTTP / 16 KiB streaming WebSocket / `O_NOFOLLOW` `os.Root` proxying.

---

## 1. End-to-End Interaction Sequence

```mermaid
sequenceDiagram
    autonumber
    actor Visitor as Visitor Browser (Portal Origin)
    participant Signal as Signaling Server (Go Signal)
    participant Agent as Intranet Agent (Ed25519 Identity)
    participant Target as Local Service / os.Root Directory

    Agent->>Signal: Upgrade Bearer SIGNAL_SECRET + Ed25519 register-v2
    Visitor->>Signal: Connect /ws/client/{node_id}, receive agent_pk & check pk=/TOFU
    Visitor->>Signal: Send structured SessionDescriptor Offer + 32B Nonce
    Signal->>Agent: Forward Offer (inject authoritative client IP)
    Agent->>Signal: Reply structured Answer + Pure Ed25519 length-prefixed signature
    Signal->>Visitor: Forward Answer
    Note over Visitor,Agent: Both peers synthesize deterministic 16-line SDP & verify remote DTLS cert

    Visitor<<->>Agent: Single PeerConnection + Chunked p2pctrl + 12 Ordered Mux Lanes (HTTP & WS)
    Visitor<<->>Agent: In-DTLS p2pctrl RFC 9383 SPAKE2+ mutual auth or capability auth
    Note over Visitor,Agent: Application traffic flows solely inside end-to-end DTLS

    Visitor->>Agent: Cross-site SW -> Transferable Stream Bridge -> P2PMux V8 TLV request
    Agent->>Target: Reverse proxy HTTP/WS via DestinationPolicy + ProxyCookieJar
    Target-->>Agent: Response headers and streaming body
    Agent-->>Visitor: Multiplexed lane delivery (native streaming Gzip + in-memory CookieMirror sync)
```

---

## 2. Single-PC Unified Multiplexed Data Plane and Native Streaming Gzip

- **Channel Topology**: Each visitor session runs 1 `RTCPeerConnection` with 1 `FlagMore`-chunked control channel `p2pctrl` (`id=0`) and 12 pre-negotiated ordered multiplexed lanes `p2p_01..p2p_12` (`id=1..12`) carrying both HTTP and streaming WebSocket streams by strictly monotonic `StreamID` (allocated session-wide and strictly increasing per ordered lane; zero dynamic DCEP negotiation). See [P2PMux V8 Wire Protocol Specification](./protocol-specification) for wire rules.
- **Low Head-of-Line Blocking and Pure Payload-Byte Flow Control**: Concurrent streams spread across 12 independent ordered SCTP lanes while keeping each stream's headers, payload, and control frames strictly ordered in-band; wire `CREDIT` counts pure payload bytes only and flushes every `128 KiB` or `256` chunks, eliminating slot-reuse races and tiny-chunk SSE stalls.
- **Native Streaming Gzip Compression & Bounded Non-Negotiated Content Decoding**: Service Worker signals native gzip support via `FetchCtx`; Agent forces `Accept-Encoding: identity` on upstream `Range` requests so byte ranges stay in plaintext space, and streams Go stdlib `compress/gzip` with immediate per-write `Flush` on other compressible responses (folding `x-gzip` into passthrough, bypassing SSE, non-complete `206 Partial Content` byte ranges, `Cache-Control: no-transform`, and empty bodies while preserving strong `ETag`s, and keeping exact plaintext `Content-Length` when transparently tunnel-gzipping uncompressed responses) and sets `RespFlag.DECOMPRESS_GZIP`, while SW uses native `DecompressionStream('gzip')` with pre-pull cancellation, `decompWriter.ready` backpressure synchronization, 0-byte EOF peeking, a bounded <= 64 KiB `deflate-raw`-verified fallback for trailerless `Z_SYNC_FLUSH` gzip responses, and >= 16 MiB / 1024× expansion-ratio bomb ceilings. When an origin ignores `Accept-Encoding` and returns non-negotiated or stacked encodings (up to 4 layers, including stubborn complete-representation `206` responses with a single `Content-Range: bytes 0-(N-1)/N`, stripping the compressed-space `Content-Range`, weakening strong `ETag`s to `W/...`, and normalizing status to `200 OK` per RFC 9110 §8.8.3.3 / §14.4 while still bypassing truncated or non-zero-offset partial ranges) of `br`, `deflate` (with RFC 1951 raw deflate fallback), `zstd`, or `gzip`/`x-gzip` for clients without `DecompressionStream`, the Agent performs O(1) stacked streaming decompression under the same 1024× expansion-ratio bomb guard so synthetic SW `Response`s never deliver raw compressed bytes as plaintext;
- **Short-Lived Signaling, Response-Header Timeout, and Unified Silent Reconnect**: Portal closes its signaling WebSocket immediately once in-DTLS authentication succeeds (and also on initial ICE failure); both the Agent HTTP proxy and SW default to a **120-second** response-header timeout (streaming response bodies after headers have no total-duration cap); on ICE/PC/control channel disconnect, Portal reconnects signaling on demand, builds a fresh `RTCPeerConnection`, and silently re-authenticates via SPAKE2+ using the tab's in-memory `(w0, w1)` verifier while keeping `appFrame` mounted without re-prompting for a password; across top-level Portal reloads or transient network drops in the same tab while the Agent remains running, `owner`/`public` sessions can resume the same `ProxyCookieJar` via an opaque `sessionStorage` `cookie_resume_token` bound to `(nodeId, verifiedPkHash, role)` without ever persisting passwords or capability tokens (restarting the Agent process clears RAM-only cookie jars).

---

## 3. 2-Tier Sandbox Isolation and Modular Browser Runtime

### 1. Explicit Startup Origins, Ephemeral Bootstrap Bridge (`/__p2p_gw__/bridge.html`), and One-Time `enterNonce`

- **Explicit Startup Origins, 2-Tier Sandbox Isolation, and On-Demand Cross-Origin Isolation (COI)**: Signaling requires explicit `-portal-origin` and `-sandbox-origin` on non-loopback binds (loopback binds default to local `*.localhost` dev mode when both origins are omitted, or accept explicit `-dev`) without runtime `X-Forwarded-Proto` guessing. **Tier 1 cross-site wildcard isolation** (distinct eTLD+1 deriving device-salted HMAC `sbx-<24hex>` origins, plus 128-bit ephemeral `sbx-<32hex>` origins per capability tab) isolates Portal, nodes, and capability guests; **Tier 2 restricted isolation** covers both fixed single cross-site hosts and `-allow-same-site-sandbox` same-site wildcards (`Origin-Agent-Cluster: ?1`), both displaying a session-dismissible warning banner in Portal (with a persistent Tier 2 badge in the status drawer). To support `SharedArrayBuffer` / threaded WASM apps, Portal and `bridge.html` set `Cross-Origin-Opener-Policy: same-origin` (`bridge.html` also sets `CORP: cross-origin`), while enabling `-cross-origin-isolated` on Agent or switching via the Portal banner to `/?coi=1` adds `Cross-Origin-Embedder-Policy: require-corp` on `/` and `bridge.html?tab=...&coi=1`, `appFrame` enables `allow="clipboard-write; fullscreen; cross-origin-isolated"`, and SW injects/normalizes `CORP: cross-origin` and `COEP: require-corp` across COI iframe responses;
- **Zero-Temporal-Overlap Bridge, Transferable Stream Bridge, and W3C Fetch Anti-CSRF Gate**: Portal returns `404` on `/__p2p_gw__/sw.js` and `/__p2p_gw__/bridge.html` with CSP locked to `style-src 'self'`, `connect-src 'self'`, `form-action 'self'`, and `frame-ancestors 'none'`; sandbox `/__p2p_gw__/sw.js` requires `Service-Worker: script` or `Sec-Fetch-Dest: serviceworker` with `Cross-Origin-Resource-Policy: same-origin`; `bridge.js` and `patch.js` reject Service Worker registration probes; Portal mounts `/__p2p_gw__/bridge.html?tab=<tabId>` with `sandbox="allow-scripts allow-same-origin"` ONLY while `appFrame` is absent, transfers `bridgePort`, and **immediately removes `bridgeFrame` from the DOM** on `P2P_BRIDGE_READY` before creating `appFrame`; SW and Portal prefer zero-copy native Transferable `ReadableStream` for HTTP request/response bodies (automatically falling back to pull-throttled `MessagePort` `ArrayBuffer` chunk streaming on engines without Transferable `ReadableStream` such as Safari 17–26.x, and to `arrayBuffer()` on Firefox when `request.body === undefined`); before mounting `appFrame`, Portal registers a one-time 128-bit `enterNonce` bound to `(tabId, nextPath)` over `bridgePort`, and SW unconditionally blocks all `destination === 'document'` escapes (even for bound `clientId`s), rejects unbound subresources and cross-site POSTs, authorizes Back/Forward/Reload via W3C `replacesClientId` or (on engines omitting it, via a bounded `80 ms` `waitForExpectedRootNav` IPC waiter for) a single-use short-lived `P2P_EXPECT_NAV` token from the bound root `appFrame`, isolates per-tab `clientToTab` quotas, and emits `frame-ancestors 'self' <portalOrigin>`;
- **Untrusted Tenant Boundary**: Portal `TunnelBridge` and Go Agent treat the sandbox origin as an untrusted tenant, stripping spoofed forwarding headers (with 64 KiB TLV control caps, up to 1024 headers, and up to 256 cookie deltas), clamping HTTP download `ackConsumed` strictly to delivered payload bytes, bounding HTTP/WS outbound queues and concurrency (with a 16 MiB WebSocket message cap), and protecting `HttpOnly` / `Secure` cookies inside the Agent's unified RFC 6265bis `ProxyCookieJar` (enforcing a 4096 B per-cookie cap, three isolated quota pools—`httpOnly` `256 / 64 KiB`, server `visible` `256 / 64 KiB`, and client JS `visible` `128 / 16 KiB`—and signaling `HttpOnly` presence to sandbox JS only via response TLV `opFlags` bit 6 `0x40` with `valLen=0` so secret values never reach JS).

### 2. Streaming HTML5 Head Injector, External `boot.js`, and In-Memory `CookieMirror`

- **Byte-Level HTML5 Tokenizer, External `boot.js`, and Directive-Level CSP Rewriter** (`web/src/sw/html_injector.ts`, `fetch_router.ts`): Handles HTML5 comments, unquoted attributes, nested/self-closing `<template>`/`<svg>`/`<math>` (including foreign self-closing `<title/>` and `<![CDATA[...]]>`), UTF-16 BOM passthrough, and split UTF-8 BOMs; injects strictly before the first executable `<script>` in headless or script-first documents; when HTTP omits `charset=`, peeks up to 1024 bytes inside `<head>` to keep `<meta charset>` ahead of the ~140-byte external `<script src="/__p2p_gw__/boot.js">` + `patch.js` pair (zero inline scripts); SW serves `/__p2p_gw__/boot.js` and applies least-privilege directive-level CSP rewriting permitting ONLY the two exact gateway script URLs or a reused/per-response random `nonce` (never widening `script-src 'none'` / `default-src 'none'` to `'self'`), stripping strong `ETag`s whenever a body is transformed;
- **In-Memory `CookieMirror`, W3C `cookieStore`, and `EventSource`**: Modular `web/src/patch/` backs both `Document.prototype.cookie` and W3C `window.cookieStore` purely in memory (never writing real browser cookies), syncing bidirectionally via P2PMux V8 inline request/response TLVs with the Agent's `ProxyCookieJar` (peeking mutations non-destructively and committing on `REQ_ACK`, honoring `credentials: 'omit'`, and rejecting untrusted page-side `SW_COOKIE_SYNC`); provides a zero-dependency WHATWG HTML §9.2 fetch-backed `EventSource` wrapper to work around Chromium dropping `Last-Event-ID` on SW reconnects;
- **Same-Origin Navigation, Streaming `<a download>`, and External Link Interception**: Strips `keepalive: true` on same-origin Gecko/Firefox `fetch()` calls so requests do not bypass the SW and hit Signal; opens uncancelled same-frame external HTTP(S) link clicks inside the direct root `appFrame` in a new tab (`noopener,noreferrer`) without relaxing Portal's strict `frame-src` CSP; registers non-GET same-origin subframe navigations (e.g., `<form method="POST">`) via parent-frame `SW_EXPECT_CHILD_NAV` gated on browser-enforced same-origin proof (0 ms Fail-Closed without proof, bounded 200 ms waiter with proof); intercepts same-origin HTTP(S) `<a download>` clicks (including detached `a.click()`) and routes them through single-use 128-bit tokens on `/__p2p_gw__/download` for O(1) streaming downloads (synthesizing RFC 6266 §4.3 ASCII `filename` fallbacks and falling back to same-frame streaming navigation under strict upstream `frame-src 'none'` CSP without relaxing CSP, preventing Chromium from bypassing the SW and leaking download paths to Signal);
- **Fetch Metadata Synthesis, WebDAV Rewriting, Subcontext Attribution, and PWA Shield**: Synthesizes missing `User-Agent` (suppressed to `""` on the Agent side when absent to prevent `Go-http-client/1.1` leaks) and `Sec-Fetch-*` headers from trusted SW context, while rewriting same-origin WebDAV `Destination` headers to the backend origin (with Agent-side translation of `http://<nodeID>.internal` to `EffectiveOrigin()` for non-owner sessions); binds same-origin child `<iframe>`s and inherited same-origin subcontexts (`blob:` Classic/Module Workers, `about:srcdoc`) strictly as `isRoot = false` clients via parent registration and live bound `WindowClient` attribution; and holds a private `navigator.serviceWorker` reference while hiding `/__p2p_gw__/sw.js` from app PWA `register`/`unregister`/`getRegistrations` calls;
- **Active Session Pruning and Verified SW Eviction Recovery (vs. ICE Silent Reconnect)**: SW actively probes and removes closed or reloaded tab sessions via `BRIDGE_PING` (3000 ms); if the browser evicts the SW while idle, SW emits per-tab `P2P_SW_EVICTED` to live nested `appFrame` clients, and Portal verifies port loss via `PORTAL_PING` before detaching `appFrame`, running a clean zero-temporal-overlap ephemeral `bridgeFrame` bootstrap, and remounting the `appFrame` document (preserving app cookies and storage while resetting in-page `window` JS state). By contrast, underlying ICE / DataChannel silent reconnects keep `appFrame` mounted without reloading, preserving in-page state while `VirtualEventSource` auto-reconnects via the internal `x-p2p-tunnel-unavailable` marker.

### 3. Frontend Module Structure (`web/src/`)

- `web/src/protocol/`: P2PMux V8 wire frame codec, binary TLV codec, and 12-lane unified multiplexer;
- `web/src/shared/`: Strict Transferable stream IPC contracts, WebCrypto / HKDF helpers, RFC 9383 SPAKE2+, Fail-Closed Ed25519 TOFU storage, structured SDP extraction/synthesis, 2-tier sandbox origin derivation, strict URL / WebDAV `Destination` rewriting, and `Accept-Language` / `User-Agent` synthesis;
- `web/src/portal/`: Config and RFC 7065 ICE validation, signaling client, single-PC transport and unified silent reconnect, 3-state auth FSM, stats collection, cross-site Transferable bridge, external stylesheet, and lightweight UI;
- `web/src/bridge/`, `web/src/sw/`, and `web/src/patch/`: Ephemeral bootstrap bridge page, modular Service Worker (anti-CSRF routing, multi-value response header preservation and standard `statusText` synthesis, Transferable stream bridge, native gzip decompression, byte-level external HTML5 injection, in-memory `CookieMirror`), and pure-compatibility DOM / Fetch / XHR / WebSocket / EventSource / Navigation patches.

---

## 4. 2-Tier Sandbox Deployment Modes Comparison

| Dimension | Tier 1: Dual-Root Cross-Site Wildcard (Recommended) | Tier 2 Restricted: Fixed Cross-Site Host | Tier 2 Restricted: Single-Root Same-Site Wildcard |
| :--- | :--- | :--- | :--- |
| **Domains & TLS** | Two distinct eTLD+1 roots, wildcard sandbox cert | Two fixed hosts on distinct eTLD+1 sites, standard single-host certs | Single root + wildcard subdomain cert |
| **Key Flags** | `-portal-origin` + `-sandbox-origin https://*.sandbox.example.net` | `-portal-origin` + `-sandbox-origin https://app.example.net` | `-portal-origin` + `-sandbox-origin https://*.sbx.example.com` + `-allow-same-site-sandbox` |
| **Isolation Properties** | Full cross-site isolation across Portal, nodes, and capability guests (no warning banner) | Cross-site from Portal, but nodes/guests share one sandbox origin (Tier 2 warning banner) | Per-node origins + `Origin-Agent-Cluster: ?1`, same-site with Portal (Tier 2 warning banner) |
| **Best Fit** | Multi-node production and enterprise intranets (recommended default) | Hosts without wildcard cert automation, single-node or mutually trusted apps | Single-domain trusted-app personal setups |

---

## 5. Go Backend Package Layering and Lock-Ordering Invariants

### 1. Acyclic Package Layering (`cmd/` & `pkg/`)

| Layer | Packages | Responsibilities and Allowed Dependencies |
| :--- | :--- | :--- |
| **Foundation Primitives** | `pkg/protocol`, `pkg/config`, `pkg/state` | Zero business dependencies: `pkg/protocol` (stdlib only, frame/TLV codecs), `pkg/config` (strict YAML/env config), and `pkg/state` (single-writer atomic persistence and cross-platform file locks). |
| **Transport & Proxy** | `pkg/mux`, `pkg/proxy` | Depend only on Foundation: `pkg/mux` imports `pkg/protocol` for P2PMux V8 multiplexing and tiered memory budgets; `pkg/proxy` imports `pkg/mux` and `pkg/protocol` for single-target HTTP / streaming WS / `os.Root` static serving and split-pool `ProxyCookieJar`. |
| **Control & Orchestration** | `pkg/signaling`, `pkg/agent` | `pkg/signaling` imports `pkg/config` and `pkg/state` for signaling brokering, Origin/CSP/rate limiting, and embedded asset serving; `pkg/agent` composes `pkg/config`, `pkg/mux`, `pkg/protocol`, `pkg/proxy`, `pkg/signaling`, and `pkg/state` for Ed25519 identity, WebRTC handshakes, in-DTLS auth, and stream routing. |
| **Binary Entry Points** | `cmd/signal`, `cmd/agent` | CLI/config wiring, read-only `-check` preflight, graceful shutdown, and embedded `web.DistFS` injection (`cmd/signal`); `cmd/agent` also reuses shared validation/DTO primitives from `pkg/signaling`. |

### 2. Concurrency Lock Hierarchy and Lock-Free Cancellation

Changes touching Go concurrency MUST preserve these lock acquisition orders and never hold locks across blocking I/O:

| Package | Required Lock Order | Lock-Free Cancellation & I/O Boundary |
| :--- | :--- | :--- |
| **`pkg/agent`** | `Agent.sessMu` → `VisitorSession.mu` (NEVER acquire `a.sessMu` while holding `sess.mu`); `VisitorAuthLimiter` stripe lock (`LockKey`) → `CapabilityStore.mu` (in-memory leaf only, never reversed; `CapabilityStore.MaybeReload()` MUST run outside `LockKey`/`sessMu`); `SessionCookieManager.mu` never nests with any of them | Signaling sends (`sigMu.RLock`), `PeerConnection`/`Mux` close, and lifecycle logging run only after releasing `sessMu`/`sess.mu`; per-session WS concurrency (`activeWS`) uses lock-free atomic CAS. |
| **`pkg/mux`** | `dataLane.openMu` → `dataLane.mu` → `Stream.hdrMu` (`idleReaperLoop` checks `st.isStale()` under `lane.mu`); local stream open sends headers under `dataLane.openMu` → `Stream.writeMu` → `dataLane.sendMu`; detach on half-close completion uses `Stream.writeMu` → `dataLane.mu` (`maybeDetachIfBothClosed()`) | `Stream.Reset()` / `abortLocal()` MUST call `s.cancel()` before acquiring `s.writeMu` so blocked `Write()` and SCTP backpressure waiters unblock lock-free; `hdrMu`, `inMu`, and `winMu` are leaf locks, and neither `dataLane.mu` nor leaf locks are ever held across `dc.Send()`. |
| **`pkg/signaling`** | `SignalBroker.mu` → `Session.stateMu`; TLS hot-reload obeys `reloadMu` → `mu` | `Session.Close()`, WebSocket writes, and `boundKeysStore.Save()` MUST run outside `SignalBroker.mu`. |
| **`pkg/state`** | `LatestFileWriter.writeMu` → `LatestFileWriter.mu` | Disk writes, `fsync`, and atomic renames execute under `writeMu` only, never holding `mu`. |
