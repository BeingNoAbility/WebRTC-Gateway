# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

Pre-release versions (tags containing `-`, such as `v5.0.0-alpha.3`) are published as GitHub pre-releases and do not move the `:latest` container image tag.

## [Unreleased]

### Added
- **Sanitized Connection Lifecycle Logging**: `signal` now logs authenticated Agent online/offline (`disconnected`, `replaced`, `shutdown`) and registration-rejection (`code`) events with matching 22-char `pk` fingerprints; `agent` now logs visitor authenticated connections (`role`, `jti`), auth rejections (`code`), and authenticated session disconnects (`duration`), with control-character stripping and zero secret leakage.

### Fixed
- **Browser `Accept-Language` Content Negotiation**: Synthesize an RFC 9110 §12.5.4 `Accept-Language` header from standard W3C `navigator.languages` / `navigator.language` in Service Worker HTTP requests and Portal WebSocket upgrades when absent (recovering the header omitted by WHATWG Fetch §4.5 prior to SW interception without ever overwriting explicit application headers).
- **Subpath Target (`-target .../subpath`) Initial Sandbox Entry Alignment**: Propagate optional `targetSubpath` in in-DTLS `AUTH_RESULT` `BackendMeta` and align the Portal sandbox iframe's initial `/__p2p_gw__/enter` path to `/<subpath>/` (with Fail-Closed validation and capability `path_prefix` composition), fixing blank renders on subpath-mounted SPAs and RFC 6265 subpath cookie visibility.
- **XHR Upload Final Progress Ordering (`XhrUploadProgressTracker`)**: Finalize synthetic `xhr.upload` `progress` / `load` / `loadend` events synchronously on 2xx/3xx `HEADERS_RECEIVED` when a fast response overtakes the Service Worker's out-of-band `BroadcastChannel` `{ phase: 'end' }` message (preserving `isTrusted` native suppression and Fail-Closed behavior on 4xx/5xx/aborted uploads).

## [v5.0.0-rc.1] - 2026-11-29

> **Release Candidate (cross-engine Firefox/Safari/TURN/proxy/soak hardening & SemVer 5.0 CLI/env freeze).** Moves `:v5.0.0-rc.1`, `:5.0.0-rc.1`, and `:rc`; `:latest` is not moved.

### Changed
- **Config Generator Presets, Intranet Reverse-Proxy Templates & Secure Random Secrets**: Replaced application-specific presets with five generic orthogonal templates (`tier1-dual-domain`, `tier2-single-domain`, `tier2-no-wildcard`, `file-share`, `local-try`); added an intranet reverse-proxy target mode generating Nginx, Caddy, and Apache virtual-host snippets (with optional upstream Host/SNI, TLS skip-verify, WebSocket upgrade, and prefix stripping); auto-generated 192-bit/144-bit secrets locally via Web Crypto while failing closed on placeholder strings.
- **Pre-5.0 Environment Variable Unification**: Renamed `P2P_HIDE_DOTFILES` to `HIDE_DOTFILES` in `cmd/agent` and `SIGNAL_ALLOW_ALL_ORIGINS` to `ALLOW_ALL_ORIGINS` in `cmd/signal` (clean rename ahead of the `5.0.0` SemVer freeze; no legacy aliases).
- **Docker Compose Build Version Parity**: Added `VERSION` build args (`${VERSION:-v5.0.0-rc.1}`) to both `server` and `agent` services in `docker-compose.yml` so local image builds embed the matching release version instead of `dev`.

### Fixed
- **Firefox / Gecko First-Load Service Worker Session Eviction**: Added a 15 s reserved-client commit grace window (`CLIENT_PRUNE_GRACE_MS`) in `SessionRegistry` so `maybePruneClosedClients()` and `pruneDeadSessions()` never drop uncommitted navigation clients while W3C `clients.get(resultingClientId)` still returns `undefined` in Gecko.
- **Large XHR Upload Progress & Slow-WAN Keepalive**: Sliced oversized (>256 KiB) `request.body` upload chunks in `web/src/sw/stream_bridge.ts` using tight `.slice()` buffers (preserving zero-copy for chunks ≤256 KiB), restoring smooth backpressure-paced `xhr.upload.onprogress` events and keeping the 120 s `headTimer` alive on slow large uploads.
- **Long-Lived SPA Cleanup & Agent-Restart Cookie Convergence**: Emitted `BRIDGE_WS_CLOSED` from Portal to SW `SessionRegistry` to prune closed `wsByClient` entries, and authoritatively replaced stale non-HttpOnly `CookieMirror` snapshots (while preserving unacked offline mutations) after Agent-restart silent reconnects.
- **Agent `-proxy` Scheme Validation & Startup Hint Hardening**: Enforced Fail-Closed URL scheme validation (`http`, `https`, `socks5`, `socks5h`) on `-proxy` / `PROXY_URL` at startup and `-check`, and replaced the insecure `ACCESS_SECRET=change-me` startup hint with `openssl rand -base64 18`.
- **CI Determinism & Cross-Engine Regression Coverage**: Made `CDPClient` reject pending commands immediately on `Target.detachedFromTarget` / WebSocket close and narrowed Browser E2E Suite 5E's post-reload match to the exact root URL; switched Go fuzz smoke runs from wall-clock `-fuzztime=2s` to deterministic count-based `-fuzztime=20000x`; added permanent Chrome E2E Suite 6 (Safari 17–26.x Transferable `ReadableStream` fallback in both Portal and SW) and Go `TestFullV8Tunnel_LargePayload_Backpressure_And_MemoryZeroReturn`.

## [v5.0.0-beta.1] - 2026-11-29

> **Beta pre-release (onboarding UX, Safari/XHR/SW-keepalive hardening & P0/P1 fixes).** Moves `:v5.0.0-beta.1`, `:5.0.0-beta.1`, and `:beta`; `:latest` is not moved.

### Added
- **CLI Pre-Flight Validation (`-check`) & Startup Hints**: Added read-only `-check` flags to both `cmd/signal` and `cmd/agent` (validating YAML `KnownFields`, origin policies, TLS certificates, target/static paths, and existing identity keys without binding sockets or creating files on disk) alongside actionable hints for common Fail-Closed startup rejections.
- **Interactive VitePress Config Generator & Streamlined Onboarding Docs**: Added a bilingual plain-language VitePress configuration wizard (`docs/guide/config-generator.md`) that generates linked minimal `server.yaml` / `agent.yaml`, standalone server/agent Docker Compose or systemd files, Nginx/Caddy snippets, DNS checklists, and `-check` commands (backed by automated Node-to-Go `-check` parity tests in CI); reorganized homepage, quickstart, configuration reference, and example YAML templates into core vs. advanced tiers.
- **Safari 17–26.x Stream Bridge Fallback**: Automatically detects Transferable `ReadableStream` support on per-request `MessagePort` channels and falls back to pull-throttled `ArrayBuffer` chunk streaming when unsupported (preserving zero-copy Transferable streams on Chromium, Firefox, and Safari 27+).
- **Portal HUD & Tier 2 Banner Controls**: Made the Tier 2 restricted-isolation warning banner non-overlapping and dismissible for the current session (retaining the persistent Tier 2 badge in the status drawer), and upgraded the floating SmartPill HUD with viewport-clamped pointer dragging, compact dot minimization, quadrant-aware drawer placement, and session-only hide.

### Fixed
- **Active-Session Service Worker Keepalive & Generic XHR Upload Progress**: Added a 20 s `ExtendableMessageEvent` (`P2P_SW_KEEPALIVE`) heartbeat from the root `appFrame` while visible or holding active `VirtualWebSocket` connections so browser 30 s idle SW eviction no longer tears down WebSocket-driven SPAs mid-session; restored backpressure-paced W3C `xhr.upload` progress events for same-origin async XHRs in both Windows and classic Dedicated Workers under Service Worker interception (automatically stepping aside on native `isTrusted` events and stripping the internal tracking header upstream).
- **P2PMux Flow Control & Tunnel Lifecycle**: Release remaining `PoolMux` 32 MiB session memory budget on slow-download `FIN`; send `RESP_DONE` when a page cancels a response stream; preserve client-initiated RFC 6455 WebSocket close frames in `WSProxy.closeBackend`; extend the SW 120 s response-header timeout while streaming uploads make progress; fix `SessionRegistry.pruneDeadSessions` `pruneInFlight` self-lock.
- **Security & Capability Confinement**: Disable HTTP redirects on Agent signaling WebSocket dial; align `*.localhost` plaintext signal secret check with Go `httpproxy` exact-`localhost` semantics; validate RFC 4918 WebDAV `Destination` headers against writable capability `path_prefix` scopes; guard `//` protocol-relative rewrites in `rewriteBackendUrl` and Worker ESM fetch bootstrap; preserve `Secure` on surviving sibling `ProxyCookieJar` delete deltas.
- **Browser Compatibility, Cookie Sync, CLI & Docs**: Preserve SW pending cookie mutations across pre-stream 503 errors and batch within the 32-item wire cap; fix ES Module Worker `fetch` patch fallback, `keepalive` + `ReadableStream` `Request` rewrite, and full-`localStorage` `memorySalts` fallback; append `&path=` on subpath capability links in Portal and CLI `-mint-link`; fail closed on incomplete TURN credentials in Agent and Portal; fix `Makefile` `build-web` bootstrap, `release.yml` explicit `refs/tags/` checkouts, and bilingual deployment/proxy/compatibility docs.

## [v5.0.0-alpha.4] - 2026-11-28

> **Pre-release (P2PMux V8 audit hardening).** Moves `:v5.0.0-alpha.4`, `:5.0.0-alpha.4`, and `:alpha`; `:latest` is not moved.

### Changed
- **P2PMux V8 Unified Data Plane**: Replaces the V7 `1 Ctrl` + `32` HTTP pool layout with 1 fragmented control channel (`id=0` `p2pctrl`) + 12 ordered multiplexed channels (`id=1..12` `p2p_01..p2p_12`) carrying HTTP and streaming WebSocket under monotonic `StreamID`s (zero dynamic DCEP channels); 8-byte fixed frame header, payload-byte `CREDIT` flow control, native Transferable `ReadableStream` IPC, and streaming gzip via `compress/gzip` / `DecompressionStream('gzip')`. Per-stream memory budgets (`memCost` + chunk cap), immutable HTTP/WS stream kind after `HEADERS`, a 10 s deadline for incomplete `HEADERS`, `MaxWSMessageChunks` (16384), and TS `PoolStream` 2 MiB / 32 MiB inbound and `WSStream` 16 MiB outbound caps are enforced.
- **Startup-Explicit Origins**: `cmd/signal` requires explicit `-portal-origin` + `-sandbox-origin` on non-loopback binds (loopback binds default to local `*.localhost` dev mode when both origins are omitted, or accept explicit `-dev`), with Tier 1 cross-site wildcard and Tier 2 restricted isolation (fixed single-domain cross-site or `-allow-same-site-sandbox`); the Portal shows a Tier 2 warning banner.
- **Service Worker Navigation & Static Gate**: Single-use `P2P_EXPECT_NAV` / `P2P_NAV_SETTLED` fallback for Firefox and Safari reload/Back/Forward; recovery from SW eviction; `-dir` / `-file` static content is served under a script-free `sandbox allow-same-origin` CSP with no SW bypass path; the legacy `data-p2p-boot` fallback is removed.
- **Unified Cookie Mirror**: `CookieMirrorStore` and Go `ProxyCookieJar` share `Secure` / `__Host-` / `__Secure-` prefix rules; TLV cookie op byte packs `Secure` as bit 7 (`0x80`) and `FetchCtx` bits are compacted (bit 0 `SameOriginClient`, bit 1 `ClientDecompressGzip`, bit 2 `CredentialsOmit`); `HEADERS` carrying both `FlagMore` and `FlagFin` is rejected. Go/TS golden vectors updated.
- **Signaling & Agent Hardening**: Per-node lockout scoped to configured node IDs; global saturation kill-switch disabled for machine secrets of at least 128 bits; IPv6 single-probe sprays no longer evict unseen visitors from the rate-limit table; TLS certificate hot-reload verifies inode identity (`os.SameFile`); `HEALTH_URL` and agent exit-code-2 healthcheck fallback; RFC 6455 WebSocket subprotocol validation; `CAP_RESP` revoke schema (`jti` + boolean `revoked`).

### Added
- `-revoke-cap` Agent CLI flag to revoke a capability token by JTI in the persistent state file and exit.
- Zero-dependency pure-JS RFC 8032 Ed25519 verification fallback for browsers without WebCrypto Ed25519 support, plus a clear `NotSupportedError` diagnostic.
- mDNS zero-candidate diagnostic warning and a warning when embedded web assets are missing.

### Fixed
- `Mux.Close` vs `HandleLaneMessage` permanent stream/budget leak (`ErrStreamLimitReached`, bounded `Close()` backpressure wait); WebSocket `WS_CLOSE` mid-message truncation; silent HTTP 200 truncation on mid-stream upstream errors in the decompression pipeline; `ProxyCookieJar.ExportNonHttpOnlySnapshot` data race; `CapabilityStore.Track` now persists atomically before memory commit; the 512 MiB decompression hard cap is removed.

## [v5.0.0-alpha.3] - 2026-11-27

> **Pre-release (WebRTC Gateway V7 Architecture).** Moves `:v5.0.0-alpha.3`, `:5.0.0-alpha.3`, and `:alpha`; `:latest` is not moved.

### Changed
- **P2PMux V7 Data Plane & Streaming WebSocket**: Single `RTCPeerConnection` with `1 Ctrl (id=0)` + `32` pre-negotiated reusable ordered HTTP pool channels (`id=1..32`, 5-state single-slot FSM `IDLE -> RECEIVING_HEADERS -> OPEN -> HALF_CLOSED -> CLOSED`, monotonic `uint32 Gen`, no same-slot preemption), event-driven `OnBufferedAmountLow` backpressure, `len(payload) + 64` overhead-aware memory accounting, native binary TLV fields (`FetchCtx`, `RespFlags`, inline cookie mutations/deltas), and 16 KiB fixed-buffer streaming `WSProxy` preserving valid RFC 6455 close codes.
- **Symmetric 3-State Auth, RFC 9383 SPAKE2+ & Silent Reconnect**: Structured `SessionDescriptor` signaling synthesized into deterministic 16-line SDPs; persistent Agent Ed25519 transcript signing (`p2pgw-v7:answer-v2:` / `p2pgw-v7:register-v2:`) bound to the live DTLS certificate fingerprint; symmetric `WAIT_CHALLENGE -> WAIT_RESULT -> AUTHENTICATED` handshake gating all non-control DataChannel frames; single-block 300,000-round PBKDF2-HMAC-SHA256 + HKDF-SHA256 SPAKE2+ (P-256) mutual verification; silent background `RTCPeerConnection` rebuild on disconnect with `cookie_resume_token` continuity keeping `appFrame` mounted; and live-revocable Ed25519 capability tokens.
- **Three-Tier Cross-Site Sandbox & W3C Fetch Anti-CSRF Gate**: Single-binary `cmd/signal` embedding content-hashed web assets verified against `manifest.json`; Tier 1 dual fixed domains (`-portal-domain` + `-sandbox-host`), Tier 2 single-domain wildcard (`-allow-same-site-sandbox` + `Origin-Agent-Cluster: ?1`), and Tier 3 dual-domain wildcard (`-portal-domain` + `-sandbox-domain`, per-browser salted `sbx-<24hex>` subdomains, automatic `*.localhost` locally); HTML `sandbox` attribute on `appFrame`; Service Worker W3C Fetch anti-CSRF gate with one-time `enterNonce` and `frame-ancestors`; `<meta charset>` 1024-byte prescan-safe HTML5 head injection; and PWA tunnel-SW self-unregistration shield.
- **Split-Pool `ProxyCookieJar`, Pure Pipe Proxy & Stepwise `os.Root`**: Authoritative `serverCookies` and RFC 6265 `cookie-octet`-validated `clientCookies` pools with single-path causal TLV sync; exact single-target `DestinationPolicy` with optional `-upstream-host` override, WS 302 redirect blocking, and post-resolve capability checks; stepwise `os.Root.OpenRoot` static handler blocking cross-root symlinks and dotfiles while applying `CSP: sandbox` to all served files by default.
- **Atomic Persistence, Hardened Containers & Verification Gate**: Shared `pkg/state` single-writer atomic file store (`0600` temp+fsync+rename) for `CapabilityStore` and `SignalBroker`; fail-closed rate limiters on table saturation; `-allow-force-rekey=false` default under shared cluster secrets; hardened `Dockerfile.server` / `Dockerfile.agent` / `docker-compose.yml` preserving Fail-Closed defaults and YAML `-config` precedence; unified Go/TS/CDP test suites, `gosec`, Go/Node fuzzing, and bidirectional bilingual documentation linting.
