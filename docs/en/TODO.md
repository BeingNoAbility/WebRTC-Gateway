# Roadmap and Tech-Debt Backlog

> **Purpose**: This document is the **living backlog** following the `v5.0.0` contract freeze. It centralizes identified structural decompositions, type/test hygiene, observability upgrades, packaging polish, and visitor UX enhancements intentionally deferred to `v5.1+`, preventing tracked engineering debt from being forgotten across iterations.
>
> **Maintenance Discipline (Add as You Defer, Remove as You Ship)**:
> - **Add**: Whenever an audit, PR review, or design trade-off defers non-blocking refactoring, ops work, or UX polish, you MUST add an item in the **same PR** (with a stable ID, target milestone, touched paths, and acceptance scope) and keep both `docs/TODO.md` and `docs/en/TODO.md` synchronized;
> - **Remove / Narrow**: When a PR completes a tracked item, you MUST remove it in the **same PR** (completed work is recorded in `CHANGELOG.md`, not left behind as checked-off clutter); if only partially completed, narrow the remaining scope;
> - **Boundary with `TODO(major):`**: Contract-breaking compromises in source code MUST still carry searchable `TODO(major):` annotations per [Constitution Section 2](./CONSTITUTION.md#_2-change-scope-and-evolution) and link to Track D below;
> - **Workflow Hooks**: Add/prune verification is wired into `AGENTS.md`, [Review Guidelines](./REVIEW_GUIDELINES.md), [Release Checklist](./RELEASE_CHECKLIST.md), and the PR template.

---

## Track A: `v5.1` Frontend Hotspot Decomposition and Test Modularization

> Goal: With **zero wire-protocol changes and zero behavior regressions**, prioritize decomposing high-churn frontend hotspots and modularizing tests in `v5.1` Wave 3 while deferring lower-return cosmetic splits to opportunistic `v5.2+` touchpoints.

### 1. Service Worker and Portal Hotspot Decomposition

- **`TD-FE-01` (`v5.1` Wave 3) Decompose `web/src/sw/fetch_router.ts` (~3,000 lines)**: Split cleanly into `csp_rewriter.ts` (CSP directive/nonce rewriting, including path-qualified `backendOrigin/path` source expressions), `response_headers.ts` (status texts, header sanitization, RFC 5987), `request_headers.ts` (request header, Fetch Metadata, and WebDAV normalization), `fetch_auth.ts` (anti-CSRF gate), `gateway_pages.ts` (synthetic error & cross-origin interstitial pages), and `download_handler.ts` (sharing tunnel-dispatch helpers to remove duplication), leaving `fetch_router.ts` as a ~350–400 line orchestrator.
- **`TD-FE-05` (`v5.1` Wave 3) Extract testable `PortalController` from `web/src/portal/app.ts` (~1,165 lines)**: Eliminate top-level module mutable globals and import-time DOM side effects by extracting `PortalController` and `SandboxMountManager`, and add unit tests for `app.ts`, `signaling_client.ts`, `stats_collector.ts`, and `sw.ts`.
- **`TD-FE-02` (Deferred / Opportunistic `v5.2+`) Decompose `web/src/sw/session_registry.ts` (~1,950 lines)**: Opportunistically extract `enter_nonce_store.ts`, `download_token_store.ts`, `child_nav_queue.ts`, and `client_pruner.ts` with a shared bounded TTL eviction helper.
- **`TD-FE-03` (Deferred / Opportunistic `v5.2+`) Decompose patch files (`object_embed_patch.ts`, `cookie_patch.ts`, `child_iframe_patch.ts`, `nav_patch.ts`)**: Opportunistically extract focused sub-modules (MIME/CSP allowlist, W3C CookieStore polyfill, `ChildRealmBridge` class, and download/form/worker sub-patches) when touching those files for bugs or features.
- **`TD-FE-04` (Deferred / Opportunistic `v5.2+`) Decompose `portal/core/bridge.ts`, `sw/stream_bridge.ts`, and `portal/ui/modals.ts`**: Opportunistically split `http_bridge.ts` / `ws_bridge.ts`, `request_body.ts`, and per-dialog view modules when modifying those areas.

### 2. Remaining Type Hygiene and Test Modularization

- **`TD-FE-06` (Deferred / Opportunistic `v5.2+`) Remaining frontend helper deduplication and `RealmWindow` typing**: Following delivery of `shared/csp.ts`, `env.d.ts`, `GATEWAY_INTERNAL_HEADERS`, shared cookie path hygiene, and core IPC discriminated unions, fold remaining helper deduplication (`MessageChannel` timeout RPC wrapper, descriptor save/restore, `setIdlHandler`, and a `RealmWindow` type eliminating remaining `as unknown as` casts) into hotspot refactors.
- **`TD-FE-08` (`v5.1` Wave 3 / Phase B) Modularize frontend test suites and eliminate legacy sleeps**: Following `_loader.mjs` memoization and the Playwright Chromium / Firefox / WebKit cross-engine smoke suite, split `test/web/frontend.test.mjs` and `test/e2e/browser_suite.test.mjs` by domain, replace legacy short `setTimeout` waits in `frontend.test.mjs` with deterministic condition waits (`waitFor` / event promises), and add mobile-viewport (390px) plus keyboard-a11y CDP assertions.

---

## Track B: `v5.2+` Opportunistic Go Backend Decomposition and Decoupling

> Goal: While preserving the acyclic `pkg/` DAG and lock-ordering invariants, defer lower-return cosmetic splits to opportunistic `v5.2+` touchpoints (entrypoint decomposition, daemon readiness/lifecycle contracts, `log/slog` structured logging, and expanded Prometheus metrics shipped in `v5.1` Wave 2).

- **`TD-GO-02` (Deferred / Opportunistic `v5.2+`) Decompose high-complexity `pkg/proxy/` files**: Opportunistically refactor `ws_proxy.go`'s `HandleStream` into `wsBridge` methods, extract request preparation and encoding negotiation from `http_proxy.go`, split `policy.go` by concern, and move `SessionCookieManager` into `cookie_sessions.go`.
- **`TD-GO-03` (Deferred / Opportunistic `v5.2+`) Decouple `pkg/agent` and `cmd/agent` from `pkg/signaling` HTTP server**: Following the explicit `*Key` fix on `AuthLockoutTable`, opportunistically sink shared DTOs, transcript helpers, `AuthLockoutTable`, `RateLimitKey`, and `IsLoopbackBindAddr` into a lightweight shared package (e.g. `pkg/sigproto`) so the Agent binary no longer links the signaling HTTP server or asset pre-renderer; merge `CapabilityStore.Track` / `applyRevokeAndPersist` disk locking helpers and clean up stale `V7` / `p2pws` / `WS_CONT` comments.

---

## Track C: `v5.1` / `v5.2` Transport Security Evolution and Cross-Engine Compatibility Profiling

- **`TD-SEC-01` (Trigger: `pion/webrtc/v5` GA) Upgrade P2P data-plane transport to DTLS 1.3 with hybrid post-quantum key exchange**: Upgrade `go.mod` to `pion/webrtc/v5` (bringing in `pion/dtls/v4`) so Agent negotiates **DTLS 1.3 + hybrid `X25519MLKEM768`** with modern browsers while preserving zero wire-protocol changes, zero frontend changes, and automatic DTLS 1.2 fallback to close the data-plane Harvest-Now-Decrypt-Later (HNDL) gap; add Chrome CDP E2E and `coturn` relay regression tests verifying fragmented PQ DTLS handshakes under constrained MTUs, and expose negotiated DTLS version metrics (keeping Go's default hybrid ML-KEM `CurvePreferences` intact).
- **`TD-COMPAT-03` (`v5.1` Wave 3) Profile WebKit / Safari `libwebrtc` SCTP DataChannel streaming throughput**: Round 9 black-box testing on Playwright WebKitGTK 27.2 observed a `~1.6 s` initial stall and `~1 MB/s` paced ceiling on both HTTP binary downloads and 2.5 MiB WebSocket single messages through the gateway (while a non-gateway SW in the same engine streamed 4 MiB in 15 ms, and Chromium/Firefox showed no such ceiling); following `proxyCopyBufPool` alignment to `DefaultChunkSize` (`32760 B`), capture SCTP / `bufferedAmountLowThreshold` / window profiles on real macOS Safari and WebKitGTK to determine whether WebKit `libwebrtc` IPC pacing or flow-control tuning is actionable without side effects.
- **`TD-COMPAT-02` (Deferred / Opportunistic `v5.2+`) Extend P2PMux Response Cookie TLV with `SameSite` flags**: Current V8 Response Cookie TLV `opFlags` carry `Secure` and `HttpOnly` only, causing browser `window.cookieStore.getAll()` to report default `sameSite: 'lax'` for server-authored cookies even though the Go `ProxyCookieJar` enforces the upstream's exact `SameSite` attribute; use reserved `opFlags` bits in a future wire-protocol revision to convey `Strict`/`Lax`/`None`.

---

## Track D: `v6.0+` Major Architecture Re-Evaluation Candidates (RFC Required)

> Any work in this track MUST follow [Constitution Section 2](./CONSTITUTION.md#_2-change-scope-and-evolution) and the [RFC Process](./rfcs/index.md), starting with a full-repo `TODO(major):` sweep.

- **`TD-RFC-01` Transport and reconnect re-evaluation candidates**: Track the three re-evaluation triggers in [Design Boundaries and Trade-offs](./DESIGN_TRADEOFFS.md#_2-current-architectural-trade-offs-and-revisit-criteria): (1) standardized browser P2P WebTransport / QUIC Streams replacing the single-PC 12-lane SCTP pool; (2) pure RFC 8839 minimal ICE Restart (without custom crypto ratchets) proven to preserve long-lived WebSockets and uploads across cellular/Wi-Fi handoffs; (3) cryptographically verifiable frontend delivery reducing signaling TCB without fragile manual configuration.
- **`TD-RFC-02` Post-quantum identity signatures and algorithm agility (trigger: native WebCrypto `ML-DSA` stable across Chrome, Firefox, and Safari, plus Go stdlib support)**: Tracking long-term NSA PP-26-4956 / CNSA 2.0 evolution without violating [Constitution Principle 2](./CONSTITUTION.md#principle-2-zero-client) (zero client, zero experimental flags), design protocol-level algorithm agility via RFC: (1) smooth migration from `Ed25519` to hybrid/post-quantum node identity and transcript signatures; (2) redesign capability share-token payloads so multi-kilobyte PQC signatures do not overflow share URLs or QR codes; (3) extend `pkg/agent/sdp.go` to negotiate `sha-384` DTLS certificate fingerprints; and (4) track IETF PQ-PAKE standardization for future evolution of in-DTLS RFC 9383 SPAKE2+.
- **`TD-RFC-03` Structured CLI subcommands (replacing flat one-shot management flags)**: Introduce explicit subcommands in `v6.0` (such as `agent cap list --json`, `agent identity show --json`, `agent cap mint`, `agent cap revoke`) instead of adding more mutually exclusive flat one-shot flags (`-list-caps`, `-print-identity`, `-json`) to `v5.x` unless desktop GUI integration hits a hard blocker; preserve zero-disk-write read-only inspection and zero secret/signature echo invariants.
