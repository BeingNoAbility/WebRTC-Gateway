# Roadmap and Tech-Debt Backlog

> **Purpose**: This document is the **living backlog** following the `v5.0.0` contract freeze. It centralizes identified structural decompositions, type/test hygiene, observability upgrades, packaging polish, and visitor UX enhancements intentionally deferred to `v5.1+`, preventing tracked engineering debt from being forgotten across iterations.
>
> **Maintenance Discipline (Add as You Defer, Remove as You Ship)**:
> - **Add**: Whenever an audit, PR review, or design trade-off defers non-blocking refactoring, ops work, or UX polish, you MUST add an item in the **same PR** (with a stable ID, target milestone, touched paths, and acceptance scope) and keep both `docs/TODO.md` and `docs/en/TODO.md` synchronized;
> - **Remove / Narrow**: When a PR completes a tracked item, you MUST remove it in the **same PR** (completed work is recorded in `CHANGELOG.md`, not left behind as checked-off clutter); if only partially completed, narrow the remaining scope;
> - **Boundary with `TODO(major):`**: Contract-breaking compromises in source code MUST still carry searchable `TODO(major):` annotations per [Constitution Section 2](./CONSTITUTION.md#_2-change-scope-and-evolution) and link to Track D below;
> - **Workflow Hooks**: Add/prune verification is wired into `AGENTS.md`, [Review Guidelines](./REVIEW_GUIDELINES.md), [Release Checklist](./RELEASE_CHECKLIST.md), and the PR template.

---

## Track A: `v5.1` Frontend Decomposition, Typed IPC, and Test Modularization

> Goal: With **zero wire-protocol changes and zero behavior regressions**, break up frontend files that grew across multi-round hardening passes, eliminate untyped cross-context IPC and string-inlined patches, and modularize test suites by domain.

### 1. Service Worker and Patch Monolith Decomposition

- **`TD-FE-01` Decompose `web/src/sw/fetch_router.ts` (~2,000+ lines)**: Split cleanly into `csp_rewriter.ts` (CSP directive/nonce rewriting), `response_headers.ts` (status texts, header sanitization, RFC 5987), `request_headers.ts` (request header, Fetch Metadata, and WebDAV normalization), `fetch_auth.ts` (anti-CSRF gate), `gateway_pages.ts` (synthetic error & cross-origin interstitial pages), and `download_handler.ts` (sharing tunnel-dispatch helpers to remove duplication), leaving `fetch_router.ts` as a ~350–400 line orchestrator.
- **`TD-FE-02` Decompose `web/src/sw/session_registry.ts` (~1,590 lines)**: Extract `enter_nonce_store.ts`, `download_token_store.ts`, `child_nav_queue.ts`, and `client_pruner.ts` with a shared bounded TTL eviction helper so `SessionRegistry` focuses on `TabSession` lifecycle and `clientId ↔ tabId` binding.
- **`TD-FE-03` Decompose `web/src/patch/cookie_patch.ts` (~1,084 lines) and `nav_patch.ts` (~635 lines)**: Split `cookie_patch.ts` into `cookie_parser.ts`, `cookie_store.ts` (W3C CookieStore polyfill), and `cookie_patch.ts`; split `nav_patch.ts`'s 553-line closure into `download_patch.ts`, `form_iframe_patch.ts`, `worker_patch.ts`, and `route_sync_patch.ts`; extract the 358-line `patchChildWindow` closure in `child_iframe_patch.ts` into a `ChildRealmBridge` class.
- **`TD-FE-04` Decompose `web/src/portal/core/bridge.ts` (~1,026 lines), `sw/stream_bridge.ts` (~804 lines), and `portal/ui/modals.ts` (~492 lines)**: Extract `http_bridge.ts` and `ws_bridge.ts` from `TunnelBridge`, `request_body.ts` from `stream_bridge.ts`, and per-dialog modules from `modals.ts`.
- **`TD-FE-05` Extract testable `PortalController` from `web/src/portal/app.ts` (~768+ lines)**: Eliminate 22 module-level mutable globals and import-time DOM side effects by extracting `PortalController` and `SandboxMountManager`, and add unit tests for `app.ts`, `signaling_client.ts`, `stats_collector.ts`, and `sw.ts`.

### 2. Cross-Boundary IPC Typing, Build Hygiene, and Test Modularization

- **`TD-FE-06` Unify frontend IPC schemas and ambient globals**: Move all 25+ untyped `postMessage` payloads across Portal ↔ Bridge ↔ SW ↔ Patch into discriminated unions with runtime guards in `web/src/shared/ipc.ts` (removing `as unknown as` casts in `bridge.ts`); declare all 7 `__P2P_GW_*` globals in `web/src/env.d.ts`; deduplicate `MessageChannel` timeout RPC, RFC 9110 `tchar` regex, descriptor save/restore, `setIdlHandler`, internal `x-p2p-*` header constants, and a `RealmWindow` type eliminating 30+ `as unknown as` casts.
- **`TD-FE-07` Replace string-inlined ESM Worker patch with a bundled asset and tighten build checks**: Bundle a dedicated ESM Worker patch entry via `web/esbuild.config.mjs` instead of string-inlined minified JS in `web/src/sw/html_injector.ts` to eliminate drift from `fetch_xhr_patch.ts`; minify `portal.css` and fix `npm run watch` HTML/CSS copying; add `tsconfig.worker.json` to catch unguarded DOM usage in worker-executed patch code, and evaluate enabling `noUnusedLocals` / `noUncheckedIndexedAccess`.
- **`TD-FE-08` Modularize frontend test suites and speed up runs**: Split the 7,700+ line `test/web/frontend.test.mjs` and 4,800+ line `test/e2e/browser_suite.test.mjs` by domain; memoize `loadTsModule()` in `test/web/_loader.mjs` (eliminating 75 redundant `esbuild.build` runs per invocation); add mobile-viewport (390px) and keyboard-a11y CDP assertions.

---

## Track B: `v5.1` Go Backend Refactoring, Decoupling, and Structured Observability

> Goal: While preserving the acyclic `pkg/` DAG and lock-ordering invariants, decompose oversized entry/proxy functions, decouple Agent from the signaling HTTP server package, and upgrade production logging and Prometheus metrics.

### 1. Entry/Proxy Decomposition and Package Decoupling

- **`TD-GO-01` Decompose `cmd/agent/main.go` (~810 lines) and `cmd/signal/main.go` (~350 lines)**: Split the 571-line `runAgent` and 261-line `runSignal` into `config.go`, `commands.go` (`-check` / `-health` / `-mint-link` / `-revoke-cap`), `metrics_server.go`, and a thin `main.go`, sharing CLI error sanitization and metrics server helpers.
- **`TD-GO-02` Decompose high-complexity `pkg/proxy/` files**: Refactor `ws_proxy.go`'s 490-line `HandleStream` into a `wsBridge` struct with focused methods (`dialUpstream`, `pumpBackendToMux`, `pumpMuxToBackend`, `closeBackend`); extract request preparation and encoding negotiation from `http_proxy.go`'s 310-line `HandleStream`; split `policy.go` (1,131 lines) into capability scope, URL/WebDAV policy, header sanitization, and cookie TLV adapters; extract `SessionCookieManager` from `cookie_jar.go` into `cookie_sessions.go`.
- **`TD-GO-03` Decouple `pkg/agent` and `cmd/agent` from `pkg/signaling` HTTP server**: Move shared DTOs, transcript helpers, `AuthLockoutTable`, `RateLimitKey`, and `IsLoopbackBindAddr` into lightweight shared package(s) so the Agent binary no longer links the signaling HTTP server, self-signed TLS generator, or asset pre-renderer; deduplicate `CapabilityStore.Track` / `applyRevokeAndPersist` disk merge logic and `sanitizeLogField`; clean up stale `V7` / `p2pws` / `WS_CONT` source comments.

### 2. Structured Logging, Metrics, and CLI Polish

- **`TD-GO-04` Adopt `log/slog` structured logging and expand Prometheus metrics**: Migrate `signal` and `agent` to stdlib `log/slog` (`-log-level debug|info|warn|error`, `-log-format text|json`); unify metric prefixes and add `signaling_connected`, `signaling_reconnects_total`, `ice_failed_total`, `upstream_errors_total`, signaling rejection reason counters, and `build_info`.
- **`TD-GO-05` Grouped CLI `-h` output and config validation parity**: Provide custom grouped `-h` usage (Core / Advanced / One-shot commands) for both binaries; align Agent `SIGNAL_SECRET` 16-byte minimum preflight validation with Signal (while preserving test compatibility); switch YAML `max_streams` to `*int` so `max_streams: 0` fails closed consistently with CLI `-max-streams 0`.

---

## Track C: `v5.1` / `v5.2` Transport Security Evolution, DevOps Packaging, and Visitor UX Enhancements

- **`TD-SEC-01` Upgrade P2P data-plane transport to DTLS 1.3 with hybrid post-quantum key exchange (trigger: `pion/webrtc/v5` GA)**: Upgrade `go.mod` to `pion/webrtc/v5` (bringing in `pion/dtls/v4`) so Agent negotiates **DTLS 1.3 + hybrid `X25519MLKEM768`** with modern browsers while preserving zero wire-protocol changes, zero frontend changes, and automatic DTLS 1.2 fallback to close the data-plane Harvest-Now-Decrypt-Later (HNDL) gap; add Chrome CDP E2E and `coturn` relay regression tests verifying fragmented PQ DTLS handshakes under constrained MTUs; expose negotiated DTLS version metrics and evaluate an optional `-tls-min-version` hardening flag for built-in `signal` HTTPS (while keeping Go's default hybrid ML-KEM `CurvePreferences` intact).
- **`TD-OPS-01` Versioned `deploy/` templates, Compose profiles, and binary provenance**: Add a `deploy/` directory with hardened `systemd` units and Nginx/Caddy templates bundled into release archives; add `profiles: [server]` / `profiles: [agent]` and Docker `secrets` (`*_FILE`) examples to root `docker-compose.yml`; fix the `Dockerfile.server` `HEALTHCHECK` CLI-flag blind spot; add `actions/attest-build-provenance` to `.github/workflows/release.yml` and avoid running duplicate full gates across `release.yml` and `docker.yml` on tag push.
- **`TD-UX-01` Progressive visitor UX polish**: In capability-share guest mode, collapse raw SmartPill RTT/lane telemetry and developer logs behind an expandable "Diagnostics" toggle; add a zero-dependency SVG QR code generator inside the Share Modal; when a capability guest presses F5 or opens a new tab after `cap=` scrubbing, display a gentle hint in the auth modal explaining to reopen the original share link.
- **`TD-COMPAT-01` Evaluate sandbox-host echoed `Set-Cookie Domain` and Host-derived DOM media URLs**: Independently review two B-class compatibility trade-offs deferred from Round 8 black-box testing: (1) securely passing the exact per-session sandbox hostname to the Agent (without ever relaxing parent-domain or cross-site checks) so upstreams such as `code-server` that echo the sandbox host into `Set-Cookie: Domain=<sandboxHost>` can be normalized strictly to host-only cookies in `ProxyCookieJar`; (2) evaluate whether adding a narrow exact-`backendOrigin` setter rewrite on DOM `HTMLImageElement`/`HTMLMediaElement` `src` properties (strictly without rewriting static HTML bodies) delivers broad generic value under the pure-pipe boundary.

---

## Track D: `v6.0+` Major Architecture Re-Evaluation Candidates (RFC Required)

> Any work in this track MUST follow [Constitution Section 2](./CONSTITUTION.md#_2-change-scope-and-evolution) and the [RFC Process](./rfcs/index.md), starting with a full-repo `TODO(major):` sweep.

- **`TD-RFC-01` Transport and reconnect re-evaluation candidates**: Track the three re-evaluation triggers in [Design Boundaries and Trade-offs](./DESIGN_TRADEOFFS.md#_2-current-architectural-trade-offs-and-revisit-criteria): (1) standardized browser P2P WebTransport / QUIC Streams replacing the single-PC 12-lane SCTP pool; (2) pure RFC 8839 minimal ICE Restart (without custom crypto ratchets) proven to preserve long-lived WebSockets and uploads across cellular/Wi-Fi handoffs; (3) cryptographically verifiable frontend delivery reducing signaling TCB without fragile manual configuration.
- **`TD-RFC-02` Post-quantum identity signatures and algorithm agility (trigger: native WebCrypto `ML-DSA` stable across Chrome, Firefox, and Safari, plus Go stdlib support)**: Tracking long-term NSA PP-26-4956 / CNSA 2.0 evolution without violating [Constitution Principle 2](./CONSTITUTION.md#principle-2-zero-client) (zero client, zero experimental flags), design protocol-level algorithm agility via RFC: (1) smooth migration from `Ed25519` to hybrid/post-quantum node identity and transcript signatures; (2) redesign capability share-token payloads so multi-kilobyte PQC signatures do not overflow share URLs or QR codes; (3) extend `pkg/agent/sdp.go` to negotiate `sha-384` DTLS certificate fingerprints; and (4) track IETF PQ-PAKE standardization for future evolution of in-DTLS RFC 9383 SPAKE2+.
