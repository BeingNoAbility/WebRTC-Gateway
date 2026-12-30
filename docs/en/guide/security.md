# Security and Cryptographic Boundaries

> Audience: users checking "what can the signaling server see?" as well as security auditors and contributors verifying cryptographic and isolation boundaries.

---

## Security at a Glance: Who Can See What?

| Actor / Scenario | What They Can See | What They Cannot See or Do | Best Practice |
| :--- | :--- | :--- | :--- |
| **Public Signaling Server (`signal`)** | Online node status, visitor IPs, handshake metadata; delivers the static browser UI and scripts (trusted for frontend delivery) | **Cannot** read or relay app HTML, files, or cookies; **cannot** read or offline brute-force your access password | Harden the VPS, enforce HTTPS, and persist `-bound-keys-file` |
| **Self-Hosted TURN Relay (strict NAT only)** | Outer UDP/TCP addresses, packet timing, and ciphertext volume | **Cannot** read plaintext payloads (forwards end-to-end DTLS ciphertext only) | Run your own `coturn` rather than untrusted third-party TURN |
| **Temporary Share-Link Guest** | Only the allowed path prefix, TTL, and read-only scope | Cannot escape path bounds, read your owner password, or share cookies with other guests | Use short TTLs, narrow paths, read-only mode, and revoke promptly |
| **Proxied Intranet App** | Pages and cookies inside its own sandbox origin | Cannot access Portal controls or steal another node's cookies (full cross-site isolation in Tier 1) | Use Tier 1 dual-root wildcard isolation for multi-app or guest setups |

---

## 1. Structured SDP, Transport Encryption, and Ed25519 Node Identity

WebRTC DataChannels are encrypted with DTLS 1.2 (SCTP over DTLS, RFC 8261 / RFC 8831), and the signaling server never relays application traffic. To eliminate SDP parser differentials, delimiter injection, and active signaling MITM by construction, the stack combines structured `SessionDescriptor` exchange, persistent **Ed25519 Agent identity keys**, and live remote DTLS certificate verification:

```mermaid
flowchart LR
    Agent["Agent (Persistent Ed25519 Key)"] -->|"Sign length-prefixed structured Offer/Answer transcript"| Signal["Signaling Server (Zero Data Relay / Frontend Asset TCB)"]
    Signal -->|"Forward structured Answer + pk + sig"| Portal["Browser Portal"]
    Portal -->|"Verify sig + pk=/TOFU + synthesize 16-line SDP + check live DTLS cert"| Decision{"All checks pass?"}
    Decision -->|"Yes"| DTLS["Run SPAKE2+ / capability auth on DTLS p2pctrl"]
    Decision -->|"No"| Block["Hard red-screen block and abort PeerConnection"]
```

- **Honest Trust Boundary (Frontend Asset TCB & Zero Data Relay)**: The signaling server never relays application plaintext or data-plane traffic and cannot read or offline brute-force in-DTLS visitor passwords. Because `signal` serves the Portal, Service Worker, and `patch.js` static assets in a zero-client architecture, the signaling host and its reverse proxy sit inside the **frontend static-asset TCB**. Portal CSP strictly locks `connect-src 'self'`, forbids runtime `?signal=` overrides, and serves startup pre-rendered content-hashed bundles with SHA-256 `ETag`s.
- **Zero Raw Peer SDP Over Signaling**: Signaling transmits only strictly validated `SessionDescriptor` objects (`fp`, `ice_ufrag`, `ice_pwd`, `setup`, `mid`, `sctp_port`, `max_msg_size`, `sdp_ver`), and both peers deterministically synthesize minimal 16-line RFC 8841 DataChannel-only SDPs.
- **Unconditional Pure Ed25519 Signing and Live DTLS Cert Binding**: Even under `-allow-public`, every Answer signs a length-prefixed transcript (`p2pgw-v7:answer-v2:`); Agent always verifies Pion's `GetRemoteCertificate()`, and browsers supporting `RTCDtlsTransport.getRemoteCertificates()` (Chromium / Firefox) verify the live negotiated certificate digest directly (WebKit/Safari engines without this API rely on the browser DTLS stack matching the signed SDP fingerprint line).
- **Key Pinning and Fail-Closed SSH-Style TOFU**:
  - Links carrying `#node?pk=<22-char-sha256>` enforce non-bypassable pinning, and a mismatched `?pk=` cannot silently override an already-trusted `IndexedDB` TOFU entry;
  - Bare `#node` visits commit TOFU only after Ed25519 verification and channel authentication succeed; `IndexedDB` I/O failures fail closed, and key mismatches trigger a hard red-screen block before password entry.
- **Post-Quantum Transport Posture and Roadmap**: Built-in signaling HTTPS/WSS and upstream proxy TLS clients use Go 1.26 stdlib defaults, automatically enabling TLS 1.3 hybrid ML-KEM key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) against Harvest-Now-Decrypt-Later (HNDL) capture; WebRTC DataChannels currently use DTLS 1.2 and will upgrade smoothly to DTLS 1.3 + hybrid `X25519MLKEM768` once upstream `pion/webrtc/v5` (`pion/dtls/v4`) reaches GA. Ed25519 signatures protect online anti-MITM verification and capability tokens (never decrypting archived traffic), while SPAKE2+ runs strictly inside DTLS ciphertext; see the [Roadmap](../TODO) for long-term algorithm-agility plans.

---

## 2. Control Plane and In-DTLS RFC 9383 SPAKE2+ Authentication

### 1. Control Plane: Cluster Admission (`SIGNAL_SECRET` / `-node-secrets-file`)

- **Strict WebSocket Upgrade Checks**: Go Signal validates Origin and Upgrade headers first (rejecting empty, duplicate, external, or sandbox `Origin` values and body-bearing upgrades under static deadlines) before checking `Authorization: Bearer <secret>` and per-IP rate limits.
- **Minimum Entropy and Per-Node Isolation**: Both cluster-wide `SIGNAL_SECRET` and per-node `-node-secrets-file` enforce a **16-byte** minimum; per-node secrets never fall back to the global secret, and lockouts stripe by `(IP, nodeID)` so one misconfigured node cannot lock out siblings. Startup fails closed without a secret unless `-allow-anonymous-agents` is set.
- **Node Ownership Binding and Key Rotation**: First registration binds ownership via `p2pgw-v7:register-v2:` Ed25519 challenge-response persisted atomically to `-bound-keys-file` via `pkg/state` (`LatestFileWriter` / `WriteAtomic`). Under shared `SIGNAL_SECRET`, `-allow-force-rekey` defaults to `false` (defaulting to `true` only with isolated per-node secrets and no shared secret); rotation requires both server policy and Agent `-force-rekey`.

### 2. Data Plane: In-DTLS `p2pctrl` RFC 9383 SPAKE2+

- **Zero Offline Brute-Force Oracle**: Visitor passwords (`ACCESS_SECRET`, mutually exclusive with `-allow-public`) bound to `agent_pk` and `node_id` derive SPAKE2+ verifiers (`w0`, `L = w1·G`) via `PBKDF2-HMAC-SHA256` (300,000 iterations) + `HKDF-SHA256`, completing **RFC 9383 SPAKE2+ (P-256)** mutual zero-knowledge authentication inside DTLS `p2pctrl` while blocking downgrades and pre-auth data-lane frames.
- **Pre-PC Password Prompt and Short-Lived Signaling**: Portal prompts for the password before opening `RTCPeerConnection` (avoiding typing races against the 10-second `UnauthSessionTimeout`); each connection permits strictly one auth attempt, and signaling WS closes immediately upon auth success.
- **IPv6 `/64` Lockout-Preserving and Fail-Closed Rate Limiting**: `VisitorAuthLimiter` unmaps IPv4-mapped IPv6 before aggregating IPv6 to `/64`, enforcing per-IP handshake concurrency (`4`), per-IP attempt serialization, a per-IP **10-failure** threshold triggering non-evictable **5-minute** lockouts (returning `RATE_LIMITED` with remaining retry seconds at Offer time), saturated Fail-Closed rejection, and a global 60 failures/minute cap.
- **Silent Reconnect and Live-Tab Cookie Resume**: On disconnect, Portal silently re-authenticates using the tab's RAM-only `(w0, w1)` without reloading `appFrame`; for `owner` and `public` sessions, live tabs in the same browser share and resume the Agent's in-memory `ProxyCookieJar` across same-tab reloads and new tabs via a Portal-origin in-memory handoff and a tab-scoped `sessionStorage` opaque `cookie_resume_token` bound to `(nodeId, verifiedPkHash, role)` (never persisted to `localStorage`, never shared across capability links, and passwords are never persisted). Closing all tabs for the node or restarting the Agent clears the in-memory CookieJar (hybrid `localStorage` + `HttpOnly` apps may require re-login).

---

## 3. Ed25519 Scoped Capability Tokens and Persisted Revocation

Temporary sharing uses structured Capability Tokens signed by the Agent's Ed25519 private key:

```json
{
  "v": 7,
  "jti": "unique-token-id",
  "node": "homeserver",
  "exp": 1795752000,
  "path_prefix": "/public",
  "readonly": true,
  "max_conns": 4
}
```

- **Online/Offline Minting and Live Revocation**: Owners mint, list, and revoke share links directly in Portal (or offline via `./agent -mint-link` / `-revoke-cap`). `-state-file` uses `pkg/state` (`WithFileLock` cross-process locking + `WriteAtomic` monotonic union merge); while capability sessions are active, the Agent polls file metadata every **1 second** and drops revoked connections immediately. Portal strips `cap=` from `location.hash` via `history.replaceState`.
- **Dual-Layer Path Confinement and Isolated Guest Jars**: `DestinationPolicy.Resolve` checks both canonical decoded paths and literal-`/` wire segments (and enforces `TargetSubpath` + `path_prefix` on WebDAV `Destination` headers across all roles), enforces `readonly` (stripping `X-HTTP-Method-Override`) and expiry, and isolates every capability guest in its own `ProxyCookieJar` (`cap:<jti>:<rand>`).
- **Operational Guidance**: Share links are bearer capabilities — use short TTLs, minimal path prefixes, read-only mode when possible, and revoke links once finished.

---

## 4. 2-Tier Sandbox Isolation, W3C Fetch Anti-CSRF Gate, and Split-Pool Cookie Protection

- **Explicit Startup Origins and 2-Tier Sandbox**: Non-loopback deployments MUST declare `-portal-origin` and `-sandbox-origin`:
  - **Tier 1 Cross-Site Wildcard (Recommended)**: Distinct eTLD+1 roots with per-node/per-guest `sbx-*` origins for full cross-site isolation;
  - **Tier 2 Restricted Isolation**: Fixed single cross-site host or `-allow-same-site-sandbox` same-site wildcard (`Origin-Agent-Cluster: ?1`), both showing a session-dismissible warning banner in Portal and a persistent drawer indicator.
- **Zero-Temporal-Overlap Bootstrap and Managed Response Headers**:
  - Ephemeral `bridge.html` mounts only before `appFrame` and is removed immediately upon `P2P_BRIDGE_READY`; `sw.js` and `boot.js` enforce strict destination/client checks; HTML responses inject only external `<script src="/__p2p_gw__/boot.js">` + `patch.js` with least-privilege CSP rewriting (never widening `script-src 'none'` / `default-src 'none'` to `'self'`, permitting ONLY the two exact gateway script URLs or a per-response random `nonce`), while appending an intersecting `object-src blob: data:` policy on navigation and HTML responses (never relaxing upstream `object-src 'none'`) to block `<object>`/`<embed>` SW-bypass leaks at zero bytes;
  - Agent and SW strip upstream `Strict-Transport-Security`, `X-Frame-Options`, `Content-Security-Policy-Report-Only`, `Report-To`, `NEL`, `Clear-Site-Data`, `Alt-Svc`, `Service-Worker-Allowed`, and `Origin-Agent-Cluster`, defaulting missing `Referrer-Policy` to `same-origin`; `appFrame` enforces `sandbox` to block `top.location` hijacks and sets `appFrame.inert = true` whenever any Portal modal is open to prevent focus hijacking.
- **W3C Fetch Anti-CSRF Gate and Controlled Subcontexts**:
  - Enforces one-time 128-bit `enterNonce`, **unconditionally blocks all `destination === 'document'` escapes**, and rejects unbound subresources and cross-site POSTs;
  - Authorizes legitimate reloads and same-origin form POSTs via `replacesClientId`, `P2P_EXPECT_NAV`, or `SW_EXPECT_CHILD_NAV` backed by browser-enforced same-origin proof (`Origin`, `Sec-Fetch-Site: same-origin`, or validated same-origin non-gateway `referrer`);
  - Binds inherited `blob:` Workers and `about:srcdoc` frames strictly as `isRoot = false` after unambiguous attribution; routes same-origin `<a download>` through single-use 128-bit tokens on `/__p2p_gw__/download`; isolates per-tab `clientToTab` quotas so child iframes cannot evict `rootClientId`.
- **Dual-Table RFC 6265bis `ProxyCookieJar` and In-Memory `CookieMirror`**:
  - Browser `document.cookie` and `window.cookieStore` run purely in memory without touching real browser cookies;
  - Agent's `ProxyCookieJar` maintains **separate `httpOnly` and `visible` pools with independent quotas** (256 cookies / 64 KiB for `httpOnly`, 256 cookies / 64 KiB for server-authored `visible`, and 128 cookies / 16 KiB for client JS writes; eviction runs deterministically by LRU and creation sequence strictly within each isolated pool with eviction deltas synced to the browser, so visible cookie floods never evict `HttpOnly` entries) and validates `Set-Cookie Domain` strictly against the virtual target origin (`-target` or `-upstream-host`, never the browser sandbox host), syncing `HttpOnly` presence to sandbox JS only via **value-less (`value == ""`) guard deltas** (Response TLV `opFlags` bit 6 `0x40`) so JS writes are ignored per RFC 6265bis §5.7 without exposing secret values; both sides enforce the 4096 B single-cookie cap, `credentials: 'omit'`, PSL, `SameSite`, and 400-day `MaxAge`.

---

## 5. Single-Target Proxy Boundary, Fail-Closed mDNS, Client IP Propagation, and `O_NOFOLLOW` Static Sandbox

- **Strict Single-Target Confinement, Decompression Bomb Guard, and WS Enforcement**: Each Agent proxies strictly to one exact `-target` origin and optional subpath, decoupling canonical and wire paths to reject open redirects, control characters, backslashes, and `..;` traversal; WebDAV `Destination` headers are strictly origin-checked across all targets including root targets without subpaths (allowing only single-slash relative paths, `TargetOrigin()`, `EffectiveOrigin()`, or verified same-origin `virtualOrigin`, rejecting all others Fail-Closed with HTTP 403) and confined to `TargetSubpath` and capability `path_prefix`; streaming decompression on both ends enforces a decompression-bomb guard at **>= 16 MiB decompressed output AND > 1024× expansion ratio** (not a 16 MiB file-size cap; normal multi-GB streaming downloads pass unrestricted); WS dialing disables 302 redirects and enforces the server-side `64` per-session WS cap plus strict single exact-match `Sec-WebSocket-Protocol` validation.
- **Fail-Closed mDNS Scrubbing and Right-to-Left XFF Peeling**: Default `-ice-mdns=true` drops all non-`.local` outbound `typ host` candidates and zeros `raddr`/`rport` per RFC 8828 §5.2 so LAN IPs never leak; Go Signal canonicalizes paths once and peels `X-Forwarded-For` right-to-left against `-trusted-proxies`.
- **Default Fail-Closed `O_NOFOLLOW` Static Adapter**: `-dir` and `-file` use stepwise Go `os.Root.OpenRoot` with `O_RDONLY|O_NONBLOCK|O_NOFOLLOW`, rejecting all symlinks, dotfiles, and FIFO blocks by default and applying `Content-Security-Policy: sandbox` to every served static file.
