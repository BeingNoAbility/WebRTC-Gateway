# Troubleshooting and FAQ

> Audience: users and operators looking up causes by symptom when connections fail, authentication is rejected, or pages misbehave.

See [Production Deployment](./deployment) for DNS/proxy setup, [Agent & Server Configuration](./agent-configuration) for all flags, and [Security & Cryptography](./security) for trust boundaries.

---

## 1. Common Troubleshooting

### 1. Stuck on "Connecting" or ICE Connection Failed

- **Cause**: Both visitor and intranet Agent sit behind Symmetric NATs where STUN direct hole-punching cannot succeed.
- **Fix**: Configure a self-hosted TURN server (TURN forwards end-to-end DTLS ciphertext only):

```bash
SIGNAL_SECRET=replace-with-cluster-secret \
ACCESS_SECRET=replace-with-visitor-secret \
TURN_PASS=replace-with-turn-secret \
./bin/agent \
  -id myhome \
  -signal wss://portal.example.com/ws \
  -target http://127.0.0.1:8080 \
  -turn-url turn:turn.example.com:3478?transport=udp \
  -turn-user turn_user
```

Visitors can also enter an RFC 7065 TURN URI in the SmartPill Settings modal (use `turn:host:port`, never `turn://host:port`):

- **TURN credential completeness and post-reload re-entry**: Providing a TURN URI requires both a non-empty username and non-whitespace password (incomplete or orphaned credentials are rejected Fail-Closed before saving). To avoid persisting secrets to disk, the TURN password stays in tab memory only and is never written to `localStorage`; if **Force TURN Relay Only** is enabled, re-enter the TURN password in ICE Settings after a full page reload (otherwise Portal fails fast with a missing-credential hint instead of waiting for the handshake timeout);
- **Force TURN Relay Only with default `-ice-mdns=true`**: Inside isolated containers or VPCs without multicast/mDNS resolution, an Agent running with default `-ice-mdns=true` drops raw private-IP `host` candidates Fail-Closed. If only the browser enables **Force TURN Relay Only** while the Agent has no TURN server configured, the TURN server cannot install an RFC 5766 `CreatePermission` for the unknown peer IP and Portal's handshake timeout diagnostic explicitly reports receiving `0` remote candidates. Configure `-turn-url` / `-turn-user` / `TURN_PASS` on the Agent as well (recommended, preserving `-ice-mdns=true` IP privacy), or pass `-ice-mdns=false` only on fully trusted private networks.

### 2. Signal or Agent Exits Immediately at Startup (Fail-Closed)

| Error Message | Cause | Fix |
| :--- | :--- | :--- |
| `SIGNAL_SECRET (or node_secrets_file) is required unless -allow-anonymous-agents is explicitly enabled` / `must be at least 16 bytes` | Missing or too-short cluster/node admission secret on Signal | Set at least 16 bytes via `SIGNAL_SECRET`, `SIGNAL_SECRET_FILE`, or `-node-secrets-file`, or pass `-allow-anonymous-agents` for local dev |
| `must not have leading or trailing whitespace` / `contains forbidden control characters` | `SIGNAL_SECRET` or `-node-secrets-file` secret contains leading/trailing whitespace or control characters | Check the secret file or env var (`*_FILE` strips only trailing `\r\n`) and remove stray spaces or invisible control characters |
| `non-loopback bind requires explicit -portal-origin and -sandbox-origin` / `must be configured together` | Signal bound to a non-loopback `-addr` without explicit origins, or configured only one of `-portal-origin` / `-sandbox-origin` | Configure both `-portal-origin` and `-sandbox-origin` (add `-allow-same-site-sandbox` for Tier 2 single-root setups); for local dev bind a loopback `-addr` (defaults to `*.localhost`, or pass `-dev` explicitly) |
| `ACCESS_SECRET is required` | Missing visitor secret on Agent | Set `ACCESS_SECRET` / `ACCESS_SECRET_FILE`, or pass `-allow-public` explicitly |
| `specify exactly ONE of -target, -dir, or -file` | Zero or multiple backend modes set | Specify exactly one of `-target`, `-dir`, or `-file` |
| `unknown field ...` | Typo or invalid YAML key in config file | Check keys against `configs/*.example.yaml` (`KnownFields(true)` is enforced) |

### 3. Red-Screen Blocker: "Agent Identity Public Key Changed"

- **Cause**: The remote Agent's Ed25519 public key differs from the pinned `?pk=` hash or previously recorded `IndexedDB` TOFU fingerprint.
- **Fix**:
  - If you did **not** rotate the Agent key, **stop immediately** and investigate signaling or network tampering;
  - If you intentionally rotated `-identity-key` (or restarted with `-ephemeral-identity`): for bare `#node` URLs, use the explicit TOFU reset button in the modal; for pinned `?pk=` share links, mint a fresh link from the Agent (pinned links never offer a UI bypass);
  - If Signal rejects the rotated Agent key, pass `-force-rekey` on the Agent (note: `-allow-force-rekey` defaults to `false` whenever a shared `SIGNAL_SECRET` is configured—defaulting to `true` only when `-node-secrets-file` is used without `SIGNAL_SECRET`—otherwise pass `-allow-force-rekey=true` on Signal).

### 4. Browser WebSocket Handshake Returns `403 Forbidden` or `421 Misdirected Request`

- **`421 Misdirected Request`**: The `Host` header does not match `PORTAL_ORIGIN`, `SANDBOX_ORIGIN`, or loopback `localhost` / `*.localhost` under `-dev`. Ensure your reverse proxy preserves the original `Host` header.
- **`403 Forbidden` (behind a reverse proxy)**: The browser's `Origin` header does not exactly match the configured startup `-portal-origin` (scheme, host, and port). Verify external scheme/port matches `-portal-origin`, and add your reverse proxy CIDR to `-trusted-proxies` for accurate per-IP rate limiting.
- **`403 Forbidden` (direct sandbox URL visit)**: Direct visits or cross-site probes to the sandbox origin are rejected by the SW W3C Fetch anti-CSRF gate; always enter through the Portal URL (e.g. `https://portal.example.com/#node`).

### 5. Agent Inside Docker Cannot Reach Host `127.0.0.1:8080`

- **Linux hosts**: Use `network_mode: "host"` to reach loopback services directly;
- **macOS / Windows Docker Desktop**: Use bridge networking with `extra_hosts: ["host.docker.internal:host-gateway"]` and point `TARGET_URL` to `http://host.docker.internal:8080`.

### 6. `502 Bad Gateway` Proxying Local Self-Signed HTTPS Backends

- The Agent verifies upstream TLS certificates by default; pass `-insecure-target` (`INSECURE_TARGET=true`) for trusted self-signed intranet panels such as Proxmox VE or NAS UIs.

### 7. Applications Requiring Virtual-Host `Host` Headers or Multi-Origin Aggregation

- Each Agent proxies strictly to one exact `-target` origin (zero cross-origin proxying);
- When targeting a local Nginx, Caddy, or Ingress virtual host, pass `-upstream-host` (paired with `-sni` for HTTPS) to override upstream `Host`, `Origin`, `Location`, and `ProxyCookieJar` matching;
- If an application requires multi-subdomain/API aggregation or response-body URL rewriting, place a local reverse proxy (Nginx or Caddy) behind `-target` to consolidate those origins into one single local endpoint; see [Local Reverse-Proxy & Adapter Recipes](./reverse-proxy-recipes.md).

### 8. Tracing Disconnects and Auth Rejections with Lifecycle Logs

Both Signal and Agent emit sanitized connection lifecycle logs (never logging passwords, raw capability tokens, or upstream query strings):

- **Signaling server (`cmd/signal`)**: Logs `[Signal] Agent online ... auth=<true|false>`, `[Signal] Agent rejected ... code=NODE_OWNERSHIP_CONFLICT|REGISTRY_FULL`, and `[Signal] Agent offline ... reason=disconnected|replaced|shutdown uptime=...` (`replaced` means a newer Agent socket for the same `node_id` evicted the prior session);
- **Intranet Agent (`cmd/agent`)**: Logs `[Agent] Visitor connected ... role=owner|capability|public` (with `jti=...` for capabilities), `[Agent] Visitor auth rejected ... code=RATE_LIMITED|AUTH_FAILED|CAP_INVALID|CAP_REVOKED_OR_FULL`, and `[Agent] Visitor disconnected ... duration=...`, helping distinguish network drops, rate limits, and expired/revoked capabilities;
- **Abrupt browser kill (`SIGKILL`) ICE convergence window**: Normal tab closes clean up sessions immediately; if a visitor browser process is hard-killed without sending a close notification, Pion ICE converges under its default liveness window in ~**30 seconds** (5 s disconnected + 25 s failed), after which `webrtc_agent_active_sessions` drops and Agent logs `[Agent] Visitor disconnected`.

---

## 2. Frequently Asked Questions (FAQ)

### Q: Do visitors need to install any software or browser extension?
No. Visitors open the Portal URL or share link in any standard modern browser (Chrome, Edge, Safari, Firefox).

### Q: Does transferring large files consume signaling server bandwidth?
No. Signaling only exchanges small JSON handshake messages; payload data travels directly peer-to-peer between browser and Agent. Bandwidth transits a relay only if both peers sit behind symmetric NATs and you configure a self-hosted TURN server.

### Q: How can I share a read-only subpath temporarily without giving out my main password?
Use the Share modal inside an authenticated Owner session (or `./bin/agent -portal-url https://portal.example.com -mint-link 2h -mint-path /public -mint-readonly`) to mint a `?pk=...&cap=...&path=%2Fpublic` Ed25519 capability link. Owners can revoke active tokens immediately from the Share modal (or offline via `./bin/agent -revoke-cap <jti>`).

### Q: Will switching between Wi-Fi and cellular lose my current SPA route?
Portal's unified silent reconnect automatically builds a fresh `RTCPeerConnection` and silently re-authenticates with the tab's in-memory SPAKE2+ verifier, keeping `appFrame` mounted without reloading or re-prompting for a password.

### Q: Why does `window.open(..., '_blank')` for a download or a full browser refresh prompt for the access secret again? Does reloading lose upstream app login cookies?
To enforce Fail-Closed sandbox containment (`destination === 'document'` is unconditionally blocked on the bare sandbox origin) and keep credentials strictly RAM-only per tab (wiped on `pagehide`), `_blank` popups open a fresh Portal tab and top-level reloads still prompt for the gateway secret. However, as long as the Agent process stays running, reloading the same tab automatically restores the proxied app's `HttpOnly` and visible cookies via an opaque `sessionStorage` `cookie_resume_token` bound to `(nodeId, verifiedPkHash, role)` (clicking Reset Sandbox or restarting the Agent process clears the RAM-only `ProxyCookieJar`). Downloads triggered via same-frame navigation or `<a download>` stream directly inside the active session without opening a new tab or prompting for credentials; in addition, clicking an external HTTP(S) link inside the direct root `appFrame` automatically opens a new tab (`noopener,noreferrer`), whereas cross-origin `302` redirects and cross-origin form submissions remain blocked by Portal's strict `frame-src` CSP as part of single-target confinement.

### Q: Why does a Linux distro `chromium` package time out with `Timed out waiting for sandbox Service Worker bridge to initialize`?
Some distro-packaged Chromium builds (such as Debian `chromium` 156) deny third-party cross-site iframe Service Worker registration by default (logging `The user denied permission to use Service Worker`). Use official Google Chrome, Chrome for Testing, or Microsoft Edge, or allow site data and Service Workers for the sandbox origin in browser settings.

### Q: What if an upstream app needs `SharedArrayBuffer` or multi-threaded WASM and reports `crossOriginIsolated` is disabled?
Normal/owner sessions can click "Enable Isolated Mode" on Portal's COI prompt banner to reload into `/?coi=1`, while **capability share-link guests require the Agent operator to enable it** (`-cross-origin-isolated`, `CROSS_ORIGIN_ISOLATED=true`, or `cross_origin_isolated: true`) and reopen the link. Under COI, Portal and SW inject or normalize `CORP: cross-origin` and `COEP: require-corp` (upgrading missing or `credentialless` COEP headers to `require-corp` for Safari compatibility), so unsupported external third-party subresources remain restricted by browser COEP rules.
