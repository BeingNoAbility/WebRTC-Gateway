# Agent and Signal Server Configuration Reference

> [!TIP]
> **Most deployments only need 5–6 core settings.** Use the [Interactive Config Generator](./config-generator) to export minimal configs and validate them with `-check`; use this page as a complete flag dictionary when you need a specific option.

WebRTC Gateway uses a unified configuration loader (`pkg/config`):
- **Precedence**: CLI flags > `*_FILE` secret files > Same-name environment variables > Explicit config file;
- **No CWD Auto-Loading**: Config files are loaded only when `-config <path>` or `CONFIG_FILE` is explicitly specified, with strict `KnownFields(true)` validation rejecting typos or unknown keys;
- **Secret Files First**: Supports `SIGNAL_SECRET_FILE`, `ACCESS_SECRET_FILE`, and `TURN_PASS_FILE` (compatible with Docker Secrets, Kubernetes Secrets, and systemd `LoadCredential`); passing secrets via CLI flags emits a process-list visibility warning;
- **Read-Only Pre-Flight Check**: Both binaries support `-check` to validate all flags, origin policies, target/static paths, and TLS certificates without binding listen ports or creating files on disk.

See tiered templates in [`configs/agent.example.yaml`](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/configs/agent.example.yaml) and [`configs/server.example.yaml`](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/configs/server.example.yaml), and operational recipes in [Agent Use Cases](./agent-use-cases) and [Server Use Cases](./server-use-cases).

---

## 1. Agent Flags and Environment Variables (`cmd/agent`)

### 1.1 Core Settings (Usually All You Need)

| CLI Flag | Env / Secret File | YAML Key | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `-config` | `CONFIG_FILE` | — | empty | Explicit YAML/JSON config path |
| `-id` | `NODE_ID` | `node_id` | `homeserver` | DNS-safe node ID (automatically normalized to lowercase; `sbx-` prefix forbidden) |
| `-signal` | `SIGNAL_URL` | `signal_url` | `ws://127.0.0.1:8888/ws` | Signaling server base URL (`wss://` required on non-loopback when carrying secret) |
| `-signal-secret` | `SIGNAL_SECRET` / `SIGNAL_SECRET_FILE` | `signal_secret` | empty | Cluster or per-node admission secret (HTTP Upgrade Bearer, minimum 16 bytes enforced Fail-Closed whenever non-empty to match server validation; rejected over non-loopback plaintext `ws://` by default; `*_FILE` strips trailing CR/LF only and fails closed on leading/trailing spaces, tabs, or control characters) |
| `-access-secret` | `ACCESS_SECRET` / `ACCESS_SECRET_FILE` | `access_secret` | empty | Visitor in-DTLS RFC 9383 SPAKE2+ password (required unless `-allow-public`; mutually exclusive with `-allow-public`; `*_FILE` strips trailing CR/LF only and fails closed on leading/trailing spaces, tabs, or control characters) |
| `-target` | `TARGET_URL` | `target_url` | empty | Local HTTP/HTTPS target URL (mutually exclusive with `-dir`/`-file`, and rejects explicitly configured static-only flags `-hide-dotfiles` / `-follow-symlinks` / `-file-inline-active`; when a subpath such as `http://127.0.0.1:3000/grafana` is specified, requests without that prefix are automatically prefixed and all paths plus WebDAV `Destination` headers stay strictly confined inside that subpath) |
| `-dir` / `-file` | `DIR_PATH` / `FILE_PATH` | `dir_path` / `file_path` | empty | Read-only static directory or single file (`os.Root` adapter, mutually exclusive with `-target`) |
| `-insecure-target` | `INSECURE_TARGET` | `insecure_target` | `false` | Skip TLS verification for self-signed local HTTPS targets (e.g. TrueNAS, Proxmox, router panels; valid only with `https://` `-target`, rejected Fail-Closed on plaintext `http://` `-target` or `-dir`/`-file`) |
| `-identity-key` | `IDENTITY_KEY` | `identity_key` | user config dir | Persistent Ed25519 private key PEM path (atomically created with `0600`) |
| `-check` | — | — | `false` | Validate config, secret hygiene, target/static paths, and `-metrics-addr` / `-portal-url` syntax read-only, print summary, and exit without binding OS ports or creating files |

### 1.2 Advanced, Sharing, and Operations Flags (Defaults Recommended)

| CLI Flag | Env / Secret File | YAML Key | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `-allow-public` | `ALLOW_PUBLIC` | `allow_public` | `false` | Explicitly allow passwordless visitors (Ed25519 and DTLS cert verification still mandatory; cannot combine with `-access-secret`) |
| `-allow-insecure-signal` | `ALLOW_INSECURE_SIGNAL` | `allow_insecure_signal` | `false` | Explicitly allow sending `SIGNAL_SECRET` over non-loopback `ws://` (dev only) |
| `-force-rekey` | `FORCE_REKEY` | `force_rekey` | `false` | Force-rotate bound Ed25519 key on signaling server (requires valid secret and server policy) |
| `-state-file` | `STATE_FILE` | `state_file` | `<identity-key>.state.json` (empty if ephemeral) | Persistent capability and revocation state JSON path (cross-process locked + `0600` atomic union merge across restarts) |
| `-ephemeral-identity` | `EPHEMERAL_IDENTITY` | `ephemeral_identity` | `false` | In-memory ephemeral identity key (breaks pinned links across restarts; cannot combine with `-identity-key` or `-mint-link`) |
| `-hide-dotfiles` | `HIDE_DOTFILES` | `hide_dotfiles` | `true` | Hide dotfiles and dot-prefixed directories |
| `-follow-symlinks` | `FOLLOW_SYMLINKS` | `follow_symlinks` | `false` | Opt-in bounded symlink traversal strictly confined to root and active capability `path_prefix` (default Fail-Closed `O_NOFOLLOW` rejects all symlinks) |
| `-file-inline-active` | `FILE_INLINE_ACTIVE` | `file_inline_active` | `false` | Permit inline scripts in served static files (disables default all-file `CSP: sandbox`) |
| `-upstream-host` | `UPSTREAM_HOST` | `upstream_host` | empty | Override upstream virtual-host `Host` header (RFC 9110 `host[:port]`, valid with `-target` only; also applies to `Origin`, `Referer`, `Location`, WebDAV `Destination`, and `ProxyCookieJar`) |
| `-proxy` | `PROXY_URL` | `proxy_url` | empty | Outbound proxy (`http`, `https`, `socks5`, or `socks5h` only; valid with `-target` only; fails closed on invalid URL or unsupported scheme) |
| `-sni` | `SNI` | `sni` | empty | TLS SNI hostname override for HTTPS targets (hostname only without `:port`; valid only with `https://` `-target`, rejected Fail-Closed on plaintext `http://` `-target` or `-dir`/`-file`) |
| `-ice-mdns` | `ICE_MDNS` | `ice_mdns` | `true` | Obfuscate LAN/Docker/VPN host ICE candidates via mDNS and Fail-Closed outbound scrubbing |
| `-stun-servers` | `STUN_SERVERS` | `stun_servers` | `stun:stun.cloudflare.com:3478,stun:stun.l.google.com:19302` | Custom comma-separated RFC 7064 `stun:`/`stuns:` URIs (rejects `//` and invalid ports; set `none`/`off` to disable) |
| `-turn-url` / `-turn-user` / `-turn-pass` | `TURN_URL` / `TURN_USER` / `TURN_PASS(_FILE)` | `turn_*` | empty | User-run TURN relay configuration (strict RFC 7065 `turn:`/`turns:` syntax rejecting `//` and invalid `transport`; setting `-turn-url` requires both `-turn-user` and `-turn-pass`, and `TURN_PASS(_FILE)` likewise fails closed on leading/trailing spaces, tabs, or control characters) |
| `-cross-origin-isolated` | `CROSS_ORIGIN_ISOLATED` | `cross_origin_isolated` | `false` | Advertise that the proxied app requires Cross-Origin Isolation (Portal switches to `/?coi=1` with `COOP` + `COEP: require-corp` before the auth prompt for `SharedArrayBuffer` / threaded WASM apps) |
| `-max-streams` | `MAX_STREAMS` | `max_streams` | `512` | Global concurrent P2PMux V8 stream ceiling |
| `-metrics-addr` | `METRICS_ADDR` | `metrics_addr` | empty | Prometheus `/metrics` and `/healthz` listen address |
| `-portal-url` | `PORTAL_URL` | `portal_url` | empty | Portal base origin (`http://`/`https://` origin only; rejects userinfo, paths, or invalid schemes; used for printing pinned and share links) |
| `-mint-link` | — | — | empty | Mint an offline Ed25519 capability share link (read-write by default; `1s` to `365d`, e.g. `2h`, `7d`; Portal's in-browser share dialog defaults read-only to checked) and exit; strictly mutually exclusive with `-check`, `-health`, and `-revoke-cap` |
| `-mint-path` / `-mint-readonly` / `-mint-max-conns` | — | — | empty / `false` / `0` | Canonical path prefix (rejects `.`/`..`/`//`/backslashes/control chars), explicit read-only toggle, and concurrency limits for `-mint-link` (rejected Fail-Closed when passed without `-mint-link`) |
| `-revoke-cap` | — | — | empty | Revoke a capability token by JTI in the persistent state file and exit (cross-process lock safe; never creates an Ed25519 key file; if the state file did not previously exist or the JTI was unknown, still writes an offline revocation tombstone and prints a diagnostic warning to `stderr` prompting verification of `-id`/`-identity-key`/`-state-file`; cannot combine with `-ephemeral-identity`, `-check`, `-health`, or `-mint-link`) |
| `-version` / `-v` | — | — | `false` | Print version and exit |
| `-health` / `-health-url` | — / `HEALTH_URL` | — | `false` / empty | Run container health probe validating JSON `{"status":"ok"}` and exit (strictly mutually exclusive with `-check`, `-mint-link`, and `-revoke-cap`; passing `-health-url` without `-health` fails closed) |

---

## 2. Signal Server Flags and Environment Variables (`cmd/signal`)

### 2.1 Core Settings (Usually All You Need)

| CLI Flag | Env / Secret File | YAML Key | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `-config` | `CONFIG_FILE` | — | empty | Explicit YAML/JSON config path |
| `-addr` | `ADDR` | `addr` | `127.0.0.1:8888` | Listen address (non-loopback requires explicit origins; cannot combine with `-dev`) |
| `-portal-origin` | `PORTAL_ORIGIN` | `portal_origin` | empty | Explicit startup Portal origin including scheme and optional port (e.g. `https://portal.example.com`) |
| `-sandbox-origin` | `SANDBOX_ORIGIN` | `sandbox_origin` | empty | Explicit startup Sandbox origin: Tier 1 cross-site wildcard (`https://*.sandbox.example.net`) or Tier 2 restricted fixed host (`https://app.example.net`) |
| `-signal-secret` | `SIGNAL_SECRET` / `SIGNAL_SECRET_FILE` | `signal_secret` | empty | Default Agent registration secret (minimum 16 bytes; `*_FILE` strips trailing CR/LF only and fails closed on leading/trailing spaces or tabs; required unless `-node-secrets-file` or `-allow-anonymous-agents`) |
| `-allow-same-site-sandbox` | `ALLOW_SAME_SITE_SANDBOX` | `allow_same_site_sandbox` | `false` | Explicitly allow Tier 2 single-root same-site wildcard sandbox (adds `Origin-Agent-Cluster: ?1` and Tier 2 warning banner; valid only when `-portal-origin` and wildcard `-sandbox-origin` share eTLD+1 — rejected Fail-Closed in `-dev`, Tier 1 cross-site wildcard, or Tier 2 fixed sandbox modes) |
| `-bound-keys-file` | `BOUND_KEYS_FILE` | `bound_keys_file` | empty | JSON file persisting per-node Ed25519 public key bindings via `pkg/state` (`LatestFileWriter` / `WriteAtomic`) across restarts |
| `-tls-cert` / `-tls-key` | `TLS_CERT` / `TLS_KEY` | `tls_cert` / `tls_key` | empty | TLS cert/key PEM paths (`-check`, startup, and hot-reload validate validity dates and configured origin SANs; hot-reloaded on a ~30 s check window while keeping the previous active cert on invalid rotation; leave empty behind Nginx/Caddy) |
| `-dev` | `DEV_MODE` | `dev` | `false` | Explicitly enable local loopback dev mode (`localhost` + `*.localhost`; loopback `-addr` only, address-family scoped; equivalent to default LocalDev on loopback binds without origins, and serves as a Fail-Closed assertion against accidental non-loopback or explicit-origin configs) |
| `-check` | — | — | `false` | Validate config, origin policy, static `-addr` vs `-metrics-addr` port collisions, external `-static` bundle completeness, and TLS validity/SANs, print resolved summary, and exit without binding OS ports or probing external processes |

### 2.2 Advanced, Reverse-Proxy, and Security Flags (Defaults Recommended)

| CLI Flag | Env / Secret File | YAML Key | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `-trusted-proxies` | `TRUSTED_PROXIES` | `trusted_proxies` | `127.0.0.0/8,::1/128` | Trusted reverse proxy CIDRs for right-to-left XFF peeling (zero implicit `X-Real-IP`; add Docker bridge CIDR when fronted by a host proxy) |
| `-client-ip-header` | `CLIENT_IP_HEADER` | `client_ip_header` | empty | Optional single-value client IP header (accepts `IP` or `IP:port`, e.g. `CF-Connecting-IP`, `Fastly-Client-IP`, `CloudFront-Viewer-Address`, `X-Real-IP`) |
| `-node-secrets-file` | `NODE_SECRETS_FILE` | `node_secrets_file` | empty | Per-node secret map file (YAML/JSON `node_id: secret`, minimum 16 bytes each; overrides global secret with no fallback) |
| `-allow-force-rekey` | `ALLOW_FORCE_REKEY` | `allow_force_rekey` | auto (`true` only when `-node-secrets-file` is set without shared `SIGNAL_SECRET`; `false` otherwise) | Allow authenticated Agents to rotate bound Ed25519 keys via `force_rekey` |
| `-allow-anonymous-agents` | `ALLOW_ANONYMOUS_AGENTS` | `allow_anonymous_agents` | `false` | Explicitly allow anonymous Agent registration (local/isolated testing only; mutually exclusive with `SIGNAL_SECRET` and `-node-secrets-file`, rejected Fail-Closed if combined; logs a startup `WARNING` on non-loopback binds) |
| `-allow-all-origins` | `ALLOW_ALL_ORIGINS` | `allow_all_origins` | `false` | Permit all WebSocket Origins (dev/testing only; security boundary: disables Cross-Site WebSocket Hijacking (CSWSH) Origin validation on signaling WebSockets so any third-party origin may connect; logs a prominent `WARNING` on non-loopback binds and MUST NOT be enabled in production) |
| `-tls-auto` | `TLS_AUTO` | `tls_auto` | `false` | Self-signed cert limited to loopback and configured domains (no LAN IP leak; mutually exclusive with `-tls-cert`/`-tls-key`) |
| `-max-ip-conns` / `-max-ip-msgs` | `MAX_IP_CONNS` / `MAX_IP_MSGS` | `max_ip_conns` / `max_ip_msgs` | `64` / `120` | Per-IP (IPv6 aggregated by `/64`) concurrent WS limit and visitor `/ws/client` 10 s message budget (authenticated `/ws/agent` uses a dedicated `2000/10s` per-session limiter) |
| `-static` | `STATIC_DIR` | `static_dir` | empty | External web directory overriding build-time embedded `web.DistFS` (when set explicitly, all 8 required bundle assets including `worker_esm_patch.<hash>.js` are verified Fail-Closed during both `-check` and startup) |
| `-metrics-addr` | `METRICS_ADDR` | `metrics_addr` | empty | Prometheus `/metrics` and `/healthz` listen address (must not collide with `-addr`) |
| `-version` / `-v` | — | — | `false` | Print version and exit |
| `-health` / `-health-url` | — / `HEALTH_URL` | — | `false` / empty | Probe `/healthz`, validate JSON `{"status":"ok"}`, and exit (passing `-health-url` without `-health` fails closed) |
