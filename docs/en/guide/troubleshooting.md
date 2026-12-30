# Troubleshooting and FAQ

> Audience: users and operators diagnosing connection timeouts, auth errors, symmetric NATs, or browser issues by symptom.

See [Production Deployment](./deployment) for DNS/proxy planning, [Agent & Server Configuration](./configuration) for all flags, and [Security & Cryptography](./security) for trust boundaries.

---

## 1. Common Troubleshooting

### 1. Stuck on "Connecting" or P2P Connection Timed Out (Symmetric NAT / TURN)

- **Cause**: Both the visitor (e.g. cellular 4G/5G or corporate firewall) and the intranet Agent sit behind strict symmetric NATs where direct STUN hole-punching cannot traverse.
- **Fix**: Run a lightweight self-hosted `coturn` relay on your public VPS (it can live on the same VPS as `signal`). TURN only forwards end-to-end DTLS ciphertext and never sees plaintext traffic.

**Step 1: Start a minimal `coturn` container on your public VPS**

Open `3478/udp`, `3478/tcp`, and the relay UDP range `49152-49300/udp` in your VPS firewall (plus `5349/tcp` if enabling TLS):

```yaml
# docker-compose.turn.yml (replace 198.51.100.10 with your VPS public IP and use a strong password)
services:
  coturn:
    image: coturn/coturn:4.6-alpine
    container_name: webrtc-coturn
    restart: unless-stopped
    network_mode: host
    command:
      - -n
      - --listening-port=3478
      - --min-port=49152
      - --max-port=49300
      - --realm=turn.example.com
      - --external-ip=198.51.100.10
      - --lt-cred-mech
      - --user=turn_user:replace-with-strong-turn-secret
      - --no-cli
      - --no-multicast-peers
      - --denied-peer-ip=127.0.0.0-127.255.255.255
      - --denied-peer-ip=::1
```

**Step 2: Configure the TURN relay on your intranet Agent**

```bash
SIGNAL_SECRET=replace-with-cluster-secret \
ACCESS_SECRET=replace-with-visitor-secret \
TURN_PASS=replace-with-strong-turn-secret \
./agent \
  -id myhome \
  -signal wss://portal.example.com/ws \
  -target http://127.0.0.1:8080 \
  -turn-url turn:turn.example.com:3478?transport=udp \
  -turn-user turn_user
```

Visitors can also enter a TURN URI in the bottom-right status pill → **Network Settings** (use `turn:host:port`, never `turn://host:port`):

- **Re-entering TURN password after reload**: Browser TURN passwords stay in tab RAM only (never written to `localStorage`). If **Force TURN Relay Only** is enabled, re-enter the TURN password in Network Settings after reloading the page.
- **"Force TURN Relay Only" fails to connect**: By default, the Agent hides LAN IPs (`-ice-mdns=true`). If TURN is configured only in the browser and not on the Agent, peers cannot establish a relay permission — **configure the same `-turn-url` / `-turn-user` / `TURN_PASS` on the Agent as well** (keeps LAN IPs private while relaying cleanly).

### 2. Signal or Agent Exits Immediately at Startup (Fail-Closed)

| Error Message | Cause | Fix |
| :--- | :--- | :--- |
| `SIGNAL_SECRET (or node_secrets_file) is required` / `must be at least 16 bytes` | Missing or too-short cluster/node admission secret | Set at least 16 bytes via `SIGNAL_SECRET`, `SIGNAL_SECRET_FILE`, or `-node-secrets-file`, or pass `-allow-anonymous-agents` for local dev |
| `must not have leading or trailing whitespace` / `contains forbidden control characters` | Stray spaces, tabs, or control bytes in `SIGNAL_SECRET`, `ACCESS_SECRET`, or `TURN_PASS` file/env | Rewrite the secret file with `printf '%s'` (`*_FILE` strips only trailing line breaks; interior spaces in passwords remain allowed) |
| `non-loopback bind requires explicit -portal-origin and -sandbox-origin` | Listening on a non-loopback address without explicit origins | Configure both `-portal-origin` and `-sandbox-origin` (add `-allow-same-site-sandbox` for single-root setups); for local dev bind `127.0.0.1` with `-dev` |
| `ACCESS_SECRET is required` | Missing visitor password on Agent | Set `ACCESS_SECRET` / `ACCESS_SECRET_FILE`, or explicitly pass `-allow-public` |
| `specify exactly ONE of -target, -dir, or -file` | Zero or multiple backend modes set | Specify exactly one of `-target`, `-dir`, or `-file` |
| `unknown field ...` | Typo or invalid YAML key in config | Check keys against `configs/*.example.yaml` (or export from the Config Generator) |

### 3. Red-Screen Blocker: "Node Identity Key Changed"

- **Cause**: The Agent's Ed25519 public key differs from the `?pk=` pin in the URL or the fingerprint remembered from your last visit.
- **Fix**:
  - If you did **not** reinstall or rotate the Agent key, **stop immediately** and check your VPS or network for tampering;
  - If you intentionally rotated `-identity-key` (or used `-ephemeral-identity`): for bare `#node` links, click "Reset Trust & Reconnect" on the warning screen; for pinned `?pk=` share links, generate a fresh link (pinned links never offer a UI bypass);
  - If Signal rejects the new key (`NODE_OWNERSHIP_CONFLICT`), pass `-force-rekey` on the Agent (when using shared `SIGNAL_SECRET`, also enable `-allow-force-rekey=true` on Signal).

### 4. Browser or Agent Gets `403 Forbidden` / `421 Misdirected Request`

- **`421 Misdirected Request`**: Your reverse proxy is not forwarding the original `Host` header, or you connected via raw IP. In Nginx, ensure `proxy_set_header Host $http_host;`.
- **`403 Forbidden` (behind a reverse proxy)**: The browser's scheme, domain, or port does not match `-portal-origin` on Signal; also add your proxy subnet to `-trusted-proxies`.
- **Visiting the sandbox domain directly returns `404 Not Found` or `403 Forbidden`**: Sandbox domains are strictly for embedded Portal sessions and enforce a two-phase block — bare requests before the sandbox Service Worker is activated reach `signal` and return `404 Not Found` (`Cache-Control: no-store`), whereas top-level navigations after SW activation are intercepted by the SW and return `403 Forbidden`. Always open the Portal URL (`https://portal.example.com/#node`).

### 5. Agent Inside Docker Cannot Reach Host `127.0.0.1:8080`

- **Linux hosts**: Use `network_mode: "host"` on the Agent container to reach loopback services directly;
- **macOS / Windows Docker Desktop**: Use bridge networking with `extra_hosts: ["host.docker.internal:host-gateway"]` and point `TARGET_URL` to `http://host.docker.internal:8080` (available as a checkbox in the Config Generator).

### 6. `502 Bad Gateway` Proxying Local Self-Signed HTTPS Services (Proxmox VE, NAS Panels)

- The Agent verifies upstream TLS certificates by default and logs a TLS verification hint when self-signed certificates fail. For trusted LAN HTTPS services, pass `-insecure-target` (`INSECURE_TARGET=true`).

### 7. Applications Requiring Virtual-Host `Host` Headers or Multi-Origin Aggregation

- Each Agent proxies strictly to one exact `-target` origin (zero cross-origin proxying);
- For local Nginx or Caddy virtual hosts, set `-upstream-host` (plus `-sni` for HTTPS) to override the upstream `Host` header;
- If an app splits traffic across multiple subdomains or needs path/auth rewriting, put a local Nginx or Caddy proxy behind `-target` — see [Local Reverse-Proxy Recipes](./reverse-proxy-recipes.md).

### 8. Diagnosing Production Issues with Sanitized Logs

Both Signal and Agent emit sanitized lifecycle and rate-limited diagnostic logs (never logging passwords, capability tokens, or upstream query strings):

- **Signaling server (`cmd/signal`)**: Logs Agent online/offline events, ownership conflicts, and rate-limited `421` Host rejections, `403` Origin rejections, `401` secret mismatches, and `429` auth lockouts;
- **Intranet Agent (`cmd/agent`)**: Prints the resolved `Signal` URL at startup (plus the pinned Portal URL when `-portal-url` is set), logs visitor connects/disconnects/auth rejections, rate-limited upstream HTTP/WS dial and TLS errors (hinting `-insecure-target` on self-signed certs), and ICE handshake failures/timeouts;
- **Abrupt browser exit (`SIGKILL`) cleanup & upstream response-header timeout**: Normal tab closes clean up immediately; if a browser crashes or is force-closed (`SIGKILL`), the Agent reclaims the session in ~**30 seconds**. Both the Agent HTTP proxy and Service Worker default to a **120-second** upstream response-header timeout (responses that do not send headers within 120 s fail with a timeout error, while long streaming bodies after headers are unrestricted).

---

## 2. Frequently Asked Questions (FAQ)

### Q: Do visitors need to install any software or browser extension?
No. Visitors simply open the Portal URL or share link in standard Chrome, Edge, Safari, or Firefox.

### Q: Does transferring large files consume signaling server bandwidth?
No. Signaling only exchanges tiny handshake messages; once connected, data flows directly peer-to-peer between browser and Agent. Relay bandwidth is used only when both sides sit behind symmetric NATs and you configure a self-hosted TURN server.

### Q: How do I expose multiple intranet services (NAS, Home Assistant, Jellyfin, Proxmox)?
The easiest approach is to **share one public signaling VPS and run one lightweight Agent per service** with distinct `-id` names (`#nas`, `#ha`, `#jellyfin`), giving every app its own isolated sandbox. If you prefer path-based routing under one entry (e.g. `/ha`, `/nas`), put a local Nginx or Caddy reverse proxy behind a single Agent.

### Q: How can I share a page or folder temporarily without giving out my main password?
Once connected, click the bottom-right floating pill → **Share Link**, pick an expiration time, path prefix, and read-only option, and copy the link (or mint offline via `./agent -mint-link 24h -mint-path /public -mint-readonly`). You can revoke any link in one click from the same dialog.

### Q: Will switching between Wi-Fi and cellular lose my current page?
No. Portal silently builds a new encrypted connection in the background and re-authenticates using the tab's in-memory credentials, keeping your current app page mounted without reloading or asking for the password again.

### Q: Why does refreshing the browser or `window.open(..., '_blank')` ask for the gateway password again? Will my app login cookies be lost?
- **Why the gateway password is requested again**: For safety, gateway passwords stay strictly in the current tab's memory and are cleared on reload or new tabs (prefer normal links or `<a download>` for seamless downloads without re-prompting).
- **Your app login cookies resume and share across live tabs**: For Owner or Public sessions, as long as the intranet Agent keeps running and at least one tab for that node remains open in the same browser, **reloading the tab or opening another tab** shares the in-memory `ProxyCookieJar` and restores the target app's login cookies once you unlock the gateway (never shared across capability links). Closing **all tabs for the node**, clicking "Reset Sandbox", or **restarting the Agent** clears the in-memory CookieJar (hybrid `localStorage` + `HttpOnly` apps may require re-login).

### Q: Why does Portal say "Browser Blocked the Isolation Sandbox" or fail on distro-packaged `chromium`?
In-app browsers (WeChat/Telegram), Private Browsing windows, and certain Linux distro `chromium` packages block cross-site iframe Service Workers by default. Open the link in standard Google Chrome, Microsoft Edge, Safari, or Firefox, or allow site data permissions in browser settings.

### Q: What if an app reports `SharedArrayBuffer` or multi-threaded WASM is unavailable?
Owner sessions can click **Enable Isolated Mode** on the Portal banner to switch to `/?coi=1`; because Cross-Origin Isolation must be delivered on the top-level document response headers, clicking the button **reloads the Portal page and prompts for the gateway access password once** (target app login cookies automatically resume as long as the Agent stays running). For automatic switching or **temporary share-link guests**, enable `-cross-origin-isolated` (`cross_origin_isolated: true` in YAML) on the Agent.
