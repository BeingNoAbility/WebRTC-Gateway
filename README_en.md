<p align="center">
  <img src="assets/logo-banner.svg" alt="Zero-Client WebRTC P2P Gateway Banner" width="820">
</p>

# Zero-Client P2P WebRTC Intranet Penetration Gateway

### Browser Zero-Client End-to-End Encrypted P2P WebRTC Gateway

<p align="center">
  <a href="README.md"><b>简体中文</b></a> · <a href="README_en.md"><b>English</b></a> · <a href="https://beingnoability.github.io/WebRTC-Gateway/en/guide/config-generator"><b>Interactive Config Generator</b></a> · <a href="https://beingnoability.github.io/WebRTC-Gateway/en/"><b>Documentation Site</b></a>
</p>

[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go)](https://go.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-7.x-3178C6?logo=typescript)](https://www.typescriptlang.org/)
[![WebRTC](https://img.shields.io/badge/WebRTC-Pion%20v4-FF6B6B?logo=webrtc)](https://github.com/pion/webrtc)
[![Docker](https://img.shields.io/badge/Docker-Multi--Arch-2496ED?logo=docker)](https://github.com/BeingNoAbility/WebRTC-Gateway/pkgs/container/webrtc-p2p-server)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions)](https://github.com/BeingNoAbility/WebRTC-Gateway/actions/workflows/ci.yml)
[![Sponsor](https://img.shields.io/badge/Sponsor-Afdian-946CE6?logo=githubsponsors&logoColor=white)](https://afdian.com/a/BeingNoAbility)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Sponsor-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/beingnoability)

> [!IMPORTANT]
> **Release Status**: Current stable release is **v5.1.0** (GA). See [Release Notes](docs/RELEASE_NOTES.md) for highlights and [CHANGELOG](CHANGELOG.md) for full history.

---

## Why WebRTC Gateway?

| Approach | Representative Tools | Visitor Client Needed? | Payload Relayed via Server? | Protocols | Deployment Prerequisites |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Public Port Relay** | FRP / Ngrok / Cloudflare Tunnel | No | **Yes** (relay bandwidth & privacy limits) | HTTP / WS / TCP / UDP | Public relay bandwidth & reverse proxy |
| **Mesh VPN** | Tailscale / WireGuard / ZeroTier | **Yes** (native app or TUN/TAP driver) | Direct when possible (relayed behind strict NAT) | Arbitrary IP / TCP / UDP | Every visitor device must join the VPN |
| **WebRTC Gateway** | This project | **No** (open a URL in a stock browser) | **No** (signaling brokers only; data goes P2P) | **HTTP / HTTPS / WebSocket** & static files | Lightweight public signaling + HTTPS domains; optional self-hosted TURN (ciphertext only) for double symmetric NAT |

---

## When to Use (and When Not To)

- **Great fit**:
  - Opening your home **NAS / HomeLab Web dashboards**, photo/media libraries, home automation panels, WebDAV shares, or intranet admin UIs from any browser;
  - Sending a **time-limited, path-scoped, read-only, revocable share link** to family, friends, or teammates without making them install a VPN or giving them your master password;
  - Avoiding public VPS relay bandwidth costs while keeping application payloads invisible to any cloud server.
- **Not the right tool**:
  - Raw non-Web protocols (native SSH, RDP, database TCP ports, UDP gaming — use WireGuard or Tailscale instead);
  - Public websites serving large anonymous audiences or search-engine crawlers;
  - Networks where both sides sit behind strict symmetric NAT / UDP-blocked firewalls and you do not want to run a self-hosted TURN relay.

---

## Core Capabilities

- **Zero client**: Visitors open a link in Chrome, Edge, Safari, or Firefox — no native app, browser extension, or custom root CA required (see [Browser Compatibility](docs/en/guide/browser-compatibility.md)).
- **Direct P2P**: The browser and intranet Agent talk directly over an end-to-end encrypted tunnel; the signaling server only introduces peers and never relays or decrypts payload traffic (see [Architecture](docs/en/guide/architecture.md)).
- **Password stays off the server**: Access passwords are verified mutually inside the encrypted tunnel, so even a compromised signaling server never sees the password or an offline-crackable verifier (see [Security Model](docs/en/guide/security.md)).
- **One-click share links in the browser**: Once connected as Owner, click the floating status pill to mint path-scoped, read-only-by-default, time-limited, revocable visitor links right in the UI — or mint offline via CLI (pass `-mint-readonly` explicitly for read-only CLI links).
- **Application-agnostic & sandboxed**: Proxies existing HTTP and WebSocket apps unmodified while isolating each service in its own cross-site browser sandbox so cookies never mix (see [Agent Configuration](docs/en/guide/configuration.md)).
- **Safe read-only file sharing**: Share a single file or directory with one flag (`-file` / `-dir`); read-only by default, blocking symlink escapes and dotfiles (see [File Server](docs/en/guide/file-server.md)).
- **Single-binary deployment**: The signaling server embeds all frontend assets, so one executable or one container image is enough to run it (see [Deployment](docs/en/guide/deployment.md)).

---

## Interface & Tools Preview

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="assets/portal-connected.png" alt="Portal P2P connected view with SmartPill HUD">
      <p align="center"><sub>Direct P2P browser connection to an intranet dashboard with the SmartPill HUD showing live RTT, throughput, verified identity fingerprint, and quick actions</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="assets/portal-share.png" alt="One-click temporary read-only share link modal">
      <p align="center"><sub>Mint time-limited, path-scoped, read-only visitor share links directly in the browser and revoke active links anytime</sub></p>
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <img src="assets/config-generator.png" alt="Interactive Config Generator" width="880">
      <p align="center"><sub>Interactive Config Generator: pick your domains and HTTPS setup to export minimal configs, reverse-proxy snippets, and a DNS checklist locally in the browser</sub></p>
    </td>
  </tr>
</table>

---

## How It Works

```mermaid
flowchart LR
    Browser["Visitor Browser (Portal + Isolated Sandbox)"]
    Signal["Public Signaling Server (Go Signal)"]
    Agent["Intranet Agent (NAS / Server)"]
    App["Local Web / WS Service"]

    Browser -. "1. Broker connection (SDP/ICE only; no password or payload)" .-> Signal
    Agent -. "Register Ed25519 identity key" .-> Signal
    Browser <== "2. End-to-End Encrypted P2P Tunnel (Key verify + in-tunnel auth)" ==> Agent
    Agent <== "3. Local proxy for HTTP / WebSocket / read-only files" ==> App
```

For the full cryptographic handshake sequence, multiplexed wire protocol, and browser sandbox boundaries, see [Architecture and Core Design](docs/en/guide/architecture.md) and [Security Model](docs/en/guide/security.md).

---

## Quickstart

### Option 1: Production Deployment (Recommended: Interactive Config Generator)

Real deployments typically run **`signal` on a public VPS** and **`agent` on a home NAS or intranet machine**. Instead of assembling flags by hand, open the **[Interactive Config Generator](https://beingnoability.github.io/WebRTC-Gateway/en/guide/config-generator)** and pick your domains, HTTPS setup (Nginx / Caddy / CDN / direct TLS), and target service to export:

- Minimal `server.yaml` and `agent.yaml` with linked signaling URL and locally generated secrets;
- Standalone server / agent `docker-compose.yml` or `systemd` unit files;
- Matching Nginx / Caddy reverse-proxy snippets and a DNS record checklist.

Once connected, click **Share Link** in the bottom-right status pill to mint read-only visitor links in one click. Before going live you can validate configs read-only with `-check`, or mint links offline via CLI (examples below use `./signal` and `./agent` from a GitHub Release archive; if you built from source with `make build`, use `./bin/signal` and `./bin/agent`):

```bash
# Pre-flight validation of YAML keys, origin policy, and TLS paths (no socket bind or disk writes)
SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret \
./signal -config /etc/webrtc-gateway/server.yaml -check

# Optional: offline / scripted 24h read-only share link (for daily use, mint directly from the browser pill)
./agent -id homeserver -identity-key /var/lib/webrtc-gateway/homeserver.ed25519.key \
  -mint-link 24h -mint-path /public -mint-readonly \
  -portal-url https://portal.example.com
```

### Option 2: Try Locally in 2 Minutes (No Domain Needed)

Download prebuilt `signal` and `agent` binaries from [GitHub Releases](https://github.com/BeingNoAbility/WebRTC-Gateway/releases) (or run `make build` from source, which writes to `./bin/`):

```bash
# 1. Start local signaling server (-dev enables loopback *.localhost sandbox; secret >= 16 bytes)
SIGNAL_SECRET=dev-cluster-secret-16b \
./signal -addr 127.0.0.1:8888 -dev

# 2. Start Agent proxying local port 8080 (replace -target with -dir /srv/share to share a folder)
SIGNAL_SECRET=dev-cluster-secret-16b \
ACCESS_SECRET=change-me \
./agent \
  -id homeserver \
  -signal ws://127.0.0.1:8888/ws \
  -target http://127.0.0.1:8080
```

Open `http://localhost:8888/#homeserver` in your browser and enter `change-me` to reach local port `8080` (for Windows PowerShell syntax, see the [Quickstart Guide](docs/en/guide/quickstart.md)).

---

## Documentation Map

- [Interactive Config Generator](docs/en/guide/config-generator.md)
- [Quickstart Guide (5 Minutes)](docs/en/guide/quickstart.md)
- [Production Deployment & Sandbox Tiers](docs/en/guide/deployment.md)
- [Browser Compatibility & Feature Boundaries](docs/en/guide/browser-compatibility.md)
- [Troubleshooting & FAQ (incl. Minimal TURN Recipe)](docs/en/guide/troubleshooting.md)
- [Agent Use Cases & Recipes](docs/en/guide/agent-use-cases.md)
- [Local Reverse-Proxy & Adapter Recipes](docs/en/guide/reverse-proxy-recipes.md)
- [Server Use Cases & Deployment Recipes](docs/en/guide/server-use-cases.md)
- [Read-Only Static File and Directory Adapter](docs/en/guide/file-server.md)
- [Agent and Signal Server Configuration Reference](docs/en/guide/configuration.md)
- [Security and Cryptographic Boundaries](docs/en/guide/security.md)
- [Architecture and Core Design](docs/en/guide/architecture.md)
- [P2PMux V8 Wire Protocol Specification](docs/en/guide/protocol-specification.md)
- [v5.1+ Structural Evolution & Tech-Debt Backlog (`docs/en/TODO.md`)](docs/en/TODO.md)
- [Contributor Guide (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- [Testing Strategy & Machine Gate (`scripts/gate.sh`)](docs/en/TESTING_CHECKLIST.md)

---

## Sponsor

If you find this project helpful, feel free to star the repo or support ongoing maintenance via [Ko-fi](https://ko-fi.com/beingnoability) or [Afdian](https://afdian.com/a/BeingNoAbility).

---

## License

Released under the [MIT License](LICENSE).
