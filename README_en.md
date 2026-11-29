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

> [!IMPORTANT]
> **Release Status**: Current pre-release is **v5.0.0-rc.1** (Release Candidate), using the `P2PMux V8` wire protocol (see the [Protocol Specification](docs/en/guide/protocol-specification.md); the [V7 Architecture RFC](docs/en/rfcs/v7.0-architecture.md) is a historical decision record). Full version history is recorded in [CHANGELOG](CHANGELOG.md).

---

## Why WebRTC Gateway?

| Approach | Representative Tools | Key Constraints | WebRTC Gateway Approach |
| :--- | :--- | :--- | :--- |
| **Public Port Relay** | FRP / NPS / Ngrok / Cloudflare Tunnel | All traffic transits a central server with relay bandwidth cost and privacy exposure | **Direct P2P Tunnel**: End-to-end DTLS over WebRTC STUN/ICE; signaling only brokers SDP and ICE candidates and never relays payload data; user-run TURN is an optional fallback forwarding DTLS ciphertext only |
| **Mesh VPN** | Tailscale / WireGuard / ZeroTier | Visitors must install native apps or kernel TUN/TAP drivers | **Zero-Client Browser Access**: Visitors open a URL in stock Chrome, Edge, Safari, or Firefox |

---

## Core Capabilities

- **Zero client**: Visitors open a link in a standard browser such as Chrome, Edge, Safari, or Firefox, with no software, extension, or certificate to install (see [Browser Compatibility](docs/en/guide/browser-compatibility.md)).
- **Direct P2P**: The browser and the intranet Agent establish an end-to-end encrypted channel; the signaling server only brokers the connection and never relays application data (see [Architecture](docs/en/guide/architecture.md)).
- **Password stays off the server**: The access password is verified mutually inside the encrypted channel, so the signaling server never obtains it or any offline-crackable verifier (see [Security Model](docs/en/guide/security.md)).
- **Controlled share links**: Owners can mint path-scoped, read-only, instantly revocable share tokens instead of sharing the master password (see [Security Model](docs/en/guide/security.md)).
- **Application-agnostic**: Existing HTTP and WebSocket services are proxied as-is with no changes; browser access runs in an isolated sandbox so cookies are never mixed with other sites (see [Agent Configuration](docs/en/guide/agent-configuration.md)).
- **Safe static file sharing**: Share a single file or directory with one command (`-file` / `-dir`); read-only by default, rejecting symlinks and dotfiles (see [File Server](docs/en/guide/file-server.md)).
- **Single-binary deployment**: The signaling server embeds all frontend assets, so one executable or one container image is enough to run it (see [Deployment](docs/en/guide/deployment.md)).

---

## Quickstart

### Option 1: Production Deployment (Recommended: Interactive Config Generator)

Real deployments typically run **`signal` on a public VPS** and **`agent` on a home NAS or intranet machine**. Instead of assembling flags by hand, open the **[Interactive Config Generator](https://beingnoability.github.io/WebRTC-Gateway/en/guide/config-generator)** and pick your domains, HTTPS setup (Nginx / Caddy / CDN / direct TLS), and target service to export:

- Minimal `server.yaml` and `agent.yaml` with linked signaling URL and locally generated secrets;
- Standalone server / agent `docker-compose.yml` or `systemd` unit files;
- Matching Nginx / Caddy reverse-proxy snippets and a DNS record checklist.

Validate configs read-only with `-check` before starting, or mint an offline read-only share link:

```bash
# Pre-flight validation of YAML keys, origin policy, and TLS paths (no socket bind or disk writes)
SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret \
./bin/signal -config /etc/webrtc-gateway/server.yaml -check

# Mint an offline 24h read-only capability share link (no need to share the master password)
./bin/agent -id homeserver -identity-key /var/lib/webrtc-gateway/homeserver.ed25519.key \
  -mint-link 24h -mint-path /public -mint-readonly \
  -portal-url https://portal.example.com
```

### Option 2: Try Locally in 2 Minutes (No Domain Needed)

Download prebuilt `signal` and `agent` binaries from [GitHub Releases](https://github.com/BeingNoAbility/WebRTC-Gateway/releases) (or run `make build` from source):

```bash
# 1. Start local signaling server (-dev enables loopback *.localhost sandbox; secret >= 16 bytes)
SIGNAL_SECRET=dev-cluster-secret-16b \
./bin/signal -addr 127.0.0.1:8888 -dev

# 2. Start Agent proxying local port 8080 (replace -target with -dir /srv/share to share a folder)
SIGNAL_SECRET=dev-cluster-secret-16b \
ACCESS_SECRET=change-me \
./bin/agent \
  -id homeserver \
  -signal ws://127.0.0.1:8888/ws \
  -target http://127.0.0.1:8080
```

Open `http://localhost:8888/#homeserver` in your browser and enter `change-me` to reach local port `8080`.

---

## End-to-End Sequence

```mermaid
sequenceDiagram
    autonumber
    actor Visitor as Visitor Browser (Portal)
    participant Signal as Signaling Server (Go Signal)
    participant Agent as Intranet Agent Daemon
    participant Target as Local Target Service

    Agent->>Signal: Upgrade Bearer SIGNAL_SECRET + Ed25519 public key registration
    Visitor->>Signal: Connect /ws/client/{node} and send structured Offer + 32B Nonce
    Signal->>Agent: Forward Offer (inject trusted client IP)
    Agent->>Signal: Return structured Answer + Pure Ed25519 transcript signature
    Signal->>Visitor: Forward Answer
    Note over Visitor,Agent: Browser verifies Ed25519 signature, pk=/TOFU, and live DTLS cert

    Visitor<<->>Agent: Single PC + Chunked p2pctrl + 12 Ordered Mux Lanes (HTTP & WS)
    Visitor<<->>Agent: In-DTLS RFC 9383 SPAKE2+ mutual auth or capability verification
    Note over Visitor,Agent: All HTTP/WS payload traffic stays strictly inside end-to-end DTLS

    Visitor->>Agent: Cross-site SW -> Transferable Stream Bridge -> P2PMux V8 TLV request
    Agent->>Target: Pure Pipe single-target HTTP/WS proxy (ProxyCookieJar + boundary checks)
    Target-->>Agent: Response headers and streaming body
    Agent-->>Visitor: Multiplexed lane delivery (native streaming Gzip + in-memory CookieMirror sync)
```

---

## Documentation Map

- [Interactive Config Generator](docs/en/guide/config-generator.md)
- [Quickstart Guide (5 Minutes)](docs/en/guide/quickstart.md)
- [Agent Use Cases & Recipes](docs/en/guide/agent-use-cases.md)
- [Local Reverse-Proxy & Adapter Recipes](docs/en/guide/reverse-proxy-recipes.md)
- [Server Use Cases & Deployment Recipes](docs/en/guide/server-use-cases.md)
- [Architecture and Core Design](docs/en/guide/architecture.md)
- [P2PMux V8 Wire Protocol Specification](docs/en/guide/protocol-specification.md)
- [Security and Cryptographic Boundaries](docs/en/guide/security.md)
- [Agent and Signal Server Configuration](docs/en/guide/agent-configuration.md)
- [Production Deployment and 2-Tier Sandbox](docs/en/guide/deployment.md)
- [Read-Only Static File and Directory Adapter](docs/en/guide/file-server.md)
- [V7 Architecture Decision Record (RFC, historical)](docs/en/rfcs/v7.0-architecture.md)
- [Contributor Guide (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- [Testing Strategy & Machine Gate (`scripts/gate.sh`)](docs/en/TESTING_CHECKLIST.md)

---

## Sponsor

If you find this project helpful, feel free to star the repo or support ongoing maintenance via [Afdian](https://afdian.com/a/BeingNoAbility).

---

## License

Released under the [MIT License](LICENSE).
