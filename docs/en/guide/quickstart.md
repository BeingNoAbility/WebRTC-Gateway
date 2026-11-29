# Quickstart Guide (5 Minutes)

> [!TIP]
> **Deploying to a public server and intranet host?** Skip assembling flags by hand — open the [Interactive Config Generator](./config-generator) to click through your domain, reverse proxy, and target service and export linked configs, Nginx / Caddy snippets, and `-check` pre-flight commands.

---

## 1. Three Pieces to Know First

WebRTC Gateway consists of just two binaries, typically running on two separate hosts:

| Role | Where It Runs | What It Does |
| :--- | :--- | :--- |
| **Signaling Server (`signal`)** | A public VPS with 1–2 domains | Serves the browser Portal UI and brokers the WebRTC handshake (**never relays application traffic**) |
| **Intranet Agent (`agent`)** | Your home NAS or LAN host (no public IP needed) | Stays registered with the signaling server and proxies your local HTTP/HTTPS app or read-only files |
| **Visitor Browser** | Any standard desktop or mobile browser | Opens `https://your-portal/#node-id`, enters the password, and connects peer-to-peer with **zero software installed** |

---

## 2. Try Locally in 2 Minutes (No Domain Needed)

Download the prebuilt `signal` and `agent` binaries for your OS from [GitHub Releases](https://github.com/BeingNoAbility/WebRTC-Gateway/releases) (or run `make build` in the repository root if building from source), then run:

```bash
# Terminal 1: start the local signaling server (-dev is loopback-only; secret >= 16 bytes)
SIGNAL_SECRET=dev-cluster-secret-16b \
./bin/signal -addr 127.0.0.1:8888 -dev

# Terminal 2: start a local test HTTP service (skip if you already have a service on port 8080)
python3 -m http.server 8080 --bind 127.0.0.1

# Terminal 3: start the Agent (replace -target with -dir /srv/share to share a folder read-only)
SIGNAL_SECRET=dev-cluster-secret-16b \
ACCESS_SECRET=change-me \
./bin/agent \
  -id homeserver \
  -signal ws://127.0.0.1:8888/ws \
  -target http://127.0.0.1:8080
```

Open `http://localhost:8888/#homeserver` in your browser and enter `change-me` to reach your local `8080` service.

---

## 3. Go to Production with One-Click Presets

Production deployments require public domains and HTTPS. Pick the preset closest to your setup, fill in your domains and LAN target, and copy or download the generated files:

| Your Setup | Isolation Tier | Open Preset in Generator |
| :--- | :--- | :--- |
| 2 distinct domains + wildcard certificate (recommended) | **Tier 1 cross-site wildcard** (no warning banner) | [2 Domains + Wildcard Cert (Recommended)](./config-generator?preset=tier1-dual-domain) |
| Only 1 domain + wildcard certificate (personal use) | **Tier 2 same-site wildcard** (dismissible top banner) | [1 Domain + Wildcard Cert](./config-generator?preset=tier2-single-domain) |
| 2 ordinary domains, no wildcard certificate | **Tier 2 fixed single-domain cross-site** (dismissible top banner) | [2 Ordinary Domains (No Wildcard)](./config-generator?preset=tier2-no-wildcard) |
| Read-only local file / folder sharing with temporary links | Any tier | [Read-Only File / Folder Share](./config-generator?preset=file-share) |

Before starting in production, run `signal -config server.yaml -check` and `agent -config agent.yaml -check` to verify YAML schema, origin rules, and TLS paths without modifying disk state.

---

## 4. Next Steps

- Understand DNS records and sandbox tiers: [Production Deployment](./deployment).
- Look up individual flags: [Agent and Signaling Configuration Reference](./agent-configuration).
- Diagnose NAT, TLS, or startup errors: [Troubleshooting and FAQ](./troubleshooting).
- Review the security model and browser support: [Security and Cryptography](./security) / [Browser Compatibility](./browser-compatibility).
