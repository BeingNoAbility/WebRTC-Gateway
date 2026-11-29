# Production Deployment and 2-Tier Sandbox

> [!TIP]
> **Want ready-to-paste configs, Nginx/Caddy snippets, and a DNS checklist?** Use the [Interactive Config Generator](./config-generator) to generate files tailored to your domains and certificates. This page explains the two sandbox tiers and the production checklist.

WebRTC Gateway runs on a single authoritative Go signaling server (`cmd/signal`) that embeds content-hashed frontend assets and serves WebSocket signaling. Non-loopback production deployments require explicit `-portal-origin` and `-sandbox-origin` at startup (zero runtime scheme guessing from request headers) so visitor browsers isolate the control portal from proxied intranet apps.

---

## 1. 2-Tier Sandbox DNS and TLS Planning

Choose the isolation tier matching your domain and TLS certificate setup:

| Tier | Flags | Required DNS Records | TLS Certificate | Isolation Properties |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1: Dual-Root Cross-Site Wildcard (Recommended)** | `-portal-origin https://portal.example.com` + `-sandbox-origin https://*.sandbox.example.net` | `portal.example.com` + `*.sandbox.example.net` | `portal.example.com` + wildcard `*.sandbox.example.net` (DNS-01) | Full cross-site isolation + per-node device-salted HMAC `sbx-<24hex>` origins (no warning banner) |
| **Tier 2 Restricted: Fixed Cross-Site Host** | `-portal-origin https://portal.example.com` + `-sandbox-origin https://app.example.net` | Two standard `A`/`AAAA`/`CNAME` records | Standard HTTP-01 single-host certs (hosted separately in Nginx/Caddy, or one multi-SAN cert for direct `-tls-cert`) | Cross-site from Portal, but multiple nodes and capability guests share one sandbox origin (session-dismissible Tier 2 banner + persistent drawer badge) |
| **Tier 2 Restricted: Single-Root Same-Site Wildcard** | `-portal-origin https://portal.example.com` + `-sandbox-origin https://*.sbx.example.com` + `-allow-same-site-sandbox` | `portal.example.com` + `*.sbx.example.com` | One multi-SAN cert covering both `portal.example.com` and `*.sbx.example.com` (direct `-tls-cert`), or two separate certs by SNI behind Nginx/Caddy | Per-node `sbx-<24hex>` origins + `Origin-Agent-Cluster: ?1`, same-site with Portal (session-dismissible Tier 2 banner + persistent drawer badge) |

> [!NOTE]
> Multi-node production deployments and external capability sharing should use **Tier 1 Dual-Root Cross-Site Wildcard**. When wildcard DNS-01 certificates are unavailable for single-node or mutually trusted apps, choose **Tier 2 Fixed Cross-Site Host** (ordinary HTTP-01 certs). When you only own one registrable domain for personal self-hosted apps, choose **Tier 2 Single-Root Same-Site Wildcard**.

---

## 2. Reverse-Proxy and Container Checklist

Whether running binaries directly or in standalone containers (generate exact files with the [Interactive Config Generator](./config-generator), or see [Server Use Cases](./server-use-cases) for advanced recipes), verify these four items before going live:

1. **Preserve `Host`, WebSocket upgrade, and client IP**: When terminating TLS in Nginx or Caddy, forward the original `Host`, `X-Forwarded-For`, and WebSocket `Upgrade` headers, and list the proxy subnet in `-trusted-proxies` (add your Docker bridge CIDR such as `172.17.0.0/16` when a host reverse proxy fronts a container) so visitors do not share one rate-limit bucket.
2. **Persist node bindings and identities**: Configure `bound_keys_file` (e.g. `/var/lib/webrtc-gateway/bound-keys.json`) on the signaling server so restarts keep node-to-key bindings, and persist `identity_key` and `state_file` on each Agent so browser TOFU pins and capability revocations survive restarts.
3. **Unprivileged ports and secret files**: Official container images run as `UID 10001` with `read_only: true` and `cap_drop: [ALL]`. For direct TLS inside Docker, listen on `0.0.0.0:8443` and map `443:8443` on the host. Use `-node-secrets-file` to isolate per-node admission secrets in multi-node setups.
4. **Run `-check` pre-flight validation**:

```bash
# Public signaling server pre-flight check (validates YAML, origins, and TLS without binding ports)
SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret \
./bin/signal -config /etc/webrtc-gateway/server.yaml -check

# Intranet Agent pre-flight check (read-only validation; creates no key files on disk)
SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret \
ACCESS_SECRET_FILE=/etc/webrtc-gateway/access.secret \
./bin/agent -config /etc/webrtc-gateway/agent.yaml -check
```

---

## 3. Building Standalone Binaries from Source

To compile from source instead of using [GitHub Releases](https://github.com/BeingNoAbility/WebRTC-Gateway/releases) binaries or container images, run `make build` at the repository root to build content-hashed frontend assets and embed them into `bin/signal` via `-tags embedweb`:

```bash
make build
```

For full topology recipes including CDN fronting, per-node secrets, and Docker Compose examples, see [Server Use Cases](./server-use-cases) and [Agent Use Cases](./agent-use-cases).
