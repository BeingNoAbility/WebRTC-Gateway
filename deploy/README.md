# Production Deployment Templates (`deploy/`)

Ready-to-use, hardened production templates bundled into every release archive. All examples strictly use RFC 2606 / RFC 5737 placeholder domains (`example.com`, `example.net`) and documentation IPs (`192.0.2.x`); replace them with your own domains and paths before enabling.

## Contents

| Path | Purpose |
| :--- | :--- |
| `systemd/webrtc-signal.service` | Hardened non-root systemd unit for the public Signaling Server (`signal`) |
| `systemd/webrtc-agent.service` | Hardened non-root systemd unit for the intranet Agent (`agent`) |
| `nginx/webrtc-gateway.conf` | Tier 1 cross-site dual-domain Nginx reverse proxy (with WebSocket upgrade & commented downstream `code-server` recipe) |
| `caddy/Caddyfile` | Tier 1 cross-site dual-domain Caddyfile (with non-443 `Host` port-preservation note) |

## Quick systemd Setup

1. Create a dedicated unprivileged service user and directories:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin p2pgw
sudo install -d -o root -g p2pgw -m 0750 /etc/webrtc-gateway
sudo install -d -o p2pgw -g p2pgw -m 0700 /var/lib/webrtc-gateway
```

2. Install the binaries (`/usr/local/bin/signal` or `/usr/local/bin/agent`), copy the matching `configs/*.example.yaml` to `/etc/webrtc-gateway/`, create the secret files (`/etc/webrtc-gateway/signal.secret`, `/etc/webrtc-gateway/access.secret`), and put their paths in `/etc/webrtc-gateway/*.env`. Apply matching restrictive permissions to both `*.env` and the secret files (`chmod 0640`, owned by `root:p2pgw`, or `0600` owned by `p2pgw:p2pgw`):

```bash
# /etc/webrtc-gateway/signal.env
SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret
```

```bash
# /etc/webrtc-gateway/agent.env
SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret
ACCESS_SECRET_FILE=/etc/webrtc-gateway/access.secret
```

3. Validate the configuration read-only before starting:

```bash
sudo -u p2pgw sh -c 'set -a && . /etc/webrtc-gateway/signal.env && set +a && exec /usr/local/bin/signal -config /etc/webrtc-gateway/server.yaml -check'
sudo -u p2pgw sh -c 'set -a && . /etc/webrtc-gateway/agent.env && set +a && exec /usr/local/bin/agent -config /etc/webrtc-gateway/agent.yaml -check'
```

4. Install and start the systemd unit:

```bash
sudo cp deploy/systemd/webrtc-signal.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now webrtc-signal.service
```

## Docker Compose Profiles & Secrets

See `docker-compose.yml` (decoupled via `--profile server` and `--profile agent`) and `docker-compose.secrets.example.yml` for file-based Docker `secrets` (`/run/secrets/*`).
