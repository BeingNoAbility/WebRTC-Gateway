# Production Deployment and 2-Tier Sandbox

> [!TIP]
> **Want ready-to-paste configs, Nginx/Caddy snippets, and a DNS checklist?** Use the [Interactive Config Generator](./config-generator) to export files tailored to your domains and certificates. This page explains in plain language why two origins are used and the four checks to run before going live.

> [!IMPORTANT]
> **Why do production setups need both a Portal domain and a Sandbox domain?**
> Think of the **Portal domain** (e.g. `portal.example.com`) as the front-door key desk, and the **Sandbox domain** (e.g. `*.sandbox.example.net`) as separate locked rooms for each intranet app. Keeping them apart lets the browser natively isolate every app's cookies and storage — even if an intranet web app has a vulnerability, it cannot touch your gateway controls or steal another app's login session.
> - **2 domains + wildcard cert** → recommended (full isolation, no warning banner);
> - **1 domain + wildcard cert** → works smoothly for personal setups (dismissible top banner);
> - **2 ordinary domains, no wildcard cert** → works with standard free single-host certs for 1–2 trusted apps.

WebRTC Gateway runs on a single authoritative Go signaling binary (`cmd/signal`) with all frontend assets embedded. Public deployments require explicit `-portal-origin` and `-sandbox-origin` flags at startup (never guessing schemes from request headers) so visitor browsers consistently isolate the Portal from proxied apps.

---

## 1. 2-Tier Sandbox DNS and TLS Planning

Choose the isolation tier matching your domain and TLS certificate setup:

| Tier | Flags | Required DNS Records | TLS Certificate | Practical Isolation |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1: Dual-Root Cross-Site Wildcard (Recommended)** | `-portal-origin https://portal.example.com` + `-sandbox-origin https://*.sandbox.example.net` | `portal.example.com` + `*.sandbox.example.net` | `portal.example.com` + wildcard `*.sandbox.example.net` (DNS-01) | Full cross-site isolation across Portal, every node, and share guests (no warning banner) |
| **Tier 2 Restricted: Fixed Cross-Site Host** | `-portal-origin https://portal.example.com` + `-sandbox-origin https://app.example.net` | Two standard `A`/`AAAA`/`CNAME` records | Standard HTTP-01 single-host certs (separate blocks in Nginx/Caddy, or one multi-SAN cert) | Cross-site from Portal, but multiple nodes share one sandbox domain (dismissible top banner) |
| **Tier 2 Restricted: Single-Root Same-Site Wildcard** | `-portal-origin https://portal.example.com` + `-sandbox-origin https://*.sbx.example.com` + `-allow-same-site-sandbox` | `portal.example.com` + `*.sbx.example.com` | Cert(s) covering `portal.example.com` and `*.sbx.example.com` (separate SNI certs in Nginx/Caddy) | Each node gets its own subdomain, sharing the root domain with Portal (dismissible top banner) |

> [!NOTE]
> Use **Tier 1 Dual-Root Cross-Site Wildcard** for multi-node setups and external share links. Choose **Tier 2 Fixed Cross-Site Host** when wildcard DNS-01 certificates are unavailable, or **Tier 2 Single-Root Same-Site Wildcard** when you only own one root domain for personal self-hosted apps (see [Architecture](./architecture) for browser-level isolation internals).

---

## 2. Reverse-Proxy and Container Checklist

Whether running binaries directly or in standalone containers (export exact files with the [Interactive Config Generator](./config-generator), or see [Server Use Cases](./server-use-cases) for advanced recipes), verify these four items before going live:

1. **Preserve `Host`, WebSocket upgrade, and client IP**:
   - When terminating TLS in Nginx or Caddy, forward the original `Host` (use `proxy_set_header Host $http_host;` in Nginx and `header_up Host {http.request.hostport}` on non-443 Caddy listeners) along with `X-Forwarded-For` and WebSocket `Upgrade` headers.
   - Add your proxy subnet to `-trusted-proxies` — when publishing a container with Docker `-p`, the container sees the Docker Compose bridge gateway IP (allocated from Docker's `172.16.0.0/12` bridge pool rather than only `172.17.0.0/16`), so include `172.16.0.0/12` (or narrow to the exact bridge gateway via `docker network inspect`) for `-client-ip-header` and `X-Forwarded-For` to work cleanly.
   - Enable TLS 1.3 with hybrid post-quantum key exchange (such as `X25519MLKEM768`) on the reverse proxy to match the built-in Go 1.26 TLS HNDL baseline.
2. **Persist node bindings and identities**: Configure `bound_keys_file` (e.g. `/var/lib/webrtc-gateway/bound-keys.json`) on Signal so restarts preserve node ownership, and persist `identity_key` and `state_file` on each Agent so browser key pins and share-link revocations survive restarts.
3. **Unprivileged ports, CLI-aware `HEALTHCHECK`, Compose profiles, and `deploy/` templates**:
   - Official container images run as `UID 10001` with `read_only: true` and `cap_drop: [ALL]`; use `-node-secrets-file` to isolate per-node secrets in multi-node setups.
   - The built-in `/app/healthcheck.sh` inspects PID 1's `/proc/1/cmdline` and forwards CLI overrides (`-addr`, `-tls-auto`, `-tls-cert`, `-tls-key`, `-metrics-addr`, `-config`) to `-health` (falling back to `kill -0 1` when Agent metrics are disabled). For direct TLS inside Docker, listen on `0.0.0.0:8443`, map `443:8443` on the host, and keep rotated certificate files readable by `UID 10001`.
   - The root `docker-compose.yml` decouples roles via `profiles: ["server"]` and `profiles: ["agent"]` (with no hard `depends_on: server`): run `docker compose --profile server up -d` on your VPS, `docker compose --profile agent up -d` on your intranet host, or `docker compose --profile server --profile agent up -d` on a single host (optionally layering `docker-compose.secrets.example.yml` for `/run/secrets/*` file secrets). Bare-metal Linux hosts can use the versioned `deploy/` hardened `systemd` units and Nginx/Caddy templates shipped in the repo and every release archive.
4. **Run `-check` pre-flight validation**:

```bash
# Public signaling server pre-flight check (validates YAML, origins, and TLS without binding ports)
SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret \
./signal -config /etc/webrtc-gateway/server.yaml -check

# Intranet Agent pre-flight check (read-only validation; creates no key files on disk)
SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret \
ACCESS_SECRET_FILE=/etc/webrtc-gateway/access.secret \
./agent -config /etc/webrtc-gateway/agent.yaml -check
```

---

## 3. Prebuilt Release Architectures and Building from Source

Every [GitHub Releases](https://github.com/BeingNoAbility/WebRTC-Gateway/releases) tag publishes zero-dependency static archives (`CGO_ENABLED=0`, bundling `agent`, `signal`, `configs/` examples, and `deploy/` hardened `systemd`/Nginx/Caddy templates) alongside `SHA256SUMS.txt` and GitHub SLSA build provenance attestations (verifiable via `gh attestation verify <archive> -R BeingNoAbility/WebRTC-Gateway`), covering standard hosts as well as legacy hardware, routers, and BSD firewall appliances:

| Platform & Archive Suffix | Typical Devices and Systems |
| :--- | :--- |
| `linux_amd64` / `linux_arm64` | Standard Linux servers, NAS boxes, x86_64/ARM64 routers (MT7981/MT7986, RK3568/RK3588, NanoPi, Raspberry Pi 3/4/5 64-bit) |
| `linux_386` / `windows_386` | Legacy 32-bit x86 thin clients, industrial PCs, older x86 NAS units, and 32-bit Windows hosts |
| `linux_armv7` / `linux_armv6` / `linux_armv5` | OpenWrt ARMv7 routers (IPQ40xx/IPQ806x/BCM470x/MT7623), Asuswrt-Merlin ARMv7, Raspberry Pi 1/Zero/2/3 (32-bit), older ARMv5 Kirkwood NAS (`armv5` serves as the soft-float fallback) |
| `linux_mipsle_softfloat` / `linux_mips_softfloat` | FPU-less MIPS routers running OpenWrt / Padavan / EdgeRouter X (choose `mipsle_softfloat` for little-endian MT7621/MT7620/MT7628; `mips_softfloat` for big-endian AR9331/AR9344/QCA9531) |
| `linux_mips64_softfloat` / `linux_mips64le_softfloat` | Cavium Octeon MIPS64 routers (e.g. EdgeRouter Lite/4) and legacy MIPS64LE Linux hosts |
| `linux_riscv64` / `linux_loong64` | RISC-V SBCs / OpenWrt `riscv64` routers and LoongArch64 hosts |
| `freebsd_amd64` / `freebsd_arm64` | pfSense, OPNsense, TrueNAS CORE, and FreeBSD router appliances |
| `windows_amd64` / `windows_arm64` / `darwin_amd64` / `darwin_arm64` | Windows and macOS desktops and servers |

> [!TIP]
> The statically linked `agent` binary is ~11–14 MiB uncompressed (router deployments only need to copy `agent`, not `signal`). On legacy routers with 8/16 MiB onboard flash, run `agent` from a USB `extroot` overlay or unpack into `/tmp` when RAM permits.

To compile from source instead of downloading prebuilt binaries or pulling container images, run `make build` at the repository root to bundle the frontend and embed it into `./bin/signal`:

```bash
make build
```

For full topology recipes including CDN fronting, per-node secrets, and Docker Compose examples, see [Server Use Cases](./server-use-cases) and [Agent Use Cases](./agent-use-cases).
