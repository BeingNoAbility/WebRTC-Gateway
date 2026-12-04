# Guide Overview

Welcome to the **WebRTC Gateway** documentation. WebRTC Gateway enables stock browsers to reach intranet HTTP / WebSocket applications and read-only static files over end-to-end WebRTC DataChannels and a cross-site Service Worker sandbox without installing client software.

> [!TIP]
> **Skip manual flag assembly**: Open the [Interactive Config Generator](./config-generator) to click through your domain, HTTPS, and intranet target setup and generate linked configs for both servers, reverse-proxy snippets, and `-check` validation commands.

---

## Core Capabilities

- **Zero-Client Access**: Visitors open a URL in standard Chrome, Edge, Safari, or Firefox — no native apps or browser extensions required.
- **Zero Data Relay**: Signaling servers only broker SDP and ICE candidates; self-hosted TURN (forwarding DTLS ciphertext only) is an optional fallback for symmetric NATs.
- **Anti-MITM Identity and In-DTLS Auth**: Persistent Agent Ed25519 keys sign canonical SDP transcripts verified via `pk=` pinning or `IndexedDB` TOFU; passwords and revocable capability tokens are verified strictly inside DTLS.
- **Cross-Site Sandbox Transparent Proxy**: Transparently proxies HTTP/HTTPS, 206 Range media streaming, bidirectional WebSockets, and Agent-side `ProxyCookieJar` sessions.

---

## Guide Navigation

Documentation is organized into five sections matching the top navigation bar and left sidebar:

### Get Started

| Guide | Summary | Audience |
| :--- | :--- | :--- |
| **[Quickstart (5 Minutes)](./quickstart)** | 10-second topology overview, local domain-free tryout, and one-click links to production presets. | First-time Users |
| **[Interactive Config Generator](./config-generator)** | Point-and-click wizard generating linked public signaling server, intranet Agent, Nginx/Caddy configs, and `-check` commands. | First-time & All Users (Start Here) |

### Deploy & Guides

| Guide | Summary | Audience |
| :--- | :--- | :--- |
| **[Production Deployment](./deployment)** | 2-tier sandbox domain, DNS, and TLS certificate planning plus reverse-proxy essentials. | DevOps / Self-Hosters |
| **[Server Use Cases](./server-use-cases)** | Local `-dev`, direct hot-reload TLS, Nginx/Caddy proxies, CDN + per-node secrets, Tier 2 modes, and hardened Docker recipes. | DevOps / Self-Hosters |
| **[Agent Use Cases](./agent-use-cases)** | Multi-Agent systemd templates, self-signed HTTPS consoles, subpath & local reverse-proxy virtual hosts (`-upstream-host`), static sharing, share links, TURN/proxy, and key rotation. | Intranet Users / Operators |
| **[Local Reverse-Proxy Recipes](./reverse-proxy-recipes)** | Virtual-host targeting, multi-origin fan-in, Nginx `sub_filter` / Caddy prefix stripping, forwarding/auth header injection, and trust-boundary guidelines. | Advanced Self-Hosters / Operators |
| **[Read-Only Static Adapter](./file-server)** | `-dir` and `-file` via Go `os.Root` with default `O_NOFOLLOW`, opt-in `-follow-symlinks`, and default `CSP: sandbox`. | Static Sharing Users |

### Config & FAQ

| Guide | Summary | Audience |
| :--- | :--- | :--- |
| **[Agent & Server Configuration](./agent-configuration)** | Complete CLI, environment variable, `*_FILE`, and YAML reference split into core and advanced sections. | Flag Lookup |
| **[Browser Compatibility](./browser-compatibility)** | CI-tested Chrome / Edge matrix plus Safari / Firefox constraints and suspension recovery notes. | Frontend / Mobile Users |
| **[Troubleshooting & FAQ](./troubleshooting)** | Symmetric NAT and TURN, secure context and explicit origin configs, roaming recovery, TOFU key rotation, and common errors. | Operators / Troubleshooting |

### Architecture

| Guide | Summary | Audience |
| :--- | :--- | :--- |
| **[Architecture & Design](./architecture)** | Single-PC 12-lane unified mux data plane, 2-tier sandbox, hidden bridge, Transferable streams, streaming HTML5 tokenizer, unified silent reconnect, and Go package layering and lock order. | Architects / Contributors |
| **[Security & Cryptography](./security)** | Honest frontend TCB boundary, structured SDP synthesis, Ed25519 node identity, TOFU red-screen block, in-DTLS SPAKE2+, W3C Fetch anti-CSRF gate, and split-pool cookies. | Security Auditors / Operators |
| **[P2PMux V8 Wire Protocol](./protocol-specification)** | 8-byte fixed header, binary TLVs (`FetchCtx`/`RespFlags`/inline cookies), chunked Ctrl, 12 ordered mux lanes for HTTP & WS, budgets, and golden vectors. | Protocol Developers |
| **[RFC Index & Process](../rfcs/)** | Continuity from the V7 architecture RFC to current P2PMux V8, proposal gates, and a minimal RFC template. | Proposal Authors |
| **[Architecture Decisions (RFC V7)](../rfcs/v7.0-architecture.md)** | Historical RFC capturing foundational decisions on zero-relay single-PC transport, cross-site sandboxing, and control-plane separation. | Deep-Dive Contributors |

### Governance

| Guide | Summary | Audience |
| :--- | :--- | :--- |
| **[Project Constitution](../CONSTITUTION)** | Top-level principles covering zero data relay, zero client, application neutrality, and Fail-Closed security invariants. | All Contributors |
| **[Design Boundaries & Trade-offs](../DESIGN_TRADEOFFS)** | Permanent non-goals, revisitable architectural trade-offs, and cross-layer engineering pitfalls. | Contributors / Reviewers |
| **[Review Guidelines](../REVIEW_GUIDELINES)** | Code review checklist covering protocol, security invariants, and Go concurrency lock ordering. | Maintainers / Reviewers |
| **[AI-Assisted Development Guide](../AI_DEVELOPMENT_GUIDE)** | Workflow for AI coding agents, adversarial review standards, and prompt templates. | Developers Using AI Tools |
| **[Documentation Style Guide](../STYLE_GUIDE)** | Objective technical tone, banned phrases, formatting, Mermaid rules, and bilingual parity checks. | Docs Contributors |
| **[Testing Strategy & Checklist](../TESTING_CHECKLIST)** | Unit, race, fuzz, signaling conformance, and Chrome CDP E2E test matrix. | Developers / QA |
| **[Release Checklist](../RELEASE_CHECKLIST)** | Automated version bumping, dependency audits, full gate checks, and release tagging steps. | Maintainers |
| **[Roadmap & Backlog](../TODO)** | Living `v5.1+` backlog for structural refactoring, observability, packaging, UX polish, and `v6.0` RFC candidates (add as deferred, prune as shipped). | Maintainers / Contributors |
