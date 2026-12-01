# Security Policy

> 中文速览：请勿在公开 Issue 或 Discussions 披露可利用漏洞，请通过 [GitHub Security Advisories](https://github.com/BeingNoAbility/WebRTC-Gateway/security/advisories/new) 私密报告。报告前请先核对下方「已知设计边界（Out-of-Scope）」，详细威胁模型见 [安全机制与密码学边界](docs/guide/security.md)。

## Supported Versions

Only the latest release line receives security fixes:

| Version | Supported |
| :--- | :--- |
| `5.0.x` (including `5.0.0-rc.*` pre-releases) | Yes |
| `< 5.0.0` | No |

## Reporting a Vulnerability

**Do not open public Issues, Pull Requests, or Discussions for exploitable security vulnerabilities.**

1. Report privately via [GitHub Private Vulnerability Reporting](https://github.com/BeingNoAbility/WebRTC-Gateway/security/advisories/new).
2. Include the affected component (`signal`, `agent`, `web` Portal / SW / Patch), version (`-version`), minimal reproduction steps or proof-of-concept, and impact assessment.
3. Redact all real domains, private IPs, secrets, and user data from logs or traces.

Maintainer target response: initial acknowledgment within **72 hours**, followed by severity triage and coordinated disclosure once a fix and deterministic regression test are ready.

## Security Boundaries and Out-of-Scope Findings

Before submitting a report, review the authoritative threat model in [Security & Cryptography](docs/en/guide/security.md) ([中文](docs/guide/security.md)) and [Design Boundaries & Trade-offs](docs/en/DESIGN_TRADEOFFS.md) ([中文](docs/DESIGN_TRADEOFFS.md)). The following behaviors are **documented design boundaries**, not vulnerabilities unless a bypass breaks the stated guarantee:

- **Frontend Code-Delivery TCB**: The `signal` binary embeds and serves Portal / Sandbox scripts and therefore sits inside the visitor's frontend Trusted Computing Base (TCB). A compromised signaling host can alter served frontend JS; our E2E guarantee defends against passive traffic observation, signaling data relay, and offline password cracking — not a malicious frontend code server.
- **Explicit Opt-In Downgrade Flags**: Consequences of operator-enabled non-default flags (`-allow-public`, `-insecure-target`, `-allow-same-site-sandbox`, `-allow-force-rekey`, `-follow-symlinks`, `-dev`, `-disable-ice-mdns`, or plaintext non-loopback `-signal ws://` overrides) are documented trade-offs, not default-baseline bugs.
- **Tier 2 Restricted Isolation Limits**: Under Tier 2 fixed single-host cross-site or `-allow-same-site-sandbox` modes, multi-node / capability-guest sharing or same-site isolation trade-offs are explicitly surfaced via the Portal warning banner.
- **Symmetric NAT / TURN Metadata**: Using a self-hosted TURN server exposes outer UDP/TCP transport metadata (IPs, timing, ciphertext sizes) to that TURN operator; TURN never sees decrypted application payloads.
- **Page-Side JS Patch as Compatibility Layer**: `web/src/patch/` is a best-effort compatibility shim, never a security boundary. Security isolation relies on browser cross-origin/cross-site sandboxing (`appFrame` + SW gate), E2E DTLS authentication, and Agent-side egress / `ProxyCookieJar` / `os.Root` confinement.
- **Automated Scanner / AI-Generated Theoretical Reports**: Reports without a concrete exploit path against current code (for example, flagging reserved documentation IPs, historical RFCs, or generic headers already scoped to the sandbox origin) will be closed as out of scope.
