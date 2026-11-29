---
aside: false
---

# Interactive Config Generator

Answer a few plain-language questions about your domains, HTTPS setup, and intranet target to generate linked, minimal configurations for both the **public signaling server** and the **intranet Agent**, along with matching reverse-proxy snippets and `-check` pre-flight commands. Random secrets are generated locally in your browser and never leave this page.

<ConfigGenerator />

---

## How to Use the Generated Files

1. **Set up DNS and TLS first**: Add the DNS records listed under the Public Signaling Server tab and prepare the matching HTTPS certificates.
2. **Run `-check` before starting**: Execute the generated `-check` command on each host to verify YAML keys, origin policy, and certificate paths before going live.
3. **Start both sides**: Launch `signal` on your public server and `agent` on your intranet host (such as a NAS or LAN machine), then open the visitor URL shown above.

For individual flag definitions, see the [Agent and Signaling Configuration Reference](./agent-configuration); if a connection fails, see [Troubleshooting and FAQ](./troubleshooting).
