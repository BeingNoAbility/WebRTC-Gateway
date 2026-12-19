---
aside: false
---

# Interactive Config Generator

Choose your **deployment role** (Deploy Both Sides / Public Signaling Only / Intranet Agent Only) and **view depth** (Guided Wizard / Full Ops View) to export minimal config files, reverse-proxy snippets, a redacted generic Agent template, and `-check` pre-flight commands. Random secrets are generated locally in your browser and never leave this page; handoff links never carry secrets.

<ConfigGenerator />

---

## How to Use the Generated Files

- **Deploy Both Sides (full setup or local trial)**: Configure the DNS records and TLS certificates listed under the Public Signaling Server tab, run `-check` on both hosts, start `signal` and `agent`, then open the visitor URL shown above.
- **Public Signaling Only (`signal`)**: Complete DNS, TLS, and `-check` validation on your public VPS; once running, share the **secret-free Agent handoff link** (or the Generic Agent Template tab) with intranet operators and deliver `SIGNAL_SECRET` separately over a secure channel.
- **Intranet Agent Only (`agent`)**: Enter the existing portal URL and the `SIGNAL_SECRET` provided by your server operator, pick your intranet service, local reverse proxy, or read-only files, run `-check`, and start `agent` to connect via the visitor URL above.

For individual flag definitions, see the [Agent and Signaling Configuration Reference](./configuration); if a connection fails, see [Troubleshooting and FAQ](./troubleshooting).
