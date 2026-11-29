---
layout: home

hero:
  name: "WebRTC Gateway"
  text: "Zero-Client Browser P2P Intranet Gateway"
  tagline: "Reach your intranet web apps, NAS consoles, and local files directly from a stock browser over end-to-end encrypted WebRTC without installing clients, extensions, or root certificates."
  image:
    src: /logo.svg
    alt: WebRTC Gateway Logo
  actions:
    - theme: brand
      text: Config Generator
      link: /en/guide/config-generator
    - theme: alt
      text: Quickstart
      link: /en/guide/quickstart
    - theme: alt
      text: GitHub
      link: https://github.com/BeingNoAbility/WebRTC-Gateway

features:
  - icon: 🌐
    title: Zero-Client Visitor Access
    details: Visitors open a link in Chrome, Edge, Safari, or Firefox — no VPN client, mobile app, browser extension, or custom root certificate needed.
  - icon: ⚡
    title: Direct End-to-End P2P Tunnel
    details: The signaling server only brokers connections; all application traffic flows directly over encrypted WebRTC between browser and intranet, with optional user-run TURN for symmetric NATs.
  - icon: 🔒
    title: Passwords Never Touch the Server
    details: Each Agent maintains a persistent identity key to block MITM impersonation, and visitor passwords are verified mutually inside the encrypted tunnel so the server never sees them.
  - icon: 🧩
    title: Transparent Proxy with Isolated Sandboxes
    details: Proxies existing HTTP, self-signed HTTPS, media range seeking, and WebSocket apps unmodified while isolating each app's cookies and browser storage inside a cross-site sandbox.
  - icon: 📂
    title: Safe Read-Only File & Folder Sharing
    details: Share a local directory or single large file with one option, blocking symlinks and dotfiles by default, plus revocable time- and path-scoped read-only share links.
  - icon: 🛡️
    title: Clean Deployment, Fail-Closed Defaults
    details: A single Go server binary embeds all frontend assets, runs in hardened containers with -check pre-flight validation, and pairs with an interactive config generator for both ends and reverse proxies.
---
