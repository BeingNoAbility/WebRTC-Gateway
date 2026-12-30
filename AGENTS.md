# AGENTS.md

Entry point for AI coding agents working in this repository (human contributors: see [CONTRIBUTING.md](CONTRIBUTING.md)). Keep this file concise, strictly enforced, and timeless; normative principles and current specs live in the linked single-source-of-truth documents.

**WebRTC Gateway** is a zero-client P2P intranet gateway: visitors use a standard browser to reach intranet HTTP / WebSocket services through end-to-end encrypted WebRTC DataChannels and a cross-site Service Worker sandbox, while the signaling server only brokers connections.

> 中文要点：始终遵守 `docs/CONSTITUTION.md`；按下方路由表按需阅读对应专题规范并同步全部关联触点；核心改动须经独立对抗审查（见 `docs/AI_DEVELOPMENT_GUIDE.md`）并运行 `scripts/gate.sh`（核心改动含 `--full`）；严守零数据中继、零客户端、应用中立、Fail-Closed 与双语文档对称，不得提交私密数据或 `web/dist`。

## Repository map

| Path | Responsibility |
| :--- | :--- |
| `VERSION`, `Makefile` | Single source of truth for release version and build/test entry points |
| `cmd/agent`, `cmd/signal` | Intranet Agent and authoritative Go Signaling Server entry points and CLI wiring |
| `pkg/config`, `pkg/state` | Strict schema-validated config/secret loading and single-writer atomic state persistence |
| `pkg/protocol`, `pkg/mux` | Binary wire framing/TLV codec, unified ordered multiplexed lanes (P2PMux V8) carrying HTTP and streaming WebSocket, and bounded flow control |
| `pkg/agent`, `pkg/proxy`, `pkg/signaling` | Endpoint identity, in-DTLS mutual auth, structured SDP synthesis, single-target HTTP/WS/static proxy & cookie isolation, and signaling broker |
| `web/src` | Browser Portal, hidden sandbox bridge, Service Worker fetch/HTML/decompression pipeline, compatibility patch, and TS protocol/crypto modules (built into gitignored `web/dist`, embedded via `-tags embedweb`) |
| `test/` | Go E2E/benchmarks, `node --test` web & hygiene suites, black-box signaling conformance, docs config-generator parity, and Chrome CDP browser E2E |
| `docs/` (+ `docs/en/`) | Bilingual VitePress documentation site (Chinese with strict English mirror), including living backlog `docs/TODO.md` |
| `scripts/` | Local machine gate (`gate.sh`), version bumper (`bump-version.mjs`), release hygiene verifier, and git hooks |

## Governance precedence & task-routed reading

Precedence: [Constitution](docs/CONSTITUTION.md) > [Review Guidelines](docs/REVIEW_GUIDELINES.md) > [Design Boundaries & Trade-offs](docs/DESIGN_TRADEOFFS.md). Exact wire constants, crypto parameters, and defaults live only in `docs/guide/`.

Always uphold `docs/CONSTITUTION.md`. For targeted changes, read only the documents matching your touchpoint and keep every listed artifact in sync:

| Area Touched | Read First | Must Keep in Sync & Verify |
| :--- | :--- | :--- |
| **Wire protocol / mux** (`pkg/protocol`, `pkg/mux`, `web/src/protocol`) | `docs/guide/protocol-specification.md`, `docs/guide/architecture.md` (lock order), `docs/REVIEW_GUIDELINES.md` | Go + TypeScript + `test/fixtures/` golden vectors; run `scripts/gate.sh --full` |
| **CLI flags / YAML config** (`pkg/config`, `cmd/*`) | `docs/guide/configuration.md`, `docs/CONSTITUTION.md` §3 | `configs/*.example.yaml`, `docs/guide/configuration.md` (+ `docs/en/`), and `docs/.vitepress/theme/config-generator/` (`test/docs/config_generator.test.mjs`) |
| **Agent auth / proxy / state** (`pkg/agent`, `pkg/proxy`, `pkg/state`) | `docs/guide/security.md`, `docs/guide/architecture.md` (lock order), `docs/DESIGN_TRADEOFFS.md` | Obey documented Go lock ordering; add deterministic negative tests; run `scripts/gate.sh --full` for auth/cookie/HTTP/WS changes |
| **Signaling server** (`pkg/signaling`, `cmd/signal`) | `docs/guide/security.md`, `docs/guide/deployment.md`, `docs/REVIEW_GUIDELINES.md` | Pass `test/conformance/signaling_conformance.test.mjs` and `scripts/gate.sh --full` |
| **Browser runtime** (`web/src/portal`, `bridge`, `sw`, `patch`) | `docs/guide/architecture.md`, `docs/guide/security.md`, `docs/guide/browser-compatibility.md` | Never track `web/dist/`; run `npm --prefix web run build && npm --prefix web test` and `scripts/gate.sh --full` |
| **Docs / Governance / RFCs / Backlog** (`docs/`, `README*.md`) | `docs/STYLE_GUIDE.md`, `docs/TODO.md` (and `docs/rfcs/index.md` for RFCs) | Bilingual CN ↔ EN mirror parity (`npm --prefix docs run docs:lint && npm --prefix docs run docs:build`); prune completed items & record newly deferred debt in `docs/TODO.md` (+ `docs/en/`) |
| **Release / Version bump** | `docs/RELEASE_CHECKLIST.md`, `docs/STYLE_GUIDE.md`, `docs/TODO.md` | Prune finished backlog items, commit detailed technical bodies first, use `node scripts/bump-version.mjs <X.Y.Z>`, update `CHANGELOG.md` & `docs/RELEASE_NOTES.md` (one-line user-facing bullets linking commits), run `scripts/gate.sh --full` |

## Machine gate & AI accountability

Run `scripts/gate.sh` before every commit/PR (mirrors `.github/workflows/ci.yml`: release hygiene & `v5.2.0` sunset fuse, `shellcheck`, `oxlint` & strict web build/`node --test`, signaling conformance, bilingual doc lint & VitePress build, `golangci-lint` v2 & `govulncheck`, `go test -race -short -shuffle=on -tags embedweb`, `.code-ratchet.json` SLOC/complexity/coverage ratchet, fuzz smoke, `make build`, and config-generator parity). Run `scripts/gate.sh --full` for protocol, signaling, auth, proxy, or browser sandbox changes to include headless Chrome CDP E2E against embedded binaries (add `--cross-engine` for 3-engine Playwright smoke). Enable git hooks via `git config core.hooksPath scripts/git-hooks`.

For core transport, crypto/auth, concurrency, signaling, or sandbox changes, also meet the substantive standards in [AI Development Guide](docs/AI_DEVELOPMENT_GUIDE.md) (independent adversarial review + deterministic negative tests + line-by-line human review).

## Hard rules (MUST / MUST NOT)

1. **Zero data relay & honest E2E**: signaling MUST NOT relay, buffer, or inspect application data, and MUST NOT carry offline-crackable password verifiers or data-plane session handles. User-run TURN forwarding opaque encrypted ciphertext is the only allowed relay fallback.
2. **Zero client**: visitors MUST NOT need native clients, browser extensions, custom root CAs, or experimental flags; use standard Web Platform APIs only.
3. **Pure pipe & application-agnostic**: MUST NOT hardcode behavior for specific applications, paths, or proprietary headers, and MUST NOT bundle business application UIs or in-process app plugins. Fix gaps at the RFC / W3C layer or compose downstream via standard HTTP/WS boundaries.
4. **Fail-Closed security invariants**: MUST NOT relax any Fail-Closed invariant in `docs/CONSTITUTION.md` §3. Any downgrade or compatibility flag MUST default to off and document its boundary.
5. **Change scope, architectural minimalism & living backlog**: minimal does not mean ad-hoc call-site patches, nor speculative over-defense. Fix low-impact root causes cleanly within existing module boundaries; for contract-breaking or wide cross-layer redesigns, apply a minimal localized fix with a searchable `TODO(major):` (compromise + target redesign) and require an approved RFC in `docs/rfcs/` before breaking changes. Whenever a PR completes or defers a tracked refactoring/ops/UX item, MUST add or remove it in `docs/TODO.md` (+ `docs/en/TODO.md`) in the same PR.
6. **No private data or build outputs**: MUST NOT commit real domains, private IPs (RFC 1918), node IDs, `.env`, private keys, `file://` links, or `web/dist/`. Use `example.com`, `*.example`, `192.0.2.x`, `198.51.100.x`.
7. **Deterministic negative tests**: fixes for boundary, concurrency, resource, or security issues MUST include deterministic negative tests against real modules (no duplicated logic stubs or unconstrained `sleep`) that fail on unfixed code.
8. **Cross-runtime, conformance & bilingual parity**: wire protocol changes MUST update Go, TypeScript, and golden vectors together; signaling changes MUST pass the black-box conformance suite; editing `docs/X.md` MUST update `docs/en/X.md` (`README.md` ↔ `README_en.md`) in the same PR with identical heading, code-block, and Mermaid counts (`docs:lint` `E7` is fatal).
