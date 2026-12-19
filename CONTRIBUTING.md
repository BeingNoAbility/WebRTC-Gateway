# Contributing to WebRTC Gateway

Welcome! This guide covers local development setup, debugging loops, common change touchpoints, governance rules, and strict quality gates for contributors. AI coding agents should start at [AGENTS.md](AGENTS.md).

> 中文速览：请先阅读 [核心原则 (CONSTITUTION)](docs/CONSTITUTION.md)、[审查清单 (REVIEW_GUIDELINES)](docs/REVIEW_GUIDELINES.md) 与 [设计边界与架构权衡 (DESIGN_TRADEOFFS)](docs/DESIGN_TRADEOFFS.md)。所有 PR（无论人工还是 AI 辅助）均须通过本地门禁 `scripts/gate.sh`（涉及协议、信令、鉴权或沙箱时运行 `scripts/gate.sh --full`）与双语文档强校验。

---

## 1. Prerequisites and Local Setup

| Toolchain | Version | Used For |
| :--- | :--- | :--- |
| **Go** | `1.26+` | `cmd/agent`, `cmd/signal`, `pkg/*`, Go unit/race/fuzz/E2E tests |
| **Node.js** | `24 LTS+` | Web TypeScript build (`esbuild`), native `node --test`, conformance, docs (`VitePress`) |
| **Chrome / Chromium / Edge** | Current stable | Optional locally; required for `scripts/gate.sh --full` CDP browser E2E |
| **`staticcheck` & `gosec`** *(recommended)* | Latest | Run in CI; `scripts/gate.sh` runs them when present on `PATH`/`GOPATH/bin` and skips them silently if absent |

Install dependencies, optional CI-parity static analyzers, and repository git hooks once after cloning:

```bash
npm --prefix web ci
npm --prefix docs ci
git config core.hooksPath scripts/git-hooks

# Optional but recommended so local scripts/gate.sh matches CI static checks
go install honnef.co/go/tools/cmd/staticcheck@latest
go install github.com/securego/gosec/v2/cmd/gosec@latest
go install golang.org/x/vuln/cmd/govulncheck@latest
```

---

## 2. Common Development Commands and Local Debugging

All primary build and verification entry points are defined in [Makefile](Makefile) and [scripts/gate.sh](scripts/gate.sh):

```bash
# Build frontend (web/dist) and Go binaries (bin/agent, bin/signal with -tags embedweb)
make build

# Run fast local machine gate (mirrors CI: hygiene, web build/tests, conformance, docs, static checks, go test -race, build)
scripts/gate.sh

# Run full machine gate including headless Chrome CDP E2E against embedded bin/signal
scripts/gate.sh --full
```

### Targeted Test Commands

```bash
# Inspect live Go test inventory or run a single Go test with race detector
go test -list . ./...
go test -race -v -run TestName ./pkg/mux

# Run web TypeScript build and unit/vector tests (or filter by test name)
npm --prefix web run build && npm --prefix web test
node --test --test-name-pattern "Accept-Language" test/web/sw_csp_headers.test.mjs

# Run black-box Go signaling conformance suite
node --test test/conformance/signaling_conformance.test.mjs

# Run Chrome CDP browser E2E directly against built binaries
SIGNAL_BIN="$PWD/bin/signal" AGENT_BIN="$PWD/bin/agent" node --test test/e2e/browser_suite.test.mjs

# Lint and build bilingual VitePress docs
npm --prefix docs run docs:lint && npm --prefix docs run docs:build
```

### Fast Local Iteration & Browser Sandbox Debugging

1. **Frontend incremental watch**: Run `npm --prefix web run watch` while editing `web/src/` to rebuild `web/dist` automatically, then run `make build-signal` when refreshing the embedded `web.DistFS` binary.
2. **Loopback dev stack**: Start a local test pair without domains or certificates:
   ```bash
   SIGNAL_SECRET=dev-cluster-secret-16b ./bin/signal -addr 127.0.0.1:8888 -dev
   SIGNAL_SECRET=dev-cluster-secret-16b ACCESS_SECRET=change-me \
     ./bin/agent -id dev -signal ws://127.0.0.1:8888/ws -target http://127.0.0.1:8080
   ```
   Open `http://localhost:8888/#dev` in Chrome/Edge.
3. **Debugging Portal, Sandbox iframe, and Service Worker**:
   - Portal (`localhost:8888`) and Sandbox (`sbx-*.localhost:8888`) run in separate origins; switch DevTools console execution context between `top` (Portal) and the `appFrame` origin when inspecting logs.
   - When iterating on `web/src/sw/`, enable **Application → Service Workers → Update on reload** or inspect active workers at `chrome://inspect/#service-workers` to avoid stale SW state.

---

## 3. Common Change Touchpoints

Use this map to avoid missing cross-layer files that CI enforces:

| Change Category | Files / Suites That MUST Stay in Sync |
| :--- | :--- |
| **Wire protocol / mux** (`pkg/protocol`, `pkg/mux`) | `web/src/protocol/`, `test/fixtures/` golden vectors, `docs/guide/protocol-specification.md` (+ `docs/en/`), `scripts/gate.sh --full` |
| **CLI flags / YAML schema** (`pkg/config`, `cmd/*`) | `configs/*.example.yaml`, `docs/guide/agent-configuration.md` (+ `docs/en/`), `docs/.vitepress/theme/config-generator/` (`test/docs/config_generator.test.mjs`) |
| **Agent auth / proxy / state** (`pkg/agent`, `pkg/proxy`, `pkg/state`) | Obey Go lock ordering in [Architecture](docs/en/guide/architecture.md), add deterministic negative tests, `scripts/gate.sh --full` |
| **Signaling broker / HTTP routes** (`pkg/signaling`) | `test/conformance/signaling_conformance.test.mjs`, `docs/guide/deployment.md` / `security.md` (+ `docs/en/`), `scripts/gate.sh --full` |
| **Browser runtime** (`web/src/*`) | `test/web/*.test.mjs`, `test/e2e/browser_suite.test.mjs`, never track `web/dist/`, `scripts/gate.sh --full` |
| **Documentation** (`docs/`, `README*.md`) | Exact structural CN ↔ EN mirror (`npm --prefix docs run docs:lint && npm --prefix docs run docs:build`) |

---

## 4. Governance and Specification Map (Single Source of Truth)

Documentation is strictly layered so principles stay timeless and implementation specifics live in one authoritative place:

| Layer / Topic | Authoritative Document |
| :--- | :--- |
| **Core principles, change scope & Fail-Closed invariants** | [Constitution](docs/en/CONSTITUTION.md) ([中文](docs/CONSTITUTION.md)) |
| **First-principles PR / RFC review framework & sign-off matrix** | [Review Guidelines](docs/en/REVIEW_GUIDELINES.md) ([中文](docs/REVIEW_GUIDELINES.md)) |
| **Permanent non-goals, revisitable trade-offs & failure modes** | [Design Boundaries & Trade-offs](docs/en/DESIGN_TRADEOFFS.md) ([中文](docs/DESIGN_TRADEOFFS.md)) |
| **Current wire protocol, architecture, security & configuration** | [Guide Overview](docs/en/guide/index.md) ([中文](docs/guide/index.md)) |
| **RFC index, protocol continuity & minimal template** | [RFC Index & Process](docs/en/rfcs/index.md) ([中文](docs/rfcs/index.md)) |
| **Testing pyramid, negative-testing rules & manual matrix** | [Testing Strategy & Checklist](docs/en/TESTING_CHECKLIST.md) ([中文](docs/TESTING_CHECKLIST.md)) |
| **AI-assisted adversarial review & accountability standards** | [AI Development Guide](docs/en/AI_DEVELOPMENT_GUIDE.md) ([中文](docs/AI_DEVELOPMENT_GUIDE.md)) |
| **Documentation style, layering & bilingual sync** | [Style Guide](docs/en/STYLE_GUIDE.md) ([中文](docs/STYLE_GUIDE.md)) |
| **Tagging & release runbook** | [Release Checklist](docs/en/RELEASE_CHECKLIST.md) ([中文](docs/RELEASE_CHECKLIST.md)) |

---

## 5. Contribution Paths, Branching, and Strict Quality Bar

- **Direct PR vs Issue / RFC**: Open a PR directly for focused bug fixes, docs improvements, or test hardening. Open an Issue first for new generic flags or behavioral changes. Breaking redesigns or proposals revisiting a trade-off in `DESIGN_TRADEOFFS.md` MUST align direction in an Issue/Discussion first, then land an approved bilingual RFC under [docs/rfcs/](docs/rfcs/index.md) ([EN](docs/en/rfcs/index.md)).
- **Branching model**: Active development happens on `edge` (default PR target), integrates into `dev`, and merges into `main` for tagged releases (`main` is the repository default branch for browsing and `blob/main/` doc links). Open pull requests against `edge` unless coordinating a release hotfix.
- **Zero-compromise verification bar**: All submissions — human-written or AI-assisted — are held to the same strict standard: `scripts/gate.sh` (plus `--full` for core changes), mandatory deterministic negative tests against real modules for boundary/concurrency/resource/security fixes, cross-runtime & config parity, and exact bilingual doc sync (`docs:lint` `E7` is fatal). AI-assisted core changes MUST additionally satisfy [AI Development Guide](docs/en/AI_DEVELOPMENT_GUIDE.md).
- **Zero private data or build outputs**: Never commit real domains, private IPs (RFC 1918), `.env`, private keys, `file://` links, or `web/dist/` (use `example.com`, `*.example`, `192.0.2.x`, `198.51.100.x`).
- **Security disclosures**: Do not open public issues for exploitable vulnerabilities; follow [SECURITY.md](SECURITY.md) (including supported versions and documented out-of-scope boundaries).
