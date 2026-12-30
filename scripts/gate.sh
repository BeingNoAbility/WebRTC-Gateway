#!/usr/bin/env bash
# Local machine gate: mirrors .github/workflows/ci.yml (job "test-and-build").
# Single source of truth for the pre-PR command list referenced by AGENTS.md.
#
# Usage:
#   scripts/gate.sh                       # fast gate (everything except online npm audit & Chrome CDP E2E)
#   scripts/gate.sh --full                # full CI parity: adds npm audit (web/docs) & Chrome CDP E2E
#   scripts/gate.sh --full --offline      # full local tests without network vulnerability audits
#   scripts/gate.sh --full --cross-engine # also runs Playwright Chromium + Firefox + WebKit smoke suite
set -euo pipefail

cd "$(dirname "$0")/.."

FULL=0
OFFLINE=0
CROSS_ENGINE=0
for arg in "$@"; do
  case "$arg" in
    --full)
      FULL=1
      ;;
    --offline)
      OFFLINE=1
      ;;
    --cross-engine)
      CROSS_ENGINE=1
      ;;
    *)
      echo "ERROR: unknown argument '$arg' (usage: scripts/gate.sh [--full] [--offline] [--cross-engine])" >&2
      exit 2
      ;;
  esac
done

step() { printf '\n==> %s\n' "$*"; }

SKIPPED_TOOLS=()
GOBIN_DIR="$(go env GOBIN)"
GOPATH_BIN="$(go env GOPATH)/bin"
COVER_FILE="$(mktemp "${TMPDIR:-/tmp}/webrtc-gw-cover.XXXXXX.out")"
trap 'rm -f "$COVER_FILE"' EXIT

find_go_tool() {
  local name="$1"
  if command -v "$name" >/dev/null 2>&1; then
    printf '%s\n' "$name"
  elif [ -n "$GOBIN_DIR" ] && [ -x "${GOBIN_DIR}/${name}" ]; then
    printf '%s\n' "${GOBIN_DIR}/${name}"
  elif [ -x "${GOPATH_BIN}/${name}" ]; then
    printf '%s\n' "${GOPATH_BIN}/${name}"
  fi
}

run_go_analyzer() {
  local name="$1"
  local install_pkg="$2"
  local bin=""
  bin="$(find_go_tool "$name")"
  if [ -n "$bin" ]; then
    "$bin" ./...
  elif [ "${CI:-}" = "true" ] || [ "${CI:-}" = "1" ]; then
    echo "ERROR: ${name} is required in CI but not installed (install via: go install ${install_pkg})" >&2
    exit 1
  else
    echo "WARN: ${name} is not installed; skipping (CI enforces this — install via: go install ${install_pkg})" >&2
    SKIPPED_TOOLS+=("$name")
  fi
}

step "CHANGELOG drift check (warning only)"
node scripts/check-changelog-drift.mjs

step "Release hygiene & version parity"
node scripts/verify-release-hygiene.mjs
node --test test/hygiene/release_hygiene.test.mjs

step "Shell script static check (shellcheck)"
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck scripts/gate.sh scripts/docker-healthcheck.sh scripts/git-hooks/pre-commit scripts/git-hooks/pre-push
elif [ "${CI:-}" = "true" ] || [ "${CI:-}" = "1" ]; then
  echo "ERROR: shellcheck is required in CI but not installed" >&2
  exit 1
else
  echo "WARN: shellcheck is not installed; skipping (CI enforces this)" >&2
  SKIPPED_TOOLS+=("shellcheck")
fi

step "Web frontend typecheck, lint & build"
if [ ! -d web/node_modules ]; then
  npm --prefix web ci
fi
if [ "$FULL" -eq 1 ]; then
  if [ "$OFFLINE" -eq 1 ]; then
    echo "INFO: skipping web npm audit (--offline)"
    SKIPPED_TOOLS+=("web-npm-audit")
  else
    npm --prefix web audit --audit-level=high
  fi
fi
npm --prefix web run lint
npm --prefix web run build
if [ -n "$(git ls-files web/dist)" ]; then
  echo "ERROR: web/dist must not be tracked in Git (build-time embedding rule)"
  exit 1
fi

step "Web unit tests & Go Signaling Conformance"
npm --prefix web test
node --test test/conformance/signaling_conformance.test.mjs

step "Docs lint & build"
if [ ! -d docs/node_modules ]; then
  npm --prefix docs ci
fi
if [ "$FULL" -eq 1 ]; then
  if [ "$OFFLINE" -eq 1 ]; then
    echo "INFO: skipping docs npm audit (--offline)"
    SKIPPED_TOOLS+=("docs-npm-audit")
  else
    npm --prefix docs audit --audit-level=high
  fi
fi
npm --prefix docs run docs:lint
npm --prefix docs run docs:build

step "Go formatting & static analysis"
unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
  echo "Files not gofmt formatted:"
  echo "$unformatted"
  exit 1
fi
GL_BIN="$(find_go_tool "golangci-lint")"
if [ -n "$GL_BIN" ]; then
  if ! "$GL_BIN" --version 2>&1 | grep -Eq 'version[[:space:]]+2\.'; then
    echo "WARN: found golangci-lint (${GL_BIN}) but it is not v2; ignoring (install v2.16.0)" >&2
    GL_BIN=""
  fi
fi
if [ -n "$GL_BIN" ]; then
  "$GL_BIN" run --config .golangci.yml
elif [ "${CI:-}" = "true" ] || [ "${CI:-}" = "1" ]; then
  echo "ERROR: golangci-lint v2.16.0 is required in CI but not installed" >&2
  exit 1
else
  echo "WARN: golangci-lint v2 is not installed; falling back to go vet + staticcheck/gosec (install v2.16.0 for full CI parity)" >&2
  SKIPPED_TOOLS+=("golangci-lint")
  go vet ./...
  go vet -tags embedweb ./...
  run_go_analyzer "staticcheck" "honnef.co/go/tools/cmd/staticcheck@v0.8.2"
  run_go_analyzer "gosec" "github.com/securego/gosec/v2/cmd/gosec@v2.30.0"
fi
if [ "$OFFLINE" -eq 1 ]; then
  echo "INFO: skipping govulncheck (--offline)"
  SKIPPED_TOOLS+=("govulncheck")
else
  run_go_analyzer "govulncheck" "golang.org/x/vuln/cmd/govulncheck@v1.10.0"
fi

step "Go unit & integration tests (-race -short -shuffle=on -tags embedweb)"
go test -race -short -shuffle=on -tags embedweb -coverprofile="$COVER_FILE" ./...

step "Code budget, complexity & coverage ratchet"
RATCHET_ARGS=(--go-coverprofile "$COVER_FILE")
if [ -n "$GL_BIN" ] || [ "${CI:-}" = "true" ] || [ "${CI:-}" = "1" ]; then
  RATCHET_ARGS+=(--strict-go-lint)
fi
node scripts/check-code-ratchet.mjs "${RATCHET_ARGS[@]}"
node --test test/hygiene/code_ratchet.test.mjs

step "Go fuzz smoke tests"
for pkg in ./pkg/protocol ./pkg/proxy ./pkg/signaling ./pkg/agent; do
  fuzz_tests=$(go test -list '^Fuzz' "$pkg" 2>/dev/null | grep '^Fuzz' || true)
  for ft in $fuzz_tests; do
    go test -run='^$' -fuzz="^${ft}\$" -fuzztime=20000x "$pkg"
  done
done

step "Benchmarks compile"
go test -c -o /dev/null ./test

step "Build Agent & Embedded Signal binaries (make build)"
make build

step "Verify embedded web.DistFS asset completeness"
embedded_files=$(go list -f '{{range .EmbedFiles}}{{println .}}{{end}}' -tags embedweb ./web)
if [ ! -f web/dist/__p2p_gw__/manifest.json ]; then
  echo "ERROR: web/dist/__p2p_gw__/manifest.json is missing"
  exit 1
fi
node -e '
  const fs = require("node:fs");
  const manifest = JSON.parse(fs.readFileSync("web/dist/__p2p_gw__/manifest.json", "utf8"));
  const embedded = new Set(process.argv[1].trim().split(/\r?\n/).filter(Boolean));
  const required = ["dist/index.html", "dist/favicon.svg", "dist/__p2p_gw__/bridge.html", "dist/__p2p_gw__/manifest.json"];
  for (const rel of Object.values(manifest)) {
    if (typeof rel === "string") required.push("dist/" + rel.replace(/^\/+/, ""));
  }
  const missing = required.filter((f) => !embedded.has(f));
  if (missing.length > 0) {
    console.error("ERROR: missing embedded assets in web.DistFS:", missing.join(", "));
    process.exit(1);
  }
' "$embedded_files"

step "Docs Config Generator <-> Go (-check) parity tests"
SIGNAL_BIN="$PWD/bin/signal" AGENT_BIN="$PWD/bin/agent" node --test test/docs/*.test.mjs

if [ "$FULL" -eq 1 ]; then
  step "Unified Chrome CDP browser E2E suite (embedded web.DistFS)"
  SIGNAL_BIN="$PWD/bin/signal" AGENT_BIN="$PWD/bin/agent" node --test --test-timeout=120000 test/e2e/browser_suite.test.mjs
fi

if [ "$CROSS_ENGINE" -eq 1 ]; then
  step "Cross-engine Playwright smoke & Phase 1 regression suites (Chromium + Firefox + WebKit)"
  REQUIRE_CROSS_ENGINE=1 SIGNAL_BIN="$PWD/bin/signal" AGENT_BIN="$PWD/bin/agent" node --test --test-timeout=180000 test/e2e/cross_engine_smoke.test.mjs test/e2e/phase1_cross_engine.test.mjs
fi

if [ "${#SKIPPED_TOOLS[@]}" -gt 0 ]; then
  printf '\nAll executed gate checks passed (WARN: skipped CI checks: %s).\n' "${SKIPPED_TOOLS[*]}"
else
  printf '\nAll gate checks passed.\n'
fi
