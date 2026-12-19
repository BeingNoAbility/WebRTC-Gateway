#!/bin/sh
# CLI-aware POSIX container healthcheck for Dockerfile.server and Dockerfile.agent.
# Inspects PID 1's NUL-delimited /proc/1/cmdline (overridable via HEALTHCHECK_CMDLINE_FILE
# for deterministic unit tests) so CLI flag overrides (-addr, -tls-auto, -tls-cert, -tls-key,
# -metrics-addr, -config, -health-url) are forwarded faithfully to `-health`.
# Works under read_only: true, cap_drop: ALL, USER 10001:10001 with zero extra Alpine packages.
set -eu
set -f

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <server|agent>" >&2
  exit 2
fi

MODE="$1"
case "$MODE" in
  server|agent) ;;
  *)
    echo "unknown healthcheck mode: $MODE" >&2
    exit 2
    ;;
esac

CMDLINE_FILE="${HEALTHCHECK_CMDLINE_FILE:-/proc/1/cmdline}"
SERVER_BIN="${HEALTHCHECK_SERVER_BIN:-/app/server}"
AGENT_BIN="${HEALTHCHECK_AGENT_BIN:-/app/agent}"
LIVENESS_PID="${HEALTHCHECK_LIVENESS_PID:-1}"

run_probe() {
  if [ "$MODE" = "server" ]; then
    exec "$SERVER_BIN" -health "$@"
  fi

  # Agent mode: invoke `-health` if either env vars or PID 1 CLI flags configure an endpoint/config.
  if [ "$#" -gt 0 ] || [ -n "${HEALTH_URL:-}${METRICS_ADDR:-}${CONFIG_FILE:-}" ]; then
    set +e
    "$AGENT_BIN" -health "$@"
    rc=$?
    set -e
    if [ "$rc" -eq 0 ]; then
      exit 0
    fi
    if [ "$rc" -eq 2 ]; then
      kill -0 "$LIVENESS_PID"
      exit $?
    fi
    exit "$rc"
  fi

  kill -0 "$LIVENESS_PID"
  exit $?
}

if [ ! -r "$CMDLINE_FILE" ]; then
  run_probe
  exit $?
fi

tr '\0' '\n' < "$CMDLINE_FILE" | {
  set --
  idx=0
  pending=""
  skip_next=0
  while IFS= read -r arg || [ -n "$arg" ]; do
    if [ "$idx" -eq 0 ]; then
      idx=1
      continue
    fi
    if [ -n "$pending" ]; then
      set -- "$@" "$pending" "$arg"
      pending=""
      continue
    fi
    if [ "$skip_next" -eq 1 ]; then
      skip_next=0
      continue
    fi
    if [ "$arg" = "--" ]; then
      break
    fi
    case "$arg" in
      --*) norm="-${arg#--}" ;;
      *) norm="$arg" ;;
    esac
    if [ "$MODE" = "server" ]; then
      case "$norm" in
        -config|-addr|-tls-cert|-tls-key|-health-url)
          pending="$norm"
          ;;
        -config=*|-addr=*|-tls-cert=*|-tls-key=*|-health-url=*|-tls-auto|-tls-auto=*)
          set -- "$@" "$norm"
          ;;
        -static|-signal-secret|-node-secrets-file|-bound-keys-file|-portal-origin|-sandbox-origin|-max-ip-conns|-max-ip-msgs|-trusted-proxies|-client-ip-header|-metrics-addr|-ready-file|-log-level|-log-format)
          skip_next=1
          ;;
      esac
    else
      case "$norm" in
        -config|-metrics-addr|-health-url)
          pending="$norm"
          ;;
        -config=*|-metrics-addr=*|-health-url=*)
          set -- "$@" "$norm"
          ;;
        -id|-signal|-signal-secret|-access-secret|-identity-key|-state-file|-target|-dir|-file|-upstream-host|-proxy|-sni|-stun-servers|-turn-url|-turn-user|-turn-pass|-max-streams|-portal-url|-ready-file|-log-level|-log-format|-mint-link|-mint-path|-mint-max-conns|-revoke-cap)
          skip_next=1
          ;;
      esac
    fi
  done
  run_probe "$@"
}
