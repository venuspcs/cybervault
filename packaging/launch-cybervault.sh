#!/usr/bin/env bash
# CyberVault Linux Launcher
# Runs CyberVault as the logged-in user. The UI is a local web page opened in
# the user's browser, so no administrator password is needed to load it.
# (Running the GUI through pkexec as root also loses the desktop session and
# writes settings into /root, so elevation is never done at launch.)
# Picks the first free local port starting at 8765, because other apps
# (for example AIME on 8765/8766) may already hold the default port.
# Pass -port N to force a specific port. --no-elevate is accepted for compatibility.
set -uo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BIN="${SCRIPT_DIR}/CyberVault"

STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/cybervault"
mkdir -p "$STATE_DIR" 2>/dev/null || STATE_DIR="${TMPDIR:-/tmp}"
LOG="$STATE_DIR/cybervault.log"
RUN_DIR="${XDG_RUNTIME_DIR:-$STATE_DIR}"
PORT_FILE="$RUN_DIR/cybervault-$(id -u).port"

log() { printf '%s %s\n' "$(date '+%F %T')" "$*" >> "$LOG" 2>/dev/null || true; }

fail() {
  log "ERROR: $*"
  echo "CyberVault: $*" >&2
  if [[ -z "${CYBERVAULT_NO_NOTIFY:-}" ]] && command -v notify-send >/dev/null 2>&1; then
    notify-send -a CyberVault "CyberVault could not start" "$* (log: $LOG)" >/dev/null 2>&1 || true
  fi
  exit 1
}

port_busy() {
  python3 - "$1" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    s.bind(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(0)
finally:
    s.close()
sys.exit(1)
PY
}

is_cybervault() {
  curl -s -m 2 "http://127.0.0.1:$1/" 2>/dev/null | grep -q -i '<title>[^<]*CyberVault'
}

ARGS=()
WANT_PORT=""
NO_BROWSER=0
prev=""
for arg in "$@"; do
  if [[ "$prev" == "port" ]]; then WANT_PORT="$arg"; prev=""; continue; fi
  case "$arg" in
    --no-elevate|-no-elevate) continue ;;
    -port|--port) prev="port"; ARGS+=("$arg"); continue ;;
    -port=*|--port=*) WANT_PORT="${arg#*=}" ;;
    -no-browser|--no-browser) NO_BROWSER=1 ;;
  esac
  ARGS+=("$arg")
done

# Already running from an earlier launch? Just reopen its window.
if [[ -z "$WANT_PORT" && -r "$PORT_FILE" ]]; then
  OLD_PORT="$(cat "$PORT_FILE" 2>/dev/null || true)"
  if [[ "$OLD_PORT" =~ ^[0-9]+$ ]] && is_cybervault "$OLD_PORT"; then
    log "CyberVault already running on port $OLD_PORT; reopening it."
    if [[ "$NO_BROWSER" == "0" ]]; then
      (xdg-open "http://127.0.0.1:$OLD_PORT/" >/dev/null 2>&1 &)
    fi
    exit 0
  fi
fi

if [[ -n "$WANT_PORT" ]]; then
  PORT="$WANT_PORT"
  if port_busy "$PORT"; then
    fail "port $PORT is already in use by another program."
  fi
else
  PORT=""
  for p in $(seq 8765 8865); do
    if ! port_busy "$p"; then PORT="$p"; break; fi
  done
  [[ -n "$PORT" ]] || fail "no free local port between 8765 and 8865."
  ARGS+=("-port" "$PORT")
fi

printf '%s\n' "$PORT" > "$PORT_FILE" 2>/dev/null || true
log "Starting CyberVault on 127.0.0.1:$PORT as user $(id -un) (args: ${ARGS[*]})"

"$BIN" --no-elevate "${ARGS[@]}" >> "$LOG" 2>&1
rc=$?
rm -f "$PORT_FILE" 2>/dev/null || true
if [[ $rc -ne 0 ]]; then
  fail "CyberVault exited with code $rc. See $LOG"
fi
exit 0
