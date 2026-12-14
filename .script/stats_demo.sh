#!/usr/bin/env bash
# Start the SOCKS server, a random client simulator and the admin client in
# the foreground. Meant to be run inside the dev container (see `make stats`).
set -euo pipefail

# Keep path resolution relative: the container runs as the host UID, which
# may not be allowed to traverse the absolute home directory path even though
# the working directory is already inside the mounted repository.
SCRIPT_PATH="${BASH_SOURCE[0]#"$PWD/"}"
cd -- "$(dirname -- "$SCRIPT_PATH")/.."

SERVER_BIN="out/server"
CLIENT_BIN="out/client"
SIMULATOR=".script/client_sim.py"

SOCKS_HOST="${SOCKS_HOST:-127.0.0.1}"
SOCKS_PORT="${SOCKS_PORT:-1080}"
ADMIN_HOST="${ADMIN_HOST:-127.0.0.1}"
ADMIN_PORT="${ADMIN_PORT:-1081}"

SIM_USER="${SIM_USER:-username}"
SIM_PASS="${SIM_PASS:-password}"
ADMIN_USER="${ADMIN_USER:-monitor}"
ADMIN_PASS="${ADMIN_PASS:-monitor}"
SIM_WORKERS="${SIM_WORKERS:-6}"

for file in "$SERVER_BIN" "$CLIENT_BIN" "$SIMULATOR"; do
  if [[ ! -e "$file" ]]; then
    echo "missing $file; run 'make all' first" >&2
    exit 1
  fi
done

LOG_DIR="$(mktemp -d "${TMPDIR:-/tmp}/stats-demo.XXXXXX")"
SERVER_LOG="$LOG_DIR/server.log"
SIM_LOG="$LOG_DIR/simulator.log"

SERVER_PID=""
SIM_PID=""

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  set +e
  if [[ -n "$SIM_PID" ]]; then
    kill "$SIM_PID" 2>/dev/null
    wait "$SIM_PID" 2>/dev/null
  fi
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null
    wait "$SERVER_PID" 2>/dev/null
  fi
  if [[ "$status" -ne 0 && -s "$SERVER_LOG" ]]; then
    echo "--- server output ---" >&2
    cat "$SERVER_LOG" >&2
  fi
  rm -rf "$LOG_DIR"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

"$SERVER_BIN" \
  -l "$SOCKS_HOST" -p "$SOCKS_PORT" \
  -L "$ADMIN_HOST" -P "$ADMIN_PORT" \
  -u "$SIM_USER:$SIM_PASS" \
  -u "$ADMIN_USER:$ADMIN_PASS:MONITOR" \
  >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!

wait_for_port() {
  local port="$1"
  local attempt
  for attempt in $(seq 1 50); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      echo "server exited during startup" >&2
      exit 1
    fi
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "timed out waiting for port $port" >&2
  exit 1
}

# The admin listener is started after the SOCKS listener, so waiting for it
# also confirms the proxy is ready without creating a stray SOCKS session.
wait_for_port "$ADMIN_PORT"

# Copy the simulator to /tmp before invoking python: the container runs as the
# host UID and cannot traverse /home/ubuntu when python resolves the script
# path to an absolute one.
SIM_PATH="$LOG_DIR/client_sim.py"
cp -- "$SIMULATOR" "$SIM_PATH"

python3 "$SIM_PATH" \
  --host "$SOCKS_HOST" --port "$SOCKS_PORT" \
  --user "$SIM_USER" --password "$SIM_PASS" \
  --workers "$SIM_WORKERS" \
  >"$SIM_LOG" 2>&1 &
SIM_PID=$!

sleep 0.2
if ! kill -0 "$SIM_PID" 2>/dev/null; then
  echo "client simulator failed to start" >&2
  cat "$SIM_LOG" >&2
  exit 1
fi

echo "SOCKS proxy: $SOCKS_HOST:$SOCKS_PORT"
echo "Simulator:   $SIM_WORKERS workers using $SIM_USER / $SIM_PASS"
echo "Admin login: $ADMIN_USER / $ADMIN_PASS"
echo "Press the client's Exit button to stop everything."

"$CLIENT_BIN"
