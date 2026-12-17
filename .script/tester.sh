#!/usr/bin/env bash
# Start the server and load tester in the background for one workload.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <short|ramp|persistent|combined|real-world>" >&2
  exit 2
fi
WORKLOAD="$1"
case "$WORKLOAD" in
  short|ramp|persistent|combined|real-world) ;;
  *)
    echo "unknown workload: $WORKLOAD" >&2
    exit 2
    ;;
esac

SCRIPT_PATH="${BASH_SOURCE[0]#"$PWD/"}"
cd -- "$(dirname -- "$SCRIPT_PATH")/.."

SERVER_BIN="out/server"
TESTER_BIN="out/tester"
CLIENT_BIN="out/client"
OUTPUT="${OUTPUT:-out/tester-${WORKLOAD}.csv}"
SERVER_LOG="${OUTPUT%.csv}.server.log"
mkdir -p "$(dirname "$OUTPUT")"

USERS=("user1:pass1" "user2:pass2" "user3:pass3")

for file in "$SERVER_BIN" "$TESTER_BIN"; do
  if [[ ! -x "$file" ]]; then
    echo "missing $file; run 'make all' first" >&2
    exit 1
  fi
done
if [[ "${WITH_CLIENT:-0}" == "1" && ! -x "$CLIENT_BIN" ]]; then
  echo "missing $CLIENT_BIN; run 'make all' first" >&2
  exit 1
fi

SERVER_ARGS=(-l 127.0.0.1 -p 1080 -L 127.0.0.1 -P 1081)
TESTER_ARGS=(
  -a 127.0.0.1 -p 1081
  --admin-user admin --admin-pass admin
  --socks-addr 127.0.0.1 --socks-port 1080
)
for user in "${USERS[@]}"; do
  SERVER_ARGS+=(-u "$user")
  TESTER_ARGS+=(-u "$user")
done
SERVER_ARGS+=(-u admin:admin:ADMIN)

SERVER_PID=""
TESTER_PID=""

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  set +e
  if [[ -n "$TESTER_PID" ]]; then
    kill "$TESTER_PID" 2>/dev/null
    wait "$TESTER_PID" 2>/dev/null
  fi
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null
    wait "$SERVER_PID" 2>/dev/null
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

"$SERVER_BIN" "${SERVER_ARGS[@]}" >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 50); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "server exited during startup" >&2
    cat "$SERVER_LOG" >&2
    exit 1
  fi
  if (exec 3<>/dev/tcp/127.0.0.1/1081) 2>/dev/null; then
    break
  fi
  sleep 0.1
done

"$TESTER_BIN" "${TESTER_ARGS[@]}" -w "$WORKLOAD" -o "$OUTPUT" &
TESTER_PID=$!
echo "workload: $WORKLOAD"
echo "csv: $OUTPUT"

if [[ "${WITH_CLIENT:-0}" == "1" ]]; then
  echo "monitor login: admin / admin"
  "$CLIENT_BIN"
  exit $?
fi

wait "$TESTER_PID"
rc=$?
TESTER_PID=""
exit "$rc"
