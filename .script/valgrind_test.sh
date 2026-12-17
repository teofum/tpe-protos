#!/usr/bin/env bash
# Run the server and monitor client drivers under valgrind.
set -euo pipefail

SCRIPT_PATH="${BASH_SOURCE[0]#"$PWD/"}"
cd -- "$(dirname -- "$SCRIPT_PATH")/.."

SERVER_REPORT="valgrind-server.log"
CLIENT_REPORT="valgrind-client.log"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/valgrind-drivers.XXXXXX")"
trap 'rm -rf -- "$TMP_DIR"' EXIT

# The container may run as a host UID that cannot traverse the mount's home
# directory, so run the Python drivers from /tmp with paths relative to cwd.
cp .script/valgrind_server_driver.py "$TMP_DIR/server_driver.py"
cp .script/valgrind_client_driver.py "$TMP_DIR/client_driver.py"

rm -f -- "$SERVER_REPORT" "$CLIENT_REPORT"

python3 "$TMP_DIR/server_driver.py" out/server "$SERVER_REPORT"
python3 "$TMP_DIR/client_driver.py" out/server out/client "$CLIENT_REPORT"

status=0
for report in "$SERVER_REPORT" "$CLIENT_REPORT"; do
  if [[ ! -f "$report" ]]; then
    echo "missing valgrind report: $report" >&2
    exit 1
  fi
  if ! grep -q "ERROR SUMMARY: 0 errors from 0 contexts" "$report"; then
    echo "valgrind reported errors in $report" >&2
    status=1
  fi
done

echo "valgrind reports written to $SERVER_REPORT and $CLIENT_REPORT"
exit "$status"
