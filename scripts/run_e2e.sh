#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release/uarf-core"
LOG_DIR="$(mktemp -d)"
export TMPDIR="$LOG_DIR"
export UARF_LAB_OWNER_DIR="$LOG_DIR/owned-netns"
SRV_PID=""
UARF_PID=""

cleanup() {
  if [ -n "$UARF_PID" ]; then
    kill -TERM "$UARF_PID" 2>/dev/null || true
    wait "$UARF_PID" 2>/dev/null || true
  fi
  if [ -n "$SRV_PID" ]; then
    kill -TERM "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
  fi
  if [[ -d "$UARF_LAB_OWNER_DIR" ]]; then
    bash "$ROOT/scripts/lab_netns.sh" down || exit 1
  fi
  rm -rf "$LOG_DIR"
}
trap cleanup EXIT

bash "$ROOT/scripts/lab_netns.sh" up
ip netns exec ns_router nft -f "$ROOT/scripts/lab_nftables.nft"

ip netns exec ns_server python3 "$ROOT/scripts/echo_server.py" 8080 >"$LOG_DIR/uarf_echo.log" 2>&1 &
SRV_PID=$!
# The lab server is in 10/8. Prove the normal bypass before opting into inspection.
ip netns exec ns_router "$BIN" --bypass-intranet >"$LOG_DIR/bypass.log" 2>&1 &
UARF_PID=$!
python3 "$ROOT/scripts/verify_e2e.py" --bypass
kill -TERM "$UARF_PID"
wait "$UARF_PID"
UARF_PID=""
ip netns exec ns_router "$BIN" --no-bypass-intranet -v >"$LOG_DIR/uarf_core.log" 2>&1 &
UARF_PID=$!

python3 "$ROOT/scripts/verify_e2e.py" "$UARF_PID"

echo "=== nft ruleset counters ==="
ip netns exec ns_router nft list chain inet uarf_lab forward
ip netns exec ns_router nft list chain inet uarf_lab postrouting_mangle

kill -TERM "$UARF_PID" 2>/dev/null || true
wait "$UARF_PID" 2>/dev/null || true
UARF_PID=""

echo "=== uarf-core log ==="
cat "$LOG_DIR/uarf_core.log"
