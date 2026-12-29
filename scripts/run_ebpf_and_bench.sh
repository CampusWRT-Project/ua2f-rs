#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release/uarf-core"
LOG_DIR="$(mktemp -d)"
export TMPDIR="$LOG_DIR"
export UARF_LAB_OWNER_DIR="$LOG_DIR/owned-netns"
EBPF_OBJ="${1:-${CARGO_TARGET_DIR:-$ROOT/uarf-ebpf/target}/bpfel-unknown-none/release/uarf-ebpf}"
STATS="$LOG_DIR/stage2.json"
SRV_PID=""
UARF_PID=""

cleanup() {
  if [ -n "$UARF_PID" ]; then
    kill -TERM "$UARF_PID" 2>/dev/null || true
    wait "$UARF_PID" 2>/dev/null || true
    UARF_PID=""
  fi
  if [ -n "$SRV_PID" ]; then
    kill -TERM "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
    SRV_PID=""
  fi
  if [[ -d "$UARF_LAB_OWNER_DIR" ]]; then
    bash "$ROOT/scripts/lab_netns.sh" down || exit 1
  fi
  rm -rf "$LOG_DIR"
}
trap cleanup EXIT
python3 "$ROOT/scripts/verify_ebpf.py" "$EBPF_OBJ"
sha256sum "$EBPF_OBJ"
stage2=(--ebpf "$EBPF_OBJ" --ebpf-iface lan0 --ebpf-dir ingress --stats-file "$STATS" --stats-interval 1)

echo "========================================================="
echo "[1/3] E2E Verification (TC-01..TC-05) with eBPF TC + NFQ"
echo "========================================================="
bash "$ROOT/scripts/lab_netns.sh" up
ip netns exec ns_router nft -f "$ROOT/scripts/lab_nftables.nft"

ip netns exec ns_server python3 "$ROOT/scripts/echo_server.py" 8080 >"$LOG_DIR/uarf_echo_ebpf.log" 2>&1 &
SRV_PID=$!
ip netns exec ns_router "$BIN" --no-bypass-intranet "${stage2[@]}" -v >"$LOG_DIR"/uarf_ebpf_e2e.log 2>&1 &
UARF_PID=$!

python3 "$ROOT/scripts/verify_e2e.py" "$UARF_PID" --stage2 "$STATS" "$EBPF_OBJ"

echo "--- nft ruleset counters (eBPF + NFQ) ---"
ip netns exec ns_router nft list chain inet uarf_lab postrouting_mangle

kill -TERM "$UARF_PID" 2>/dev/null || true
wait "$UARF_PID" 2>/dev/null || true
UARF_PID=""
kill -TERM "$SRV_PID" 2>/dev/null || true
wait "$SRV_PID" 2>/dev/null || true
SRV_PID=""
echo "--- uarf-core log (eBPF + NFQ) ---"
cat "$LOG_DIR"/uarf_ebpf_e2e.log

run_bench_mode() {
  local label="$1"
  shift
  echo ""
  echo "========================================================="
  echo "[TC-06 Benchmark] Mode: $label"
  echo "========================================================="
  bash "$ROOT/scripts/lab_netns.sh" down
  rm -f "$STATS"
  bash "$ROOT/scripts/lab_netns.sh" up
  ip netns exec ns_router nft -f "$ROOT/scripts/lab_nftables.nft"

  ip netns exec ns_server python3 "$ROOT/scripts/benchmark_tc06.py" server 8080 >"$LOG_DIR/uarf_bench_srv.log" 2>&1 &
  SRV_PID=$!
  ip netns exec ns_router "$BIN" --no-bypass-intranet "$@" >"$LOG_DIR/uarf_bench_core.log" 2>&1 &
  UARF_PID=$!
  local verify=("$UARF_PID" --ready)
  if (( $# )); then verify+=(--stage2 "$STATS" "$EBPF_OBJ"); fi
  python3 "$ROOT/scripts/verify_e2e.py" "${verify[@]}"

  echo -n "  [1 KiB]  "
  ip netns exec ns_client python3 "$ROOT/scripts/benchmark_tc06.py" client 10.10.2.2 8080 /1k 128 20
  echo -n "  [64 KiB] "
  ip netns exec ns_client python3 "$ROOT/scripts/benchmark_tc06.py" client 10.10.2.2 8080 /64k 128 10
  echo -n "  [Proc]   "
  python3 "$ROOT/scripts/benchmark_tc06.py" metrics "$UARF_PID"

  python3 "$ROOT/scripts/verify_e2e.py" "${verify[@]}"
  kill -TERM "$UARF_PID" 2>/dev/null || true
  wait "$UARF_PID" 2>/dev/null || true
  UARF_PID=""
  kill -TERM "$SRV_PID" 2>/dev/null || true
  wait "$SRV_PID" 2>/dev/null || true
  SRV_PID=""
  cat "$LOG_DIR/uarf_bench_core.log"
}

run_bench_mode "Pure NFQUEUE (Stage 1)"
run_bench_mode "eBPF TC Fast-Path + NFQUEUE (Stage 2)" "${stage2[@]}"
