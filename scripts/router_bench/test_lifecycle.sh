#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lifecycle.sh"
for iface in . .. 'bad name' 'abcdefghijklmnop'; do
  if bash "$SCRIPT_DIR/run_router_bench.sh" --dry-run --lan-iface "$iface" >/dev/null 2>&1; then
    echo "FAIL: invalid LAN interface accepted" >&2
    exit 1
  fi
done
if bash "$SCRIPT_DIR/run_router_bench.sh" --dry-run --router-ip 192.0.2.256 >/dev/null 2>&1; then
  echo "FAIL: invalid router IPv4 address accepted" >&2
  exit 1
fi
TEST_DIR="$(mktemp -d)"
trap 'rm -rf "$TEST_DIR"' EXIT
export TEST_DIR
export COLLISION="" RUNNING=0 FAIL_RESTORE=0
log() { printf '%s\n' "$*"; }
rsh() {
    local code="$1"
    # Run the actual remote shell with every path and command confined to fixtures.
    code="${code//\/tmp\//$TEST_DIR/}"
    code="${code//\/etc\/config\/uarf/$TEST_DIR/config}"
    code="${code//\/etc\/init.d\/uarf/service_mock}"
    code="${code//\/proc\//$TEST_DIR/proc/}"
    bash -c '
        record() { echo "$*" >> "$TEST_DIR/actions"; }
        uci() { if [ "$COLLISION" = uci ]; then echo pending; fi; }
        pidof() { [ "$RUNNING" = 1 ]; }
        service_mock() { [ "$1" = running ] || record "$1"; }
        fw4() { record reload; [ "$FAIL_RESTORE" = 0 ]; }
        kill() { record "kill $*"; }
        ip() {
            case "$*" in
                "netns list") if [ "$COLLISION" = ns ]; then echo "ns_wan (id: 1)"; fi;;
                "-o link show") if [ "$COLLISION" = link ]; then echo "2: veth-wan@peer: UP"; fi;;
                "link add "*) [ "$COLLISION" != partial ] || return 1;;
                "netns identify "*) echo ns_wan;;
                *" del "*) record "$*";;
            esac
        }
        nft() {
            case "$*" in
                "list tables") if [ "$COLLISION" = table ]; then echo "table inet uarf_bench_dnat"; fi;;
                "list chain "*) if [ "$COLLISION" = rule ]; then echo uarf-bench-allow; fi;;
                "-a list "*) echo "\"uarf-bench-allow-${job##*.}\" # handle 9"; echo "\"uarf-bench-allow-${job##*.}-other\" # handle 8";;
                "delete "*) record "$*";;
            esac
        }
        eval "$1"
    ' _ "$code" | sed "s|$TEST_DIR/uarf-bench\.|/tmp/uarf-bench.|g"
}

printf 'original\n' > "$TEST_DIR/config"
touch "$TEST_DIR/actions" "$TEST_DIR/ua_bench_srv.pid"
if reserve_router; then echo 'FAIL: stale pid accepted'; exit 1; fi
rm "$TEST_DIR/ua_bench_srv.pid"
for COLLISION in ns link table rule uci; do
    if reserve_router; then echo "FAIL: collision accepted: $COLLISION"; exit 1; fi
done
COLLISION=""
[ -z "$JOB" ] && [ ! -s "$TEST_DIR/actions" ] && [ ! -d "$TEST_DIR/uarf-bench.lock" ] || exit 1
echo '[test_lifecycle] 6 preflight collisions, zero destructive calls'

# Failed backup must never apply an incomplete file.
mv "$TEST_DIR/config" "$TEST_DIR/saved"
if reserve_router 2>/dev/null; then echo 'FAIL: backup failure accepted'; exit 1; fi
release_router
mv "$TEST_DIR/saved" "$TEST_DIR/config"

# An upload failure leaves only an owned directory and a lock.
reserve_router
owned_router 'touch "$job/server"'
release_router
[ ! -s "$TEST_DIR/actions" ]
[ "$(<"$TEST_DIR/config")" = original ]

reserve_router
COLLISION=partial
if create_router_links; then echo 'FAIL: link failure ignored'; exit 1; fi
release_router
release_router
[ "$(<"$TEST_DIR/actions")" = 'netns del ns_wan' ]
COLLISION=""

for RUNNING in 0 1; do
    : > "$TEST_DIR/actions"
    reserve_router
    create_router_links
    owned_router 'touch "$job/forward" "$job/table" "$job/changed"
        echo benchmark > /etc/config/uarf
        cp /etc/config/uarf "$job/expected"
        echo "44 123" > "$job/server.pid"'
    # Simulate a recycled PID. No signal may be sent to the replacement.
    mkdir -p "$TEST_DIR/proc/44"
    printf '%021s456\n' '' > "$TEST_DIR/proc/44/stat"
    release_router
    [ "$(<"$TEST_DIR/config")" = original ]
    for action in 'netns del ns_wan' 'link del veth-wan' 'delete table inet uarf_bench_dnat' \
        'delete rule inet fw4 forward handle 9' stop reload; do
        [ "$(grep -Fxc "$action" "$TEST_DIR/actions")" = 1 ]
    done
    [ "$(grep -c '^start$' "$TEST_DIR/actions" || true)" = "$RUNNING" ]
    if grep -Eq 'kill|handle 8' "$TEST_DIR/actions"; then exit 1; fi
done

reserve_router
owned_router 'touch "$job/changed"'
FAIL_RESTORE=1
if release_router >"$TEST_DIR/failure"; then echo 'FAIL: restore failure ignored'; exit 1; fi
grep -q 'retained backup' "$TEST_DIR/failure"
[ -f "$TEST_DIR/${JOB##*/}/original" ]
FAIL_RESTORE=0
release_router

reserve_router
owned_router 'touch "$job/changed"'
echo external_commit > "$TEST_DIR/config"
if release_router >"$TEST_DIR/failure"; then echo 'FAIL: overwrote external edits'; exit 1; fi
[ "$(<"$TEST_DIR/config")" = external_commit ]
echo original > "$TEST_DIR/config"
release_router

# A TERM must not return to the test workload; EXIT performs exactly one cleanup.
set +e
bash -c 'source "$1/lifecycle.sh"; signal_log="$2"; cleanup() { echo restored >> "$signal_log"; }; install_cleanup_traps; kill -TERM $$; echo unsafe >> "$signal_log"' _ "$SCRIPT_DIR" "$TEST_DIR/signal"
status=$?
set -e
[ "$status" = 143 ]
[ "$(<"$TEST_DIR/signal")" = restored ]
echo '[test_lifecycle] backup, failed copy/restore, two runs and TERM passed'
