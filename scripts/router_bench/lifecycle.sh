#!/usr/bin/env bash
# Sourced by the runner and lifecycle tests. rsh executes on the selected router.
JOB=""
LOCK=/tmp/uarf-bench.lock

reserve_router() {
    local job
    job="$(rsh 'set -e
        pending=$(uci changes uarf)
        [ -z "$pending" ] && [ ! -e /tmp/campusguard/active_mode ] || exit 1
        namespaces=$(ip netns list)
        links=$(ip -o link show)
        tables=$(nft list tables)
        rules=$(nft list chain inet fw4 forward)
        if echo "$namespaces" | grep -Eq "^ns_wan([[:space:]]|$)" ||
           echo "$links" | grep -Eq ": veth-(wan|srv)[@:]" ||
           echo "$tables" | grep -qx "table inet uarf_bench_dnat" ||
           echo "$rules" | grep -q "uarf-bench-allow"; then exit 1; fi
        for path in /tmp/ua_bench_srv* /tmp/ua_bench_iperf3*; do
            if [ -e "$path" ] || [ -L "$path" ]; then exit 1; fi
        done
        if pidof uarf-core >/dev/null; then
            /etc/init.d/uarf running >/dev/null || exit 1
            running=1
        else
            running=0
        fi
        umask 077
        mkdir /tmp/uarf-bench.lock
        job=$(mktemp -d /tmp/uarf-bench.XXXXXX) || { rmdir /tmp/uarf-bench.lock; exit 1; }
        echo "$job" > /tmp/uarf-bench.lock/owner
        echo "$running" > "$job/running"
        echo "$job"')" || return 1
    [[ "$job" =~ ^/tmp/uarf-bench\.[A-Za-z0-9]{6}$ ]] || return 1
    JOB="$job"
    owned_router 'cp /etc/config/uarf "$job/original"
        cp "$job/original" "$job/expected"
        mkdir "$job/delta"'
}

owned_router() {
    [[ "$JOB" =~ ^/tmp/uarf-bench\.[A-Za-z0-9]{6}$ ]] || return 1
    rsh "set -e
        job='$JOB'
        [ \"\$(cat '$LOCK/owner')\" = \"\$job\" ] || exit 1
        $1"
}

# Record ownership on the router after each successful creation, so EXIT
# cleanup can recover even if setup failed partway through one SSH command.
create_router_links() {
    owned_router 'ip netns add ns_wan
        touch "$job/ns"
        ip link add veth-wan type veth peer name veth-srv
        touch "$job/link"
        ip link set veth-srv netns ns_wan
        ip -n ns_wan link set lo up
        ip -n ns_wan addr add 198.51.101.2/24 dev veth-srv
        ip -n ns_wan link set veth-srv up
        ip -n ns_wan route add default via 198.51.101.1
        ip addr add 198.51.101.1/24 dev veth-wan
        ip link set veth-wan up'
}

remove_forward_rules() {
    owned_router 'if [ -f "$job/forward" ]; then
        rules=$(nft -a list chain inet fw4 forward)
        for h in $(echo "$rules" | grep -F "\"uarf-bench-allow-${job##*.}\"" | sed -n "s/.*# handle \([0-9]*\)$/\1/p"); do
            nft delete rule inet fw4 forward handle "$h"
        done
        rm "$job/forward"
    fi'
}

start_router_servers() {
    owned_router 'start_server() {
        name="$1"
        shift
        ip netns exec ns_wan "$@" >"$job/$name.log" 2>&1 </dev/null &
        pid=$!
        start=$(cut -d " " -f 22 "/proc/$pid/stat")
        echo "$pid $start" > "$job/$name.pid"
    }
    start_server server "$job/server" --listen 198.51.101.2:18080 --listen 198.51.101.2:443
    if command -v iperf3 >/dev/null 2>&1; then
        start_server iperf3 iperf3 -s -B 198.51.101.2 -p 5201
    fi'
}

restore_router_config() {
    owned_router 'if [ -f "$job/changed" ]; then
        pending=$(uci changes uarf)
        [ -z "$pending" ] && [ ! -e /tmp/campusguard/active_mode ] || exit 1
        # Refuse to overwrite a configuration committed by another operator.
        cmp -s /etc/config/uarf "$job/expected" || exit 1
        if /etc/init.d/uarf running >/dev/null; then
            /etc/init.d/uarf stop >/dev/null
        fi
        if ! cmp -s "$job/original" "$job/expected"; then
            cp "$job/original" /etc/config/uarf
            cp "$job/original" "$job/expected"
        fi
        fw4 reload >/dev/null
        if [ "$(cat "$job/running")" = 1 ]; then
            /etc/init.d/uarf start >/dev/null
        fi
        rm "$job/changed"
    fi'
}

release_router() {
    [ -n "$JOB" ] || return 0
    local failed=0
    owned_router 'for name in server iperf3; do
        [ -f "$job/$name.pid" ] || continue
        read -r pid start < "$job/$name.pid"
        case "$pid" in ""|*[!0-9]*) exit 1;; esac
        if [ -r "/proc/$pid/stat" ] &&
           [ "$(cut -d " " -f 22 "/proc/$pid/stat")" = "$start" ] &&
           [ "$(ip netns identify "$pid")" = ns_wan ]; then
            exe=$(readlink "/proc/$pid/exe")
            case "$name:$exe" in
                "server:$job/server"|iperf3:*/iperf3) kill "$pid";;
                *) exit 1;;
            esac
        fi
        rm "$job/$name.pid"
    done' || failed=1
    remove_forward_rules || failed=1
    owned_router 'if [ -f "$job/table" ]; then
        nft delete table inet uarf_bench_dnat
        rm "$job/table"
    fi
    if [ -f "$job/link" ]; then
        ip link del veth-wan
        rm "$job/link"
    fi
    if [ -f "$job/ns" ]; then
        ip netns del ns_wan
        rm "$job/ns"
    fi' || failed=1
    restore_router_config || failed=1
    if [ "$failed" = 1 ]; then
        log "ERROR: cleanup incomplete, retained backup and ownership in $JOB"
        return 1
    fi
    owned_router 'rm -rf "$job"
        rm /tmp/uarf-bench.lock/owner
        rmdir /tmp/uarf-bench.lock' || return 1
    JOB=""
}

install_cleanup_traps() {
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
}
