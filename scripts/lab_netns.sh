#!/usr/bin/env bash
set -euo pipefail

# Each launcher supplies a fresh private directory. Record the namespace's
# kernel identity after successful creation, never just its reusable name.
owner="${UARF_LAB_OWNER_DIR:-${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}/uarf-lab-$UID}"
netns_root=/run/netns
names=(ns_client ns_router ns_server)

down() {
    [[ -d "$owner" && ! -L "$owner" && -O "$owner" ]] || return 0
    local ns expected actual
    for ns in "${names[@]}"; do
        [[ -f "$owner/$ns" ]] || continue
        expected="$(<"$owner/$ns")"
        if [[ -e "$netns_root/$ns" ]]; then
            actual="$(stat -Lc '%d:%i' "$netns_root/$ns")"
            if [[ "$actual" != "$expected" ]]; then
                echo "Refusing to remove replaced namespace $ns" >&2
                return 1
            fi
            ip netns del "$ns"
        fi
        rm -f "$owner/$ns"
    done
    rmdir "$owner"
}

case "${1:-up}" in
  up)
    for ns in "${names[@]}"; do
        if [[ -e "$netns_root/$ns" ]]; then
            echo "Refusing to replace existing namespace $ns" >&2
            exit 1
        fi
    done
    mkdir -m 700 "$owner"
    trap down EXIT
    for ns in "${names[@]}"; do
        ip netns add "$ns"
        stat -Lc '%d:%i' "$netns_root/$ns" > "$owner/$ns"
    done

    # Create both ends inside owned namespaces, including on partial failure.
    ip -n ns_client link add c-eth0 type veth peer name lan0 netns ns_router
    ip -n ns_server link add s-eth0 type veth peer name wan0 netns ns_router

    # 配置 ns_client
    ip -n ns_client link set lo up
    ip -n ns_client addr add 10.10.1.2/24 dev c-eth0
    ip -n ns_client link set c-eth0 up
    ip -n ns_client route add default via 10.10.1.1

    # 配置 ns_router（开启转发并关闭虚拟网卡校验和卸载，暴露真实校验和错误）
    ip -n ns_router link set lo up
    ip -n ns_router addr add 10.10.1.1/24 dev lan0
    ip -n ns_router addr add 10.10.2.1/24 dev wan0
    ip -n ns_router link set lan0 up
    ip -n ns_router link set wan0 up
    ip netns exec ns_router sysctl -w net.ipv4.ip_forward=1 >/dev/null
    ip netns exec ns_router ethtool -K lan0 tx off rx off >/dev/null 2>&1 || true
    ip netns exec ns_router ethtool -K wan0 tx off rx off >/dev/null 2>&1 || true

    # 配置 ns_server
    ip -n ns_server link set lo up
    ip -n ns_server addr add 10.10.2.2/24 dev s-eth0
    ip -n ns_server link set s-eth0 up
    ip -n ns_server route add default via 10.10.2.1
    ip netns exec ns_server ethtool -K s-eth0 tx off rx off >/dev/null 2>&1 || true

    trap - EXIT
    echo "[OK] 3-netns lab is up: client(10.10.1.2) <-> router <-> server(10.10.2.2)"
    ;;
  down)
    down
    echo "[OK] 3-netns lab cleaned up."
    ;;
  *)
    echo "Usage: $0 {up|down}"
    exit 1
    ;;
esac
