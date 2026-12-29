# ua2f-rs (UARF)

`ua2f-rs` (**UARF**) is a Rust + Aya eBPF HTTP `User-Agent` rewriter and L3/L4 packet normalizer for OpenWrt / Linux routers. It pairs a multi-queue NFQUEUE streaming HTTP/1.x DFA (`uarf-core`) with an eBPF `clsact` (`SchedClassifier`) fast-path (`uarf-ebpf`) to rewrite plaintext HTTP `User-Agent` headers in place, zero RFC 6864 IPID, normalize TTL and TCP SYN options, and optionally perform first-packet DPI desync without running a userspace proxy.

## Scope & Limitations

- **HTTPS traffic is out of scope for `User-Agent` rewriting**: `ua2f-rs` operates strictly on cleartext HTTP/1.x payloads at the packet layer and does **not** perform TLS MITM/decryption. Encrypted HTTPS/TLS streams are classified as non-HTTP (`ct mark = 43`) and handed off to fast-path forwarding (only L3/L4 header normalization and optional DPI desync apply).

- UA rewriting is enabled by default. Pass `--no-ua` to `uarf-core` to disable HTTP classification, replay tracking, UA rewriting and UA samples, even with `--ua` or `--stats-file`. Configured IP, TCP SYN and transport processing still applies.

## Build & Test

Run the daemon tests on Linux or in WSL with a Linux Rust toolchain.
The daemon uses Linux netlink and Unix file descriptors even with eBPF disabled.
The init and package checks use local fixtures and require no live router.

```bash
cargo test --workspace
cargo test --workspace --no-default-features
sh scripts/test_openwrt_init.sh
PYTHONDONTWRITEBYTECODE=1 python3 scripts/router_bench/test_verify_readiness.py
bash scripts/test_package_release.sh
node --test scripts/test_luci.js

# Build the Aya eBPF ELF (requires nightly-2025-12-01, rust-src and bpf-linker)
cargo run --locked -p xtask -- build-ebpf --release
python3 scripts/verify_ebpf.py openwrt/uarf/files/uarf-ebpf
python3 scripts/test_verify_ebpf.py

# Build the userspace NFQUEUE / eBPF loader daemon
cargo build -p uarf-core --release
```

## TC accounting and release pairing

ABI v3 pairs the little-endian classifier with its loader by SHA-256. Upgrade
or roll back both together. A mismatch disables TC, leaves queue handling in
userspace and reports degraded link health. The NFQUEUE-only build needs no
Aya object. The three per-CPU arrays hold configuration (40 bytes), scratch
space (264 bytes) and counters (184 bytes). HTTP templates and stream budgets
remain in userspace.

In stats schema 2, `ebpf.entered = ineligible + handled + deferred + dropped`
after draining traffic. Each eBPF counter also has an exact decimal string
under `ebpf.counters_u64`. A failed or inconsistent read yields nulls.
`packets_seen` retains its IPv4 TCP scope. `deferred` can include a successful
header update and a remaining stream obligation. Use `nfq.packets_received`
and `nfq.verdicts_sent` to measure queue delivery and verdicts separately.

Only a complete, linear, option-free IPv4 ACK can receive the ingress empty
hint. The firewall must verify original conntrack direction before consuming
it. `empty_fast_handled` counts nominations at TC. Packet marks keep the top
12 bits. Ordinary exits continue the classifier chain with −1.

## OpenWrt Packaging & CampusWRT-CI Integration

- The OpenWrt package definition, init script, default UCI config, hotplug hook, and prebuilt eBPF ELF live under [`openwrt/uarf`](openwrt/uarf).
- This repository is integrated as the core anti-detection engine inside [`CampusWRT-Project/CampusWRT-CI`](https://github.com/CampusWRT-Project/CampusWRT-CI), where `campusguard` orchestrates `nftables` queue dispatch, dual-WAN policy routing mark preservation, and LuCI telemetry around `uarf-core`.

## License

[MIT](LICENSE)
