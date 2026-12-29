#![no_std]

/// Connmark states shared between nftables, uarf-core (NFQUEUE), and uarf-ebpf (TC).
///
/// - `0`  (`Unclassified`): newly established TCP flow, withheld from flowtable offload.
/// - `43` (`NotHttp`): confirmed non-HTTP traffic, eligible for immediate flowtable offload.
/// - `44` (`HttpKeepAlive`): HTTP/1.1 persistent connection, MUST stay on CPU path.
/// - `45` (`HttpCloseOffload`): legacy state; no longer eligible for offload.
///   Unacknowledged close requests must retain upstream retransmission rewriting.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnMark {
    Unclassified = 0,
    NotHttp = 43,
    HttpKeepAlive = 44,
    HttpCloseOffload = 45,
}

impl ConnMark {
    pub const UNCLASSIFIED: u32 = 0;
    pub const NOT_HTTP: u32 = 43;
    pub const HTTP_KEEPALIVE: u32 = 44;
    pub const HTTP_CLOSE_OFFLOAD: u32 = 45;

    #[inline]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    #[inline]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            43 => Self::NotHttp,
            44 => Self::HttpKeepAlive,
            45 => Self::HttpCloseOffload,
            _ => Self::Unclassified,
        }
    }
}

pub const DEFAULT_QUEUE_START: u16 = 10010;
pub const DEFAULT_QUEUE_COUNT: u16 = 4;
pub const DESYNC_MAX_PORTS: usize = 8;
pub const DESYNC_REORDER_SO_MARK: u32 = 0x200ce;
pub const DESYNC_INJECT_SO_MARK: u32 = 0x200cf;
pub const UARF_RESERVED_MARK_MASK: u32 = 0x000f_ffff;
pub const MIN_REWRITE_TTL: u8 = 10;
pub const UARF_EBPF_ABI_VERSION: u32 = 3;

/// Strips bits reserved by UARF's internal connmark and skb-mark protocol so an
/// external policy-routing mask (such as `0xf000_0000` for dual-WAN routing)
/// never collides with `ConnMark`, `DESYNC_INJECT_SO_MARK`, or `EBPF_SKB_MARK_*`.
#[inline]
pub const fn sanitize_preserve_mark_mask(mask: u32) -> u32 {
    mask & !UARF_RESERVED_MARK_MASK
}

/// Legacy HTTP marks remain reserved. ABI v3 only nominates a bare IPv4 ACK.
/// The firewall confirms original direction before consuming the empty hint.
pub const EBPF_SKB_MARK_HTTP_KEEPALIVE: u32 = 0x2002c;
pub const EBPF_SKB_MARK_HTTP_CLOSE: u32 = 0x2002d;
pub const EBPF_SKB_MARK_BYPASS_EMPTY: u32 = 0x2002e;

/// Shared L3/L4 anti-detection and DPI desync configuration between `uarf-core` and `uarf-ebpf`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PacketConfig {
    pub ttl: u8,
    pub ipid_zero: u8,
    pub tcp_ts_clear: u8,
    pub bypass_intranet: u8,
    pub tcp_init_window: u16,
    pub block_quic: u8,
    pub desync_reorder: u8,
    pub desync_reorder_bytes: u32,
    pub desync_reorder_packets: u32,
    pub desync_inject: u8,
    pub desync_inject_ttl: u8,
    pub desync_ports_len: u8,
    pub is_ingress: u8,
    pub desync_ports: [u16; DESYNC_MAX_PORTS],
    pub clear_ecn: u8,
    pub _pad_ecn: [u8; 3],
}

impl PacketConfig {
    /// Branchless desync-port membership test.
    ///
    /// The old form early-returned out of a length-bounded loop, which gave the
    /// verifier one exit path per port slot at every call site. Accumulating
    /// into `matched` over all `DESYNC_MAX_PORTS` slots (with the configured
    /// length folded in as a mask) keeps a single exit and is 100% equivalent:
    /// `desync_ports_len == 0` means "all ports" and matches everything.
    pub fn port_matches_desync(&self, port: u16) -> bool {
        let len = (self.desync_ports_len as usize).min(DESYNC_MAX_PORTS);
        let mut matched = 0u32;
        let mut i = 0usize;
        while i < DESYNC_MAX_PORTS {
            let in_range = (i < len) as u32;
            let hit = (self.desync_ports[i] == port) as u32;
            matched |= in_range & hit;
            i += 1;
        }
        (matched | ((len == 0) as u32)) != 0
    }
}

/// Fixed-size destination endpoint key shared between eBPF and userspace caches.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    /// IPv4 address stored in first 4 bytes (when `is_ipv6 == 0`), or full 16-byte IPv6 address.
    pub dst_ip: [u8; 16],
    pub dst_port: u16,
    pub is_ipv6: u8,
    pub _pad: u8,
}

impl FlowKey {
    #[inline]
    pub const fn ipv4(ip: [u8; 4], port: u16) -> Self {
        Self {
            dst_ip: [
                ip[0], ip[1], ip[2], ip[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
            dst_port: port,
            is_ipv6: 0,
            _pad: 0,
        }
    }

    #[inline]
    pub const fn ipv6(ip: [u8; 16], port: u16) -> Self {
        Self {
            dst_ip: ip,
            dst_port: port,
            is_ipv6: 1,
            _pad: 0,
        }
    }
}

// Define the wire layout, aggregation and exact export keys together. Never infer
// queue receipt or stream verdicts from a TC continuation.
macro_rules! tc_counters {
    ($($field:ident),+ $(,)?) => {
        /// ABI v3, slot 0 in the STATS per-CPU array. All words are native u64.
        #[repr(C, align(8))]
        #[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
        pub struct Stats {
            $(pub $field: u64,)+
        }

        impl Stats {
            pub fn accumulate(&mut self, other: &Self) -> Option<()> {
                *self = Self {
                    $($field: self.$field.checked_add(other.$field)?,)+
                };
                Some(())
            }

            pub fn counters(&self) -> [(&'static str, u64); 23] {
                [$((stringify!($field), self.$field)),+]
            }
        }
    }
}

tc_counters! {
    // Legacy prefix. The HTTP, fallback and timestamp counters remain zero at TC.
    packets_seen, ua_rewritten, fallback_to_nfq, non_http, http_keepalive,
    http_close_offload, ttl_rewritten, ipid_zeroed, tcp_ts_cleared,
    tcp_win_rewritten, quic_blocked,
    // Exactly one of the following four terminal buckets per entry.
    entered, ineligible, handled, deferred, dropped,
    // Orthogonal actions, reasons and observed EtherTypes.
    ecn_cleared, desync_hint, parse_error, empty_fast_handled, helper_error, ipv4, ipv6,
}

impl Stats {
    pub fn conserved(&self) -> bool {
        self.ineligible
            .checked_add(self.handled)
            .and_then(|n| n.checked_add(self.deferred))
            .and_then(|n| n.checked_add(self.dropped))
            == Some(self.entered)
    }
}

const _: () = assert!(core::mem::size_of::<Stats>() == 184);
const _: () = assert!(core::mem::size_of::<PacketConfig>() == 40);

#[cfg(feature = "user")]
// SAFETY: repr(C) IP bytes, port, family byte and explicit pad fill the 20-byte key.
unsafe impl aya::Pod for FlowKey {}
#[cfg(feature = "user")]
// SAFETY: repr(C) integer fields and explicit tail padding occupy all 40 bytes, with no references.
unsafe impl aya::Pod for PacketConfig {}
#[cfg(feature = "user")]
// SAFETY: All fields are consecutive u64 counters with no padding or invalid bit patterns.
unsafe impl aya::Pod for Stats {}

#[cfg(test)]
mod tests {
    use super::{PacketConfig, Stats, DESYNC_MAX_PORTS};

    #[test]
    fn shared_map_layout_matches_the_prebuilt_object() {
        use core::mem::{offset_of, size_of};
        assert_eq!(size_of::<super::FlowKey>(), 20);
        assert_eq!(super::UARF_EBPF_ABI_VERSION, 3);
        assert_eq!(size_of::<Stats>(), 184);
        assert_eq!(core::mem::align_of::<Stats>(), 8);
        assert_eq!(offset_of!(Stats, packets_seen), 0);
        assert_eq!(offset_of!(Stats, ua_rewritten), 8);
        assert_eq!(offset_of!(Stats, fallback_to_nfq), 16);
        assert_eq!(offset_of!(Stats, non_http), 24);
        assert_eq!(offset_of!(Stats, http_keepalive), 32);
        assert_eq!(offset_of!(Stats, http_close_offload), 40);
        assert_eq!(offset_of!(Stats, ttl_rewritten), 48);
        assert_eq!(offset_of!(Stats, ipid_zeroed), 56);
        assert_eq!(offset_of!(Stats, tcp_ts_cleared), 64);
        assert_eq!(offset_of!(Stats, tcp_win_rewritten), 72);
        assert_eq!(offset_of!(Stats, quic_blocked), 80);
        assert_eq!(offset_of!(Stats, entered), 88);
        assert_eq!(offset_of!(Stats, ineligible), 96);
        assert_eq!(offset_of!(Stats, handled), 104);
        assert_eq!(offset_of!(Stats, deferred), 112);
        assert_eq!(offset_of!(Stats, dropped), 120);
        assert_eq!(offset_of!(Stats, ecn_cleared), 128);
        assert_eq!(offset_of!(Stats, desync_hint), 136);
        assert_eq!(offset_of!(Stats, parse_error), 144);
        assert_eq!(offset_of!(Stats, empty_fast_handled), 152);
        assert_eq!(offset_of!(Stats, helper_error), 160);
        assert_eq!(offset_of!(Stats, ipv4), 168);
        assert_eq!(offset_of!(Stats, ipv6), 176);
        assert_eq!(size_of::<PacketConfig>(), 40);
        assert_eq!(offset_of!(PacketConfig, desync_ports), 20);
        assert_eq!(offset_of!(PacketConfig, clear_ecn), 36);
    }

    fn cfg_with_ports(ports: &[u16]) -> PacketConfig {
        let mut cfg = PacketConfig::default();
        let n = ports.len().min(DESYNC_MAX_PORTS);
        cfg.desync_ports[..n].copy_from_slice(&ports[..n]);
        cfg.desync_ports_len = n as u8;
        cfg
    }

    #[test]
    fn port_matches_desync_is_equivalent_to_early_exit_form() {
        // Length 0 means "no port filter" and matches every port, including 0.
        let all = PacketConfig {
            desync_ports_len: 0,
            desync_ports: [0; DESYNC_MAX_PORTS],
            ..Default::default()
        };
        assert!(all.port_matches_desync(0));
        assert!(all.port_matches_desync(80));
        assert!(all.port_matches_desync(u16::MAX));

        let cfg = cfg_with_ports(&[80, 443, 8080]);
        assert!(cfg.port_matches_desync(80));
        assert!(cfg.port_matches_desync(443));
        assert!(cfg.port_matches_desync(8080));
        assert!(!cfg.port_matches_desync(81));
        assert!(!cfg.port_matches_desync(0));
        assert!(!cfg.port_matches_desync(u16::MAX));

        // Slots past `desync_ports_len` must not match.
        let mut cfg = cfg_with_ports(&[80]);
        cfg.desync_ports[1] = 443;
        assert!(cfg.port_matches_desync(80));
        assert!(!cfg.port_matches_desync(443));

        // A configured length above the array capacity is clamped to 8 slots.
        let mut cfg = cfg_with_ports(&[1, 2, 3, 4, 5, 6, 7, 8]);
        cfg.desync_ports_len = u8::MAX;
        assert!(cfg.port_matches_desync(8));
        assert!(!cfg.port_matches_desync(9));
    }

    #[test]
    fn stats_accumulate_sums_all_fields() {
        let cpu = Stats {
            packets_seen: 1,
            ua_rewritten: 2,
            fallback_to_nfq: 3,
            non_http: 4,
            http_keepalive: 5,
            http_close_offload: 6,
            ttl_rewritten: 7,
            ipid_zeroed: 8,
            tcp_ts_cleared: 9,
            tcp_win_rewritten: 10,
            quic_blocked: 11,
            entered: 58,
            ineligible: 13,
            handled: 14,
            deferred: 15,
            dropped: 16,
            ecn_cleared: 17,
            desync_hint: 18,
            parse_error: 19,
            empty_fast_handled: 20,
            helper_error: 21,
            ipv4: 22,
            ipv6: 23,
        };
        let mut total = Stats::default();
        assert_eq!(total.accumulate(&cpu), Some(()));
        assert_eq!(total.accumulate(&cpu), Some(()));
        assert!(total.conserved());
        for ((name, value), (_, expected)) in total.counters().into_iter().zip(cpu.counters()) {
            assert_eq!(value, expected * 2, "{name}");
        }
        total.entered = u64::MAX;
        assert!(!total.conserved());
        assert_eq!(total.accumulate(&cpu), None);
    }
}
