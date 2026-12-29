use super::parse_u32_mask;
use std::env;
use uarf_common::{
    sanitize_preserve_mark_mask, PacketConfig, DEFAULT_QUEUE_COUNT, DEFAULT_QUEUE_START,
    DESYNC_MAX_PORTS,
};

pub(super) fn parse_desync_ports(raw: &str, out: &mut [u16; DESYNC_MAX_PORTS]) -> u8 {
    let mut len = 0usize;
    for tok in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        if tok.is_empty() || len >= DESYNC_MAX_PORTS {
            continue;
        }
        if let Ok(port) = tok.parse::<u16>() {
            if port > 0 {
                out[len] = port;
                len += 1;
            }
        }
    }
    len as u8
}

#[derive(Clone)]
pub(super) struct Config {
    pub(super) queue_start: u16,
    pub(super) queue_count: u16,
    pub(super) queue_maxlen: u32,
    pub(super) no_ua: bool,
    pub(super) ua_template: Vec<u8>,
    pub(super) verbose: bool,
    pub(super) ebpf_obj: Option<String>,
    pub(super) ebpf_iface: Option<String>,
    pub(super) ebpf_dir: String,
    pub(super) preserve_mark_mask: u32,
    pub(super) stats_file: Option<String>,
    pub(super) stats_interval: u64,
    pub(super) pkt_cfg: PacketConfig,
}

pub(super) fn parse_args() -> Config {
    parse_options(&env::args().skip(1).collect::<Vec<_>>())
}

pub(super) fn parse_options(args: &[String]) -> Config {
    let mut cfg = Config {
        no_ua: false,
        queue_start: DEFAULT_QUEUE_START,
        queue_count: DEFAULT_QUEUE_COUNT,
        queue_maxlen: 4096,
        ua_template: Vec::new(), // empty => fill with 'F'
        verbose: false,
        ebpf_obj: None,
        ebpf_iface: None,
        ebpf_dir: "ingress".to_string(),
        preserve_mark_mask: 0,
        stats_file: None,
        stats_interval: 2,
        pkt_cfg: PacketConfig {
            bypass_intranet: 1,
            desync_reorder_bytes: 1500,
            desync_reorder_packets: 8,
            desync_inject_ttl: 3,
            ..Default::default()
        },
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-q" | "--queue-start" if i + 1 < args.len() => {
                cfg.queue_start = args[i + 1].parse().unwrap_or(DEFAULT_QUEUE_START);
                i += 2;
            }
            "-n" | "--queues" if i + 1 < args.len() => {
                cfg.queue_count = args[i + 1].parse().unwrap_or(DEFAULT_QUEUE_COUNT).max(1);
                i += 2;
            }
            "--maxlen" if i + 1 < args.len() => {
                cfg.queue_maxlen = args[i + 1].parse().unwrap_or(4096);
                i += 2;
            }
            "--no-ua" => {
                cfg.no_ua = true;
                i += 1;
            }
            "-f" | "--ua" if i + 1 < args.len() => {
                cfg.ua_template = args[i + 1].as_bytes().to_vec();
                i += 2;
            }
            "--ebpf" if i + 1 < args.len() => {
                cfg.ebpf_obj = Some(args[i + 1].clone());
                i += 2;
            }
            "--ebpf-iface" if i + 1 < args.len() => {
                cfg.ebpf_iface = Some(args[i + 1].clone());
                i += 2;
            }
            "--ebpf-dir" if i + 1 < args.len() => {
                cfg.ebpf_dir = args[i + 1].clone();
                i += 2;
            }
            "--ttl" if i + 1 < args.len() => {
                cfg.pkt_cfg.ttl = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--ipid-zero" => {
                cfg.pkt_cfg.ipid_zero = 1;
                i += 1;
            }
            "--tcp-ts-clear" => {
                cfg.pkt_cfg.tcp_ts_clear = 1;
                i += 1;
            }
            "--tcp-win" if i + 1 < args.len() => {
                cfg.pkt_cfg.tcp_init_window = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--clear-ecn" => {
                cfg.pkt_cfg.clear_ecn = 1;
                i += 1;
            }
            "--block-quic" => {
                cfg.pkt_cfg.block_quic = 1;
                i += 1;
            }
            "--bypass-intranet" => {
                cfg.pkt_cfg.bypass_intranet = 1;
                i += 1;
            }
            "--no-bypass-intranet" => {
                cfg.pkt_cfg.bypass_intranet = 0;
                i += 1;
            }
            "--desync-reorder" => {
                cfg.pkt_cfg.desync_reorder = 1;
                i += 1;
            }
            "--desync-reorder-bytes" if i + 1 < args.len() => {
                // Match the OpenWrt init validation upper bound.
                cfg.pkt_cfg.desync_reorder_bytes =
                    args[i + 1].parse::<u32>().unwrap_or(1500).min(1_048_576);
                i += 2;
            }
            "--desync-reorder-packets" if i + 1 < args.len() => {
                cfg.pkt_cfg.desync_reorder_packets =
                    args[i + 1].parse::<u32>().unwrap_or(8).min(u8::MAX as u32);
                i += 2;
            }
            "--desync-inject" => {
                cfg.pkt_cfg.desync_inject = 1;
                i += 1;
            }
            "--desync-inject-ttl" if i + 1 < args.len() => {
                // Keep the injected TTL in 0..=8 so fake segments expire before reaching
                // the real peer while still traversing the on-path DPI device.
                cfg.pkt_cfg.desync_inject_ttl =
                    args[i + 1].parse::<u32>().unwrap_or(3).min(8) as u8;
                i += 2;
            }
            "--desync-ports" if i + 1 < args.len() => {
                cfg.pkt_cfg.desync_ports_len =
                    parse_desync_ports(&args[i + 1], &mut cfg.pkt_cfg.desync_ports);
                i += 2;
            }
            "--preserve-mark-mask" if i + 1 < args.len() => {
                if let Some(m) = parse_u32_mask(&args[i + 1]) {
                    cfg.preserve_mark_mask = sanitize_preserve_mark_mask(m);
                }
                i += 2;
            }
            "--stats-file" if i + 1 < args.len() => {
                if !args[i + 1].is_empty() {
                    cfg.stats_file = Some(args[i + 1].clone());
                }
                i += 2;
            }
            "--stats-interval" if i + 1 < args.len() => {
                cfg.stats_interval = args[i + 1].parse::<u64>().unwrap_or(2).clamp(1, 60);
                i += 2;
            }
            "-v" | "--verbose" => {
                cfg.verbose = true;
                i += 1;
            }
            "-h" | "--help" => {
                eprintln!(
                    "uarf-core: Rust NFQUEUE + optional eBPF TC User-Agent rewriter\n\
                     Options:\n\
                       -q, --queue-start <N>      Starting NFQUEUE number (default: 10010)\n\
                       -n, --queues <N>           Number of worker queues (default: 4)\n\
                       --maxlen <N>               NFQUEUE max length per queue (default: 4096)\n\
                       -f, --ua <STR>             Replacement UA string (default: repeat 'F')\n\
                       --no-ua                    Disable HTTP parsing, UA rewriting and sampling\n\
                       --ebpf <PATH>              Path to compiled uarf-ebpf ELF object\n\
                       --ebpf-iface <IFACE>       Interface to attach eBPF TC hook (e.g. lan0 or wan0)\n\
                       --ebpf-dir <ingress|egress> TC hook direction (default: ingress)\n\
                       --preserve-mark-mask <HEX> Upper ct_mark/SO_MARK bits to preserve for policy routing\n\
                       --stats-file <PATH>        Atomically export live JSON telemetry to PATH (tmpfs)\n\
                       --stats-interval <SECS>    Telemetry export interval in seconds (default: 2)\n\
                       -v, --verbose              Print per-flow decisions"
                );
                std::process::exit(0);
            }
            _ => {
                i += 1;
            }
        }
    }
    cfg
}
