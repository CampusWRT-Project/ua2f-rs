use crate::budget::ResourcePlan;
use crate::parse_u32_mask;
use std::{env, io};
use uarf_common::{sanitize_preserve_mark_mask, PacketConfig, DESYNC_MAX_PORTS};

pub(crate) fn parse_desync_ports(raw: &str, out: &mut [u16; DESYNC_MAX_PORTS]) -> u8 {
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
pub(crate) struct Config {
    pub plan: ResourcePlan,
    pub ecn_policy: String,
    pub(crate) no_ua: bool,
    pub(crate) ua_template: Vec<u8>,
    pub(crate) verbose: bool,
    pub(crate) ebpf_obj: Option<String>,
    pub(crate) ebpf_iface: Option<String>,
    pub(crate) ebpf_dir: String,
    pub(crate) preserve_mark_mask: u32,
    pub(crate) stats_file: Option<String>,
    pub(crate) stats_interval: u64,
    pub(crate) pkt_cfg: PacketConfig,
}

pub fn parse_args() -> io::Result<Config> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args == ["--print-capabilities"] {
        println!(
            "{}",
            serde_json::json!({"schema_version":1,"producer":"ua2f-rs","budget_version":1,
            "receipt_version":1,"stats_version":2,"ebpf":cfg!(feature="ebpf"),
            "ebpf_abi":cfg!(feature="ebpf").then_some(uarf_common::UARF_EBPF_ABI_VERSION),
            "flags":["-q","-n","--peer-queue-start","--peer-queues","--maxlen","--session-limit","--shard-cap","--rcvbuf-bytes","--reserve-kib","--role","--generation","--operation-id","--status-file","--stats-file","--preserve-mark-mask","--ecn-policy","--clear-ecn","--no-clear-ecn"]})
        );
        std::process::exit(0);
    }
    parse_options(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

fn guard_peer(plan: &ResourcePlan) -> Result<Option<(u16, u16)>, &'static str> {
    if !matches!(plan.role.as_str(), "pc" | "mb") {
        return Ok(None);
    }
    let Some(budget) = super::read_owned_json("/tmp/campuswrt/budget.json", 0o022) else {
        return Ok(None);
    };
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| "boot ID unavailable")?;
    plan.budget_peer(&budget, boot.trim())
}

pub fn parse_options(args: &[String]) -> Result<Config, String> {
    let mut peer_start = None;
    let mut peer_queues = None;
    let mut policy = None;
    let mut clear = None;
    let mut seen = std::collections::HashSet::new();
    let mut cfg = Config {
        no_ua: false,
        plan: ResourcePlan::default(),
        ecn_policy: "preserve".into(),
        ua_template: Vec::new(), // empty => fill with 'F'
        verbose: false,
        ebpf_obj: None,
        ebpf_iface: None,
        ebpf_dir: "ingress".to_string(),
        preserve_mark_mask: 0xfff0_0000,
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
        let flag = args[i].as_str();
        let key = match flag {
            "-q" => "--queue-start",
            "-n" => "--queues",
            "-f" => "--ua",
            "-v" => "--verbose",
            x => x,
        };
        if !seen.insert(key) {
            return Err(format!("duplicate option {flag}"));
        }
        let bad = || format!("missing or invalid value for {flag}");
        let value = || {
            args.get(i + 1)
                .filter(|v| !v.is_empty() && !v.starts_with("--"))
                .ok_or_else(bad)
        };
        macro_rules! number {
            () => {
                value()?.parse().map_err(|_| bad())?
            };
        }
        match flag {
            "-q" | "--queue-start" => {
                cfg.plan.queue_start = number!();
                i += 2;
            }
            "-n" | "--queues" => {
                cfg.plan.queues = number!();
                i += 2;
            }
            "--peer-queue-start" => {
                peer_start = Some(number!());
                i += 2;
            }
            "--peer-queues" => {
                peer_queues = Some(number!());
                i += 2;
            }
            "--maxlen" => {
                cfg.plan.maxlen = number!();
                i += 2;
            }
            "--rcvbuf-bytes" => {
                cfg.plan.rcvbuf_request = number!();
                i += 2;
            }
            "--session-limit" => {
                cfg.plan.session_limit = number!();
                i += 2;
            }
            "--shard-cap" => {
                cfg.plan.shard_cap = number!();
                i += 2;
            }
            "--reserve-kib" => {
                cfg.plan.reserve_kib = number!();
                i += 2;
            }
            "--role" => {
                cfg.plan.role = value()?.to_owned();
                i += 2;
            }
            "--generation" => {
                cfg.plan.generation = Some(number!());
                i += 2;
            }
            "--operation-id" => {
                cfg.plan.operation_id = Some(value()?.to_owned());
                i += 2;
            }
            "--status-file" => {
                cfg.plan.status_file = Some(value()?.to_owned());
                i += 2;
            }
            "--ecn-policy" => {
                policy = Some(value()?.as_str());
                i += 2;
            }
            "--no-ua" => {
                cfg.no_ua = true;
                i += 1;
            }
            "-f" | "--ua" if i + 1 < args.len() => {
                cfg.ua_template = value()?.as_bytes().to_vec();
                i += 2;
            }
            "--ebpf" if i + 1 < args.len() => {
                cfg.ebpf_obj = Some(value()?.to_owned());
                i += 2;
            }
            "--ebpf-iface" if i + 1 < args.len() => {
                cfg.ebpf_iface = Some(value()?.to_owned());
                i += 2;
            }
            "--ebpf-dir" if i + 1 < args.len() => {
                cfg.ebpf_dir = value()?.to_owned();
                i += 2;
            }
            "--ttl" if i + 1 < args.len() => {
                cfg.pkt_cfg.ttl = number!();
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
                cfg.pkt_cfg.tcp_init_window = number!();
                i += 2;
            }
            "--clear-ecn" | "--no-clear-ecn" => {
                if clear.replace(flag == "--clear-ecn").is_some() {
                    return Err("conflicting ECN flags".into());
                }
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
                cfg.pkt_cfg.desync_reorder_bytes = number!();
                if cfg.pkt_cfg.desync_reorder_bytes > 1048576 {
                    return Err(bad());
                }
                i += 2;
            }
            "--desync-reorder-packets" if i + 1 < args.len() => {
                cfg.pkt_cfg.desync_reorder_packets = number!();
                if cfg.pkt_cfg.desync_reorder_packets > 255 {
                    return Err(bad());
                }
                i += 2;
            }
            "--desync-inject" => {
                cfg.pkt_cfg.desync_inject = 1;
                i += 1;
            }
            "--desync-inject-ttl" if i + 1 < args.len() => {
                // Keep the injected TTL in 0..=8 so fake segments expire before reaching
                // the real peer while still traversing the on-path DPI device.
                cfg.pkt_cfg.desync_inject_ttl = number!();
                if cfg.pkt_cfg.desync_inject_ttl > 8 {
                    return Err(bad());
                }
                i += 2;
            }
            "--desync-ports" if i + 1 < args.len() => {
                let raw = value()?;
                let mut count = 0;
                for token in raw
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .filter(|v| !v.is_empty())
                {
                    count += 1;
                    if token.parse::<u16>().map_err(|_| bad())? == 0 || count > DESYNC_MAX_PORTS {
                        return Err(bad());
                    }
                }
                if count == 0 {
                    return Err(bad());
                }
                cfg.pkt_cfg.desync_ports_len =
                    parse_desync_ports(raw, &mut cfg.pkt_cfg.desync_ports);
                i += 2;
            }
            "--preserve-mark-mask" if i + 1 < args.len() => {
                cfg.preserve_mark_mask =
                    sanitize_preserve_mark_mask(parse_u32_mask(value()?).ok_or_else(bad)?);
                i += 2;
            }
            "--stats-file" if i + 1 < args.len() => {
                cfg.stats_file = Some(value()?.to_owned());
                i += 2;
            }
            "--stats-interval" if i + 1 < args.len() => {
                cfg.stats_interval = number!();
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
                       -n, --queues <N>           Number of worker queues (default: 2)\n\
                       --peer-queue-start <N> --peer-queues <N>  Other role's range (pc/mb only)\n\
                       --maxlen <N>               NFQUEUE max length per queue (default: 256)\n\
                       --print-capabilities        Advertise budget, ECN and receipt flags\n\
                       --role <standalone|single|pc|mb> --generation N --operation-id HEX --status-file PATH\n\
                       --session-limit N --shard-cap N --rcvbuf-bytes N --reserve-kib N\n\
                       --ecn-policy <preserve|qos_managed|explicit_clear>\n\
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
            _ => return Err(format!("unknown or incomplete option {flag}")),
        }
    }
    let peer = match (peer_start, peer_queues) {
        (Some(start), Some(count)) => Some((start, count)),
        (None, None) => guard_peer(&cfg.plan)?,
        _ => return Err("--peer-queue-start and --peer-queues must be supplied together".into()),
    };
    cfg.plan.validate(peer)?;
    if cfg.plan.role != "standalone" && cfg.preserve_mark_mask != 0xfff00000 {
        return Err("integrated role requires 0xfff00000".into());
    }
    if !(1..=60).contains(&cfg.stats_interval)
        || !matches!(cfg.ebpf_dir.as_str(), "ingress" | "egress")
        || cfg.ebpf_iface.is_some() != cfg.ebpf_obj.is_some()
        || cfg.plan.role == "mb" && cfg.ebpf_iface.is_some()
        || cfg.stats_file.is_some() && cfg.stats_file == cfg.plan.status_file
    {
        return Err("invalid interval, file or TC ownership".into());
    }
    let resolved = policy.unwrap_or(if clear == Some(true) {
        "explicit_clear"
    } else {
        "preserve"
    });
    let effective = match resolved {
        "explicit_clear" => true,
        "preserve" | "qos_managed" => false,
        _ => return Err("invalid ECN policy".into()),
    };
    if clear.is_some_and(|v| v != effective) {
        return Err("conflicting ECN policy".into());
    }
    cfg.pkt_cfg.clear_ecn = u8::from(effective);
    cfg.ecn_policy = resolved.to_owned();
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(args: &str) -> Result<Config, String> {
        parse_options(
            &args
                .split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>(),
        )
    }
    #[test]
    fn fail_closed_before_binding() {
        for invalid in [
            "--unknown",
            "--status-file",
            "--queues 0",
            "-q 65535 -n 2",
            "--session-limit 0",
            "--session-limit 18446744073709551616",
            "--shard-cap 0",
            "--rcvbuf-bytes 4294967296",
            "--rcvbuf-bytes 32768",
            "--maxlen 0",
            "--maxlen 257",
            "--reserve-kib 0",
            "--generation 1",
            "--role other",
            "--operation-id 1234",
            "--preserve-mark-mask broken",
            "-n 1 --queues 1",
            "--role mb -q 10010",
            "--stats-file /tmp/a --status-file /tmp/a",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
        assert!(parse("-q 65535 -n 1").is_ok());
        assert_eq!(parse("").unwrap().preserve_mark_mask, 0xfff00000);
        let role="--role single --generation 1 --operation-id 0123456789abcdef0123456789abcdef --status-file /tmp/receipt";
        assert!(parse(role).is_ok());
        assert!(parse(&format!("{role} --preserve-mark-mask 0xfc000000")).is_err());
    }

    #[test]
    fn dual_peer_options_replace_only_the_default_reservation() {
        let pc = "--role pc -q 10020 -n 2 --reserve-kib 32768 --generation 42 \
                  --operation-id 0123456789abcdef0123456789abcdef --status-file /tmp/pc";
        let with_peer = |flags: &str| parse(&format!("{pc} {flags}"));
        assert!(with_peer("--peer-queue-start 10030 --peer-queues 2").is_ok());
        assert_eq!(
            with_peer("--peer-queue-start 10021 --peer-queues 2")
                .err()
                .as_deref(),
            Some("conflicting dual queue ownership")
        );
        for flags in [
            "--peer-queue-start 10030",
            "--peer-queues 2",
            "--peer-queue-start 10030 --peer-queues 0",
            "--peer-queue-start 10030 --peer-queues 3",
            "--peer-queue-start 65535 --peer-queues 2",
            "--peer-queue-start 65536 --peer-queues 1",
            "--peer-queue-start 10030 --peer-queues 1 --peer-queues 2",
        ] {
            assert!(with_peer(flags).is_err(), "{flags}");
        }
        assert!(parse("--peer-queue-start 10030 --peer-queues 2").is_err());
    }

    #[test]
    fn ecn_matrix_is_order_independent() {
        for args in [
            "--clear-ecn --no-clear-ecn",
            "--ecn-policy preserve --clear-ecn",
            "--ecn-policy qos_managed --clear-ecn",
            "--clear-ecn --ecn-policy qos_managed",
            "--no-clear-ecn --ecn-policy explicit_clear",
            "--ecn-policy unknown",
        ] {
            assert!(parse(args).is_err(), "{args}");
        }
        for (args, expected) in [
            ("", 0),
            ("--ecn-policy preserve", 0),
            ("--ecn-policy qos_managed --no-clear-ecn", 0),
            ("--clear-ecn", 1),
            ("--ecn-policy explicit_clear", 1),
        ] {
            assert_eq!(parse(args).unwrap().pkt_cfg.clear_ecn, expected);
        }
    }

    #[test]
    fn board_tiers_split_one_grant() {
        for scale in [1usize, 2, 4] {
            let mut replay = 0;
            for (role, start) in [("pc", 10010), ("mb", 10020)] {
                let args=format!("--role {role} -q {start} -n {} --reserve-kib {} --session-limit {} --shard-cap {} --maxlen {} --rcvbuf-bytes {} --generation 2 --operation-id 0123456789abcdef0123456789abcdef --status-file /tmp/status",scale.min(2),16384*scale,1024*scale,64*scale,256*scale,262144*scale);
                let mut plan = parse(&args).unwrap().plan;
                replay += plan.replay_limit;
                plan.session_limit += 1;
                assert!(plan.validate(None).is_err());
                plan.shard_cap += 1;
                assert!(plan.validate(None).is_err());
            }
            assert_eq!(replay, scale * 6291456);
            println!(
                "tier={} sessions={} replay={replay}",
                128 * scale,
                2048 * scale
            );
        }
    }
}
