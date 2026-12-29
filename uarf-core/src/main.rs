mod cache;
mod checksum;
mod config;
#[cfg(feature = "ebpf")]
mod ebpf_loader;
mod http_dfa;
mod l3_desync;
mod netlink;
mod packet;
#[cfg(test)]
mod regression_tests;
mod stats_export;
mod tcp_stream;
mod worker;

use crate::http_dfa::FlowVerdict;
use crate::worker::Worker;
use config::parse_args;
use stats_export::counters::{RateLimit, StatCounter};
#[cfg(feature = "ebpf")]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use uarf_common::{sanitize_preserve_mark_mask, ConnMark, UARF_RESERVED_MARK_MASK};

use crate::cache::SessionTable;
use crate::netlink::{retry_queue_busy, ConntrackDestroyListener, NfqSocket, MAX_PACKET_COPY};
use crate::stats_export::{
    render_stats_json, write_stats_atomic, EbpfSnapshot, NfqSnapshot, StatsMeta, UaSampleTable,
};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static FLUSH_STATS: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

extern "C" fn handle_usr1(_sig: libc::c_int) {
    FLUSH_STATS.store(true, Ordering::Relaxed);
}

fn counter_value(counter: &StatCounter) -> u64 {
    counter.load(Ordering::Relaxed)
}

#[derive(Default)]
struct RuntimeStats {
    packets_seen: StatCounter,
    empty_payload_fastpath: StatCounter,
    l1_non_http_hits: StatCounter,
    marked_not_http: StatCounter,
    marked_keepalive: StatCounter,
    marked_close_offload: StatCounter,
    ua_rewritten: StatCounter,
    ct_destroyed: StatCounter,
    l3_mutated: StatCounter,
    ttl_rewritten: StatCounter,
    ipid_zeroed: StatCounter,
    tcp_ts_cleared: StatCounter,
    tcp_win_rewritten: StatCounter,
    quic_blocked: StatCounter,
    desync_reordered: StatCounter,
    desync_injected: StatCounter,
    verdicts_sent: StatCounter,
    startup_accepted: StatCounter,
    receive_errors: StatCounter,
    verdict_errors: StatCounter,
    ct_overruns: StatCounter,
    ct_truncated: StatCounter,
    ct_receive_errors: StatCounter,
}

impl RuntimeStats {
    fn new() -> Self {
        Self::default()
    }

    fn record_destroy_error(&self, err: &std::io::Error) -> bool {
        if err.raw_os_error() == Some(libc::ENOBUFS) {
            self.ct_overruns.fetch_add(1, Ordering::Relaxed);
        } else if err.kind() == std::io::ErrorKind::InvalidData {
            self.ct_truncated.fetch_add(1, Ordering::Relaxed);
        } else {
            self.ct_receive_errors.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }
}

#[derive(Clone, Copy)]
enum ReorderStatus {
    Unchanged,
    BudgetRemaining,
    BudgetExhausted,
}

/// Applies the post-reorder safety rules to a DFA verdict.
///
/// - `HttpCloseOffload` after a successful reorder is downgraded to `HttpKeepAlive` so the
///   session is not deleted and connmark 45 is not applied: if the reordered first half is
///   lost and retransmitted, the retransmission must still enter NFQUEUE for UA rewriting.
/// - `NotHttp` after a successful reorder is deferred (`NeedMore`) while reorder budget
///   remains, keeping the session alive so multi-packet non-HTTP handshakes (for example a
///   fragmented TLS ClientHello) can consume the remaining reorder packet/byte budget before
///   the flow is handed to flowtable offload.
pub(crate) fn resolve_verdict_after_reorder(
    verdict: FlowVerdict,
    reorder: ReorderStatus,
) -> FlowVerdict {
    if matches!(reorder, ReorderStatus::Unchanged) {
        return verdict;
    }
    match verdict {
        FlowVerdict::HttpCloseOffload => FlowVerdict::HttpKeepAlive,
        FlowVerdict::NotHttp if matches!(reorder, ReorderStatus::BudgetRemaining) => {
            FlowVerdict::NeedMore
        }
        _ => verdict,
    }
}

pub(crate) fn parse_u32_mask(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

const MWAN_MARK_MASK: u32 = 0xfc00_0000;

fn split_connmark(ct: u32, skb: u32, preserve_mask: u32) -> (u32, ConnMark) {
    // MWAN stores one scalar slot. A fresh packet route supersedes a stale
    // conntrack route, while independent policy flags survive from either.
    let mask = sanitize_preserve_mark_mask(preserve_mask);
    let route = if skb & MWAN_MARK_MASK != 0 { skb } else { ct };
    let flags = (ct | skb) & !MWAN_MARK_MASK;
    (
        (flags | (route & MWAN_MARK_MASK)) & mask,
        ConnMark::from_u32(ct & UARF_RESERVED_MARK_MASK),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MarkUpdate {
    NotHttp(u32),
    KeepAlive(u32),
}

pub(crate) fn compute_desired_connmark(
    verdict: FlowVerdict,
    ct_mark: u32,
    preserved_mark: u32,
) -> Option<MarkUpdate> {
    let high = sanitize_preserve_mark_mask(preserved_mark);
    match verdict {
        FlowVerdict::NotHttp => {
            if ct_mark != (high | ConnMark::NOT_HTTP) {
                Some(MarkUpdate::NotHttp(high | ConnMark::NOT_HTTP))
            } else {
                None
            }
        }
        FlowVerdict::HttpKeepAlive | FlowVerdict::HttpCloseOffload => {
            if ct_mark != (high | ConnMark::HTTP_KEEPALIVE) {
                Some(MarkUpdate::KeepAlive(high | ConnMark::HTTP_KEEPALIVE))
            } else {
                None
            }
        }
        FlowVerdict::NeedMore => None,
    }
}

fn main() -> std::io::Result<()> {
    // SAFETY: Both extern "C" handlers live for the process lifetime and only store atomic flags.
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGUSR1,
            handle_usr1 as *const () as libc::sighandler_t,
        );
        libc::signal(libc::SIGHUP, handle_usr1 as *const () as libc::sighandler_t);
    }

    let started_at = Instant::now();
    let cfg = parse_args();
    let sessions = Arc::new(SessionTable::new());
    let stats = Arc::new(RuntimeStats::new());
    let ua_samples = cfg
        .stats_file
        .as_ref()
        .filter(|_| !cfg.no_ua)
        .map(|_| Arc::new(UaSampleTable::new()));

    let queue_end = match cfg.queue_start.checked_add(cfg.queue_count - 1) {
        Some(end) => end,
        None => {
            eprintln!(
                "[uarf-core] fatal: invalid NFQUEUE range start={} count={} (exceeds 65535)",
                cfg.queue_start, cfg.queue_count
            );
            std::process::exit(1);
        }
    };

    eprintln!(
        "[uarf-core] starting on NFQUEUE {}..={} (workers={}, ua_mode={})",
        cfg.queue_start,
        queue_end,
        cfg.queue_count,
        if cfg.no_ua {
            "disabled"
        } else if cfg.ua_template.is_empty() {
            "repeat-'F'"
        } else {
            "custom"
        }
    );

    // Bind every NFQUEUE before loading eBPF or spawning workers. A failed bind must abort
    // cleanly without leaving an eBPF TC hook attached.
    let mut nfq_sockets = Vec::with_capacity(cfg.queue_count as usize);
    for idx in 0..cfg.queue_count {
        let qnum = cfg.queue_start + idx;
        match retry_queue_busy(
            || NfqSocket::open(qnum, cfg.queue_maxlen, MAX_PACKET_COPY),
            || {
                thread::sleep(Duration::from_millis(50));
                !SHUTDOWN.load(Ordering::Relaxed)
            },
        ) {
            Ok(sock) => {
                stats
                    .startup_accepted
                    .fetch_add(sock.startup_accepted, Ordering::Relaxed);
                stats
                    .packets_seen
                    .fetch_add(sock.startup_accepted, Ordering::Relaxed);
                stats
                    .verdicts_sent
                    .fetch_add(sock.startup_accepted, Ordering::Relaxed);
                nfq_sockets.push((qnum, sock));
            }
            Err(e) => {
                eprintln!(
                    "[uarf-core] fatal: failed to bind NFQUEUE {qnum} (maxlen={}): {e}; aborting to avoid a silently bypassed queue",
                    cfg.queue_maxlen
                );
                std::process::exit(1);
            }
        }
    }

    // Conntrack DESTROY event listener + periodic 30s idle session sweeper.
    let ct_sessions = Arc::clone(&sessions);
    let ct_stats = Arc::clone(&stats);
    let ct_handle = thread::Builder::new()
        .name("ct-destroy".into())
        .stack_size(128 * 1024)
        .spawn(move || {
            let mut last_sweep = Instant::now();
            let mut error_log = RateLimit::default();
            let mut recovery_pending = false;
            match ConntrackDestroyListener::open() {
                Ok(mut listener) => {
                    while !SHUTDOWN.load(Ordering::Relaxed) {
                        if let Err(err) = listener.poll_destroyed(|cid| {
                            if ct_sessions.remove(cid) {
                                ct_stats.ct_destroyed.fetch_add(1, Ordering::Relaxed);
                            }
                        }) {
                            if SHUTDOWN.load(Ordering::Relaxed) {break;}
                            let loss = ct_stats.record_destroy_error(&err);
                            recovery_pending |= loss;
                            if error_log.allow() { eprintln!("[uarf-core] conntrack event error: {err}"); }
                            thread::sleep(Duration::from_millis(if loss { 10 } else { 1000 }));
                        }
                        // Coalesce bursts. A lost destroy is not proof any specific flow died.
                        if last_sweep.elapsed() >= Duration::from_secs(if recovery_pending { 5 } else { 30 }) {
                            recovery_pending = false;
                            ct_sessions.sweep_expired(Instant::now());
                            last_sweep = Instant::now();
                        }
                    }
                }
                Err(e) => {
                    eprintln!("[uarf-core] warning: conntrack destroy listener unavailable ({e}); using TTL sweep only");
                    while !SHUTDOWN.load(Ordering::Relaxed) {
                        thread::sleep(Duration::from_secs(1));
                        if last_sweep.elapsed() >= Duration::from_secs(30) {
                            ct_sessions.sweep_expired(Instant::now());
                            last_sweep = Instant::now();
                        }
                    }
                }
            }
        })
        .map_err(|e| std::io::Error::new(e.kind(), format!("starting ct-destroy: {e}")))?;

    // NFQUEUE worker threads.
    let mut workers = Vec::with_capacity(cfg.queue_count as usize);
    for (qnum, sock) in nfq_sockets {
        let worker = Worker {
            queue_num: qnum,
            cfg: cfg.clone(),
            sessions: Arc::clone(&sessions),
            stats: Arc::clone(&stats),
            ua_samples: ua_samples.as_ref().map(Arc::clone),
        };
        let h = thread::Builder::new()
            .name(format!("nfq-{qnum}"))
            .stack_size(256 * 1024)
            .spawn(move || worker.run(sock))
            .map_err(|e| std::io::Error::new(e.kind(), format!("starting nfq-{qnum}: {e}")))?;
        workers.push(h);
    }

    // Optional Stage-2 Aya eBPF TC fast-path loader (with graceful fallback to pure NFQUEUE).
    #[cfg(feature = "ebpf")]
    let ebpf_guard = match (&cfg.ebpf_obj, &cfg.ebpf_iface) {
        (Some(obj), Some(iface)) => {
            match ebpf_loader::EbpfFastPath::load_and_attach(
                &PathBuf::from(obj),
                iface,
                &cfg.ebpf_dir,
                &cfg.ua_template,
                cfg.pkt_cfg,
            ) {
                Ok(fp) => {
                    eprintln!(
                        "[uarf-core] eBPF TC fast-path attached on {} ({})",
                        fp.iface(),
                        fp.attach_label()
                    );
                    Some(fp)
                }
                Err(e) => {
                    eprintln!("[uarf-core] warning: eBPF fast-path disabled ({e}); falling back to pure NFQUEUE");
                    if cfg.pkt_cfg.ttl > 0
                        || cfg.pkt_cfg.ipid_zero != 0
                        || cfg.pkt_cfg.tcp_ts_clear != 0
                        || cfg.pkt_cfg.tcp_init_window > 0
                    {
                        eprintln!(
                            "[uarf-core] warning: L3/L4 rewriting/desync is enabled but eBPF is unavailable; if the firewall has bypass_443=1, set ebpf_enabled=0 and reload the firewall so TCP/443 keeps entering NFQUEUE"
                        );
                    }
                    None
                }
            }
        }
        _ => None,
    };

    let mut stats_log = RateLimit::default();
    let mut export_snapshot = |path: &std::path::Path, stopping: bool| {
        let nfq_snap = NfqSnapshot {
            packets_seen: counter_value(&stats.packets_seen),
            l0_empty: counter_value(&stats.empty_payload_fastpath),
            l1_hits: counter_value(&stats.l1_non_http_hits),
            not_http: counter_value(&stats.marked_not_http),
            keepalive: counter_value(&stats.marked_keepalive),
            close_offload: counter_value(&stats.marked_close_offload),
            ua_rewritten: counter_value(&stats.ua_rewritten),
            l3_mutated: counter_value(&stats.l3_mutated),
            ttl_rewritten: counter_value(&stats.ttl_rewritten),
            ipid_zeroed: counter_value(&stats.ipid_zeroed),
            tcp_ts_cleared: counter_value(&stats.tcp_ts_cleared),
            tcp_win_rewritten: counter_value(&stats.tcp_win_rewritten),
            quic_blocked: counter_value(&stats.quic_blocked),
            desync_reordered: counter_value(&stats.desync_reordered),
            desync_injected: counter_value(&stats.desync_injected),
            ct_destroyed: counter_value(&stats.ct_destroyed),
            verdicts_sent: counter_value(&stats.verdicts_sent),
            startup_accepted: counter_value(&stats.startup_accepted),
            receive_errors: counter_value(&stats.receive_errors),
            verdict_errors: counter_value(&stats.verdict_errors),
            ct_overruns: counter_value(&stats.ct_overruns),
            ct_truncated: counter_value(&stats.ct_truncated),
            ct_receive_errors: counter_value(&stats.ct_receive_errors),
        };
        #[cfg(feature = "ebpf")]
        let ebpf_snap = if let Some(ref fp) = ebpf_guard {
            let es = fp.read_stats();
            EbpfSnapshot {
                attached: true,
                iface: fp.iface().to_string(),
                dir: fp.attach_label().to_string(),
                packets_seen: es.packets_seen,
                ua_rewritten: es.ua_rewritten,
                fallback_to_nfq: es.fallback_to_nfq,
                ttl_rewritten: es.ttl_rewritten,
                ipid_zeroed: es.ipid_zeroed,
                tcp_ts_cleared: es.tcp_ts_cleared,
                tcp_win_rewritten: es.tcp_win_rewritten,
                quic_blocked: es.quic_blocked,
            }
        } else {
            EbpfSnapshot::default()
        };
        #[cfg(not(feature = "ebpf"))]
        let ebpf_snap = EbpfSnapshot::default();

        let meta = StatsMeta {
            stopping,
            uptime_s: started_at.elapsed().as_secs(),
            pid: std::process::id(),
            queue_start: cfg.queue_start,
            queues: cfg.queue_count,
            ua_mode: if cfg.no_ua {
                "disabled"
            } else if cfg.ua_template.is_empty() {
                "repeat-F"
            } else {
                "custom"
            },
            active_sessions: sessions.len(),
        };
        let samples = ua_samples
            .as_ref()
            .map(|t| t.snapshot())
            .unwrap_or_default();
        let json = render_stats_json(
            stats_export::unix_now_secs(),
            &meta,
            &nfq_snap,
            &ebpf_snap,
            &samples,
        );
        if let Err(err) = write_stats_atomic(path, &json) {
            if !stopping && !stats_log.allow() {
                return;
            }
            eprintln!(
                "[uarf-core] cannot publish stats to {}: {err}",
                path.display()
            );
        }
    };

    if let Some(ref stats_path_str) = cfg.stats_file {
        let stats_path = std::path::Path::new(stats_path_str);
        export_snapshot(stats_path, SHUTDOWN.load(Ordering::Relaxed));
        let interval = Duration::from_secs(cfg.stats_interval);
        let mut last_flush = Instant::now();
        while !SHUTDOWN.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(200));
            if FLUSH_STATS.swap(false, Ordering::Relaxed) || last_flush.elapsed() >= interval {
                export_snapshot(stats_path, SHUTDOWN.load(Ordering::Relaxed));
                last_flush = Instant::now();
            }
        }
    }

    for h in workers {
        h.join()
            .map_err(|_| std::io::Error::other("NFQUEUE worker panicked"))?;
    }
    ct_handle
        .join()
        .map_err(|_| std::io::Error::other("conntrack listener panicked"))?;

    if let Some(ref stats_path_str) = cfg.stats_file {
        export_snapshot(std::path::Path::new(stats_path_str), true);
    }

    #[cfg(feature = "ebpf")]
    if let Some(ref fp) = ebpf_guard {
        let es = fp.read_stats();
        eprintln!(
            "[uarf-core] eBPF TC stats ({} {}): seen={}, ua_rewritten={}, fallback_to_nfq={}, ttl_rewritten={}, ipid_zeroed={}, tcp_ts_cleared={}, tcp_win_rewritten={}, quic_blocked={}",
            fp.iface(),
            fp.attach_label(),
            es.packets_seen,
            es.ua_rewritten,
            es.fallback_to_nfq,
            es.ttl_rewritten,
            es.ipid_zeroed,
            es.tcp_ts_cleared,
            es.tcp_win_rewritten,
            es.quic_blocked,
        );
    }

    eprintln!(
        "[uarf-core] shutdown stats: packets={}, l0_empty={}, l1_hits={}, not_http(43)={}, keepalive(44)={}, close_offload(45)={}, ua_rewritten={}, l3_mutated={}, ttl_rewritten={}, ipid_zeroed={}, tcp_ts_cleared={}, tcp_win_rewritten={}, quic_blocked={}, desync_reordered={}, desync_injected={}, ct_destroyed={}, active_sessions={}, verdicts_sent={}, receive_errors={}, verdict_errors={}, ct_overruns={}, ct_truncated={}",
        stats.packets_seen.load(Ordering::Relaxed),
        stats.empty_payload_fastpath.load(Ordering::Relaxed),
        stats.l1_non_http_hits.load(Ordering::Relaxed),
        stats.marked_not_http.load(Ordering::Relaxed),
        stats.marked_keepalive.load(Ordering::Relaxed),
        stats.marked_close_offload.load(Ordering::Relaxed),
        stats.ua_rewritten.load(Ordering::Relaxed),
        stats.l3_mutated.load(Ordering::Relaxed),
        stats.ttl_rewritten.load(Ordering::Relaxed),
        stats.ipid_zeroed.load(Ordering::Relaxed),
        stats.tcp_ts_cleared.load(Ordering::Relaxed),
        stats.tcp_win_rewritten.load(Ordering::Relaxed),
        stats.quic_blocked.load(Ordering::Relaxed),
        stats.desync_reordered.load(Ordering::Relaxed),
        stats.desync_injected.load(Ordering::Relaxed),
        stats.ct_destroyed.load(Ordering::Relaxed),
        sessions.len(),
        counter_value(&stats.verdicts_sent),
        counter_value(&stats.receive_errors),
        counter_value(&stats.verdict_errors),
        counter_value(&stats.ct_overruns),
        counter_value(&stats.ct_truncated),
    );
    Ok(())
}

#[cfg(test)]
mod main_logic_tests {
    use super::*;
    use crate::cache::ReorderState;

    #[test]
    fn reorder_downgrades_close_offload_and_defers_not_http() {
        assert_eq!(
            resolve_verdict_after_reorder(
                FlowVerdict::HttpCloseOffload,
                ReorderStatus::BudgetExhausted
            ),
            FlowVerdict::HttpKeepAlive
        );
        assert_eq!(
            resolve_verdict_after_reorder(FlowVerdict::HttpCloseOffload, ReorderStatus::Unchanged),
            FlowVerdict::HttpCloseOffload
        );
        assert_eq!(
            resolve_verdict_after_reorder(FlowVerdict::NotHttp, ReorderStatus::BudgetRemaining),
            FlowVerdict::NeedMore
        );
        assert_eq!(
            resolve_verdict_after_reorder(FlowVerdict::NotHttp, ReorderStatus::BudgetExhausted),
            FlowVerdict::NotHttp
        );
        assert_eq!(
            resolve_verdict_after_reorder(FlowVerdict::NotHttp, ReorderStatus::Unchanged),
            FlowVerdict::NotHttp
        );
    }

    #[test]
    fn reorder_budget_commits_only_when_called() {
        let mut dfa = ReorderState::default();
        assert!(dfa.desync_reorder_budget_remaining(1500, 8));
        assert!(!dfa.is_reordered_retransmit(1000));
        assert_eq!(dfa.desync_pkts, 0);
        assert_eq!(dfa.desync_bytes, 0);

        assert!(dfa.commit_desync_reorder(1000, 100, 1500, 8));
        assert_eq!(dfa.desync_pkts, 1);
        assert_eq!(dfa.desync_bytes, 100);
        assert!(dfa.is_reordered_retransmit(1050));
        assert!(!dfa.is_reordered_retransmit(1100));
    }

    #[test]
    fn packet_route_wins_without_synthesizing_a_wan_slot() {
        let mut conflicts = 0;
        let mut legacy_bogus = 0;
        for ct in 0..=24 {
            for skb in 0..=24 {
                let current = (ct << 26) | 0x0100_002c;
                let packet = (skb << 26) | 0x0020_002b;
                let (high, class) = split_connmark(current, packet, u32::MAX);
                let expected = if skb != 0 { skb } else { ct };
                assert_eq!(class, ConnMark::HttpKeepAlive);
                assert_eq!(high, (expected << 26) | 0x0120_0000);
                if ct != 0 && skb != 0 && ct != skb {
                    conflicts += 1;
                    legacy_bogus += usize::from((ct | skb) != ct && (ct | skb) != skb);
                }
            }
        }
        assert_eq!((conflicts, legacy_bogus), (552, 372));
        let (high, mark) = split_connmark(0x0500_002c, 0x0800_0000, MWAN_MARK_MASK);
        assert_eq!((high, mark), (0x0800_0000, ConnMark::HttpKeepAlive));
        assert_eq!(
            compute_desired_connmark(FlowVerdict::HttpKeepAlive, 0x0500_002c, high),
            Some(MarkUpdate::KeepAlive(0x0800_002c))
        );
        assert_eq!(split_connmark(0xfd00_002b, 0, 0), (0, ConnMark::NotHttp));
    }

    #[test]
    fn preserve_mark_mask_preserves_policy_routing_bits_without_touching_reserved_bits() {
        assert_eq!(parse_u32_mask("0xf0000000"), Some(0xf000_0000));
        assert_eq!(parse_u32_mask("0X30000000"), Some(0x3000_0000));
        assert_eq!(parse_u32_mask("4026531840"), Some(0xf000_0000));
        assert_eq!(parse_u32_mask("invalid"), None);

        // Low 20 bits reserved for ConnMark / DESYNC_INJECT_SO_MARK are always masked out.
        assert_eq!(sanitize_preserve_mark_mask(0xffff_ffff), 0xfff0_0000);

        let (high, mark) = split_connmark(0x2000_002b, 0, 0xf000_0000);
        assert_eq!(high, 0x2000_0000);
        assert_eq!(mark, ConnMark::NotHttp);

        let (high_uncls, mark_uncls) = split_connmark(0x1000_0000, 0, 0xf000_0000);
        assert_eq!(high_uncls, 0x1000_0000);
        assert_eq!(mark_uncls, ConnMark::Unclassified);

        assert_eq!(
            compute_desired_connmark(FlowVerdict::NotHttp, 0, 0x2000_0000),
            Some(MarkUpdate::NotHttp(0x2000_0000 | ConnMark::NOT_HTTP))
        );
        assert_eq!(
            compute_desired_connmark(FlowVerdict::NotHttp, 0x2000_002b, 0x2000_0000),
            None
        );
        assert_eq!(
            compute_desired_connmark(FlowVerdict::HttpCloseOffload, 0, 0x1000_0000),
            Some(MarkUpdate::KeepAlive(
                0x1000_0000 | ConnMark::HTTP_KEEPALIVE
            ))
        );
    }
}

#[cfg(test)]
mod counter_tests {
    use super::*;

    #[test]
    fn destroy_loss_is_distinct_from_listener_errors() {
        let stats = RuntimeStats::new();
        assert!(stats.record_destroy_error(&std::io::Error::from_raw_os_error(libc::ENOBUFS)));
        assert!(stats.record_destroy_error(&std::io::ErrorKind::InvalidData.into()));
        assert!(!stats.record_destroy_error(&std::io::ErrorKind::BrokenPipe.into()));
        assert_eq!(counter_value(&stats.ct_overruns), 1);
        assert_eq!(counter_value(&stats.ct_truncated), 1);
        assert_eq!(counter_value(&stats.ct_receive_errors), 1);
    }
}
