mod budget;
mod runtime;
use runtime::{config, queue_stats, readiness, worker};
mod session_key;
use queue_stats::RuntimeStats;
mod cache;
mod checksum;
#[cfg(feature = "ebpf")]
use runtime::ebpf_loader;
mod http_dfa;
mod l3_desync;
mod netlink;
mod packet;
#[cfg(test)]
mod regression_tests;
mod stats_export;
mod tcp_stream;

use crate::http_dfa::FlowVerdict;
use crate::worker::Worker;
use config::parse_args;
use counters::{RateLimit, StatCounter};
#[cfg(feature = "ebpf")]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use uarf_common::{sanitize_preserve_mark_mask, ConnMark, UARF_RESERVED_MARK_MASK};

use crate::cache::SessionTable;
use crate::netlink::{retry_queue_busy, ConntrackDestroyListener, NfqSocket, MAX_PACKET_COPY};
use crate::readiness::{Phase, Readiness};
use crate::stats_export::Publisher;
use stats_export::State;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static FLUSH_STATS: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

extern "C" fn handle_usr1(_sig: libc::c_int) {
    FLUSH_STATS.store(true, Ordering::Relaxed);
}

#[cfg(test)]
fn counter_value(counter: &StatCounter) -> u64 {
    counter.load(Ordering::Relaxed)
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

    let cfg = parse_args()?;
    let mut proof = Readiness::new(&cfg)?;
    proof.publish(&cfg, Phase::Preparing)?;
    let result = run(&cfg, &mut proof);
    if result.is_err() {
        proof.publish(&cfg, Phase::Failed)?;
    }
    result
}

fn run(cfg: &config::Config, proof: &mut Readiness) -> std::io::Result<()> {
    cfg.plan.preflight()?;
    let sessions = Arc::new(SessionTable::planned(&cfg.plan));
    let stats = Arc::new(RuntimeStats::new());
    let mut per_queue = Vec::new();
    // ResourcePlan::validate checked this closed interval before any bind.
    let queue_end = cfg.plan.queue_start + (cfg.plan.queues - 1);
    eprintln!(
        "[uarf-core] starting on NFQUEUE {}..={} (workers={}, ua_mode={})",
        cfg.plan.queue_start,
        queue_end,
        cfg.plan.queues,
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
    let mut nfq_sockets = Vec::with_capacity(cfg.plan.queues as usize);
    for idx in 0..cfg.plan.queues {
        let qnum = cfg.plan.queue_start + idx;
        match retry_queue_busy(
            || {
                NfqSocket::open(
                    qnum,
                    cfg.plan.maxlen,
                    MAX_PACKET_COPY,
                    cfg.plan.rcvbuf_request,
                )
            },
            || {
                thread::sleep(Duration::from_millis(50));
                !SHUTDOWN.load(Ordering::Relaxed)
            },
        ) {
            Ok(sock) => {
                proof.bind(qnum, sock.binding()?);
                let local = Arc::new(RuntimeStats::new());
                local
                    .startup_accepted
                    .fetch_add(sock.startup_accepted, Ordering::Relaxed);
                local
                    .packets_received
                    .fetch_add(sock.startup_accepted, Ordering::Relaxed);
                local
                    .verdicts_sent
                    .fetch_add(sock.startup_accepted, Ordering::Relaxed);
                per_queue.push(local);
                nfq_sockets.push((qnum, sock));
            }
            Err(e) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("failed to bind NFQUEUE {qnum}: {e}"),
                ))
            }
        }
    }
    let listener = ConntrackDestroyListener::open();
    if let Ok(ct) = &listener {
        proof.listener(ct.grant()?);
    } else if listener
        .as_ref()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::InvalidData)
    {
        return Err(std::io::Error::other("unqualified CT socket grant"));
    } else {
        stats.ct_unavailable.fetch_add(1, Ordering::Relaxed);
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
            match listener {
                Ok(mut listener) => {
                    while !SHUTDOWN.load(Ordering::Relaxed) {
                        if let Err(err) = listener.poll_destroyed(|ct| {
                            if ct.destroy_identity().is_some_and(|id|ct_sessions.destroy(id)) {
                                ct_stats.ct_destroyed.fetch_add(1, Ordering::Relaxed);
                            }else{ct_stats.ct_unmatched.fetch_add(1,Ordering::Relaxed);}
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
    let mut workers = Vec::with_capacity(cfg.plan.queues as usize);
    let (sender, receiver) = std::sync::mpsc::sync_channel(nfq_sockets.len());
    for ((qnum, sock), local) in nfq_sockets.into_iter().zip(&per_queue) {
        let ready = sender.clone();
        let worker = Worker {
            queue_num: qnum,
            cfg: cfg.clone(),
            sessions: Arc::clone(&sessions),
            stats: Arc::clone(local),
            ua_samples: None,
        };
        let h = thread::Builder::new()
            .name(format!("nfq-{qnum}"))
            .stack_size(256 * 1024)
            .spawn(move || worker.run(sock, ready))
            .map_err(|e| std::io::Error::new(e.kind(), format!("starting nfq-{qnum}: {e}")))?;
        workers.push(h);
    }

    drop(sender);
    let mut ready = Vec::new();
    for _ in &workers {
        ready.push(
            receiver
                .recv_timeout(Duration::from_secs(3))
                .map_err(|_| std::io::Error::other("worker readiness timeout"))?,
        );
    }
    ready.sort_unstable();
    if ready.iter().copied().ne(cfg.plan.queue_start..=queue_end) {
        return Err(std::io::Error::other("worker IDs mismatch"));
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

    #[cfg(not(feature = "ebpf"))]
    let links = cfg.ebpf_iface.is_none();
    #[cfg(feature = "ebpf")]
    let mut links = cfg.ebpf_iface.is_none();
    #[cfg(feature = "ebpf")]
    if let Some(fp) = &ebpf_guard {
        links = fp.verified();
        proof.tc(fp);
    }
    let healthy = proof.queues(cfg)?;
    let mut controller = budget::Controller::default();
    controller.sample(
        sessions.signal(),
        budget::available_kib(),
        cfg.plan.reserve_kib,
        Some(healthy),
        sessions.grant(),
    );
    if SHUTDOWN.load(Ordering::Relaxed) || workers.iter().any(thread::JoinHandle::is_finished) {
        return Err(std::io::Error::other("worker stopped before readiness"));
    }
    proof.pressure(sessions.signal());
    proof.publish(
        cfg,
        if links {
            Phase::Applied
        } else {
            Phase::Degraded
        },
    )?;
    let mut stats_log = RateLimit::default();
    let mut publisher = Publisher {
        config: cfg,
        sessions: &sessions,
        ct: &stats,
        queues: &per_queue,
        seq: 0,
        errors: 0,
    };
    let mut export = |proof: &Readiness, state: State| {
        if cfg.stats_file.is_none() {
            return;
        }
        #[cfg(feature = "ebpf")]
        let tc = stats_export::tc_snapshot(
            ebpf_guard.as_ref().and_then(|fp| fp.read_stats()),
            ebpf_guard.as_ref().map(|fp| fp.iface()),
            &cfg.ebpf_dir,
        );
        #[cfg(not(feature = "ebpf"))]
        let tc = stats_export::tc_snapshot(None, None, "");
        if let Err(err) = publisher.publish(proof, tc, state) {
            if matches!(state, State::Stopping) || stats_log.allow() {
                eprintln!("[uarf-core] stats publication failed: {err}");
            }
        }
    };
    export(proof, State::Running);
    let mut last_flush = Instant::now();
    let mut last_sample = last_flush;
    let mut last_proof = last_flush;
    while !SHUTDOWN.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(100));
        if last_sample.elapsed() >= Duration::from_secs(1) {
            last_sample = Instant::now();
            if workers.iter().any(thread::JoinHandle::is_finished) || ct_handle.is_finished() {
                return Err(std::io::Error::other("listener exited"));
            }
            let healthy = proof.queues(cfg)?;
            controller.sample(
                sessions.signal(),
                budget::available_kib(),
                cfg.plan.reserve_kib,
                Some(healthy),
                sessions.grant(),
            );
            if !sessions.signal().open() {
                sessions.sweep_expired(Instant::now());
            }
            if last_proof.elapsed() >= Duration::from_secs(4) {
                #[cfg(feature = "ebpf")]
                if ebpf_guard.as_ref().is_some_and(|fp| !fp.verified()) {
                    return Err(std::io::Error::other("TC link replaced"));
                }
                proof.pressure(sessions.signal());
                proof.publish(
                    cfg,
                    if links {
                        Phase::Applied
                    } else {
                        Phase::Degraded
                    },
                )?;
                last_proof = Instant::now();
            }
        }
        if FLUSH_STATS.swap(false, Ordering::Relaxed)
            || last_flush.elapsed() >= Duration::from_secs(cfg.stats_interval)
        {
            export(proof, State::Running);
            last_flush = Instant::now();
        }
    }
    proof.publish(cfg, Phase::Stopping)?;
    for h in workers {
        h.join()
            .map_err(|_| std::io::Error::other("NFQUEUE worker panicked"))?;
    }
    ct_handle
        .join()
        .map_err(|_| std::io::Error::other("conntrack listener panicked"))?;
    export(proof, State::Stopping);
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

pub(crate) mod counters {
    //! Maintain 64-bit telemetry even on routers without native 64-bit atomics.
    use std::time::{Duration, Instant};

    #[cfg(target_has_atomic = "64")]
    pub(crate) type StatCounter = std::sync::atomic::AtomicU64;

    #[cfg(any(test, not(target_has_atomic = "64")))]
    #[derive(Default)]
    pub(crate) struct LockedCounter(std::sync::Mutex<u64>);

    #[cfg(not(target_has_atomic = "64"))]
    pub(crate) type StatCounter = LockedCounter;

    #[cfg(any(test, not(target_has_atomic = "64")))]
    impl LockedCounter {
        pub(crate) fn load(&self, _: std::sync::atomic::Ordering) -> u64 {
            *self.0.lock().unwrap_or_else(|p| p.into_inner())
        }

        pub(crate) fn fetch_add(&self, delta: u64, _: std::sync::atomic::Ordering) -> u64 {
            let mut value = self.0.lock().unwrap_or_else(|p| p.into_inner());
            let previous = *value;
            *value = previous.wrapping_add(delta);
            previous
        }
    }

    #[derive(Default)]
    pub(crate) struct RateLimit(Option<Instant>);

    impl RateLimit {
        pub(crate) fn allow(&mut self) -> bool {
            if self
                .0
                .is_some_and(|last| last.elapsed() < Duration::from_secs(10))
            {
                return false;
            }
            self.0 = Some(Instant::now());
            true
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::atomic::Ordering::Relaxed;

        #[test]
        fn counters_cross_the_32_bit_boundary() {
            let native = StatCounter::default();
            let fallback = LockedCounter::default();
            for delta in [u64::from(u32::MAX), 2] {
                native.fetch_add(delta, Relaxed);
                fallback.fetch_add(delta, Relaxed);
            }
            assert_eq!(native.load(Relaxed), 4_294_967_297);
            assert_eq!(fallback.load(Relaxed), 4_294_967_297);
        }

        #[test]
        fn repeated_logs_are_suppressed_until_cooldown() {
            let mut limiter = RateLimit::default();
            assert!(limiter.allow());
            assert!(!limiter.allow());
            limiter.0 = limiter.0.map(|last| last - Duration::from_secs(11));
            assert!(limiter.allow());
        }
    }
}
