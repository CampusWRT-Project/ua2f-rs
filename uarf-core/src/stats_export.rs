use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_UA_SAMPLES: usize = 32;
pub const MAX_UA_SAMPLE_LEN: usize = 96;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UaSample {
    pub src_ip: String,
    pub original_ua: String,
    pub hits: u64,
    pub last_seen: u64,
}

#[derive(Default)]
pub struct UaSampleTable {
    inner: Mutex<Vec<UaSample>>,
}

pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_src_ip(raw_pkt: &[u8]) -> String {
    let version = raw_pkt.first().map(|b| b >> 4);
    if version == Some(4) && raw_pkt.len() >= 16 {
        format!(
            "{}.{}.{}.{}",
            raw_pkt[12], raw_pkt[13], raw_pkt[14], raw_pkt[15]
        )
    } else if version == Some(6) && raw_pkt.len() >= 24 {
        let mut out = String::with_capacity(39);
        for i in 0..8 {
            if i > 0 {
                out.push(':');
            }
            let seg = u16::from_be_bytes([raw_pkt[8 + i * 2], raw_pkt[9 + i * 2]]);
            let _ = write!(&mut out, "{seg:x}");
        }
        out
    } else {
        "unknown".to_string()
    }
}

pub fn sanitize_ua_sample(raw: &[u8]) -> Option<String> {
    let mut s = String::with_capacity(raw.len().min(MAX_UA_SAMPLE_LEN));
    for &b in raw.iter().take(MAX_UA_SAMPLE_LEN) {
        if (0x20..=0x7e).contains(&b) {
            s.push(b as char);
        } else if b == b'\t' {
            s.push(' ');
        }
    }
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

impl UaSampleTable {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Vec::with_capacity(MAX_UA_SAMPLES)),
        }
    }

    /// Non-blocking cold-path recorder: uses `try_lock()` so worker threads never stall.
    pub fn record_packet(&self, raw_pkt: &[u8], raw_ua: &[u8]) {
        let Some(ua) = sanitize_ua_sample(raw_ua) else {
            return;
        };
        let Ok(mut guard) = self.inner.try_lock() else {
            return;
        };
        let src_ip = format_src_ip(raw_pkt);
        let now = unix_now_secs();
        self.record_locked(&mut guard, src_ip, ua, now);
    }

    fn record_locked(&self, entries: &mut Vec<UaSample>, src_ip: String, ua: String, now: u64) {
        // The lock serializes observations. Keep the newest sample last so eviction
        // and display order stay deterministic even when the wall clock steps back.
        if let Some(index) = entries
            .iter()
            .position(|e| e.src_ip == src_ip && e.original_ua == ua)
        {
            let mut entry = entries.remove(index);
            entry.hits = entry.hits.saturating_add(1);
            entry.last_seen = now;
            entries.push(entry);
        } else {
            if entries.len() == MAX_UA_SAMPLES {
                entries.remove(0);
            }
            entries.push(UaSample {
                src_ip,
                original_ua: ua,
                hits: 1,
                last_seen: now,
            });
        }
    }

    pub fn snapshot(&self) -> Vec<UaSample> {
        let entries = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        entries.iter().rev().cloned().collect()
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

pub struct NfqSnapshot {
    pub packets_seen: u64,
    pub l0_empty: u64,
    pub l1_hits: u64,
    pub not_http: u64,
    pub keepalive: u64,
    pub close_offload: u64,
    pub ua_rewritten: u64,
    pub l3_mutated: u64,
    pub ttl_rewritten: u64,
    pub ipid_zeroed: u64,
    pub tcp_ts_cleared: u64,
    pub tcp_win_rewritten: u64,
    pub quic_blocked: u64,
    pub desync_reordered: u64,
    pub desync_injected: u64,
    pub ct_destroyed: u64,
    pub verdicts_sent: u64,
    pub startup_accepted: u64,
    pub receive_errors: u64,
    pub verdict_errors: u64,
    pub ct_overruns: u64,
    pub ct_truncated: u64,
    pub ct_receive_errors: u64,
}

#[derive(Default)]
pub struct EbpfSnapshot {
    pub attached: bool,
    pub iface: String,
    pub dir: String,
    pub packets_seen: u64,
    pub ua_rewritten: u64,
    pub fallback_to_nfq: u64,
    pub ttl_rewritten: u64,
    pub ipid_zeroed: u64,
    pub tcp_ts_cleared: u64,
    pub tcp_win_rewritten: u64,
    pub quic_blocked: u64,
}

pub struct StatsMeta<'a> {
    pub stopping: bool,
    pub uptime_s: u64,
    pub pid: u32,
    pub queue_start: u16,
    pub queues: u16,
    pub ua_mode: &'a str,
    pub active_sessions: usize,
}

pub fn push_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn render_stats_json(
    ts: u64,
    meta: &StatsMeta<'_>,
    nfq: &NfqSnapshot,
    ebpf: &EbpfSnapshot,
    samples: &[UaSample],
) -> String {
    let total_packets = nfq.packets_seen.saturating_add(ebpf.packets_seen);
    let total_ua = nfq.ua_rewritten.saturating_add(ebpf.ua_rewritten);
    let total_ttl = nfq.ttl_rewritten.saturating_add(ebpf.ttl_rewritten);
    let total_ipid = nfq.ipid_zeroed.saturating_add(ebpf.ipid_zeroed);
    let total_tcpts = nfq.tcp_ts_cleared.saturating_add(ebpf.tcp_ts_cleared);
    let total_tcpwin = nfq.tcp_win_rewritten.saturating_add(ebpf.tcp_win_rewritten);
    let total_quic = nfq.quic_blocked.saturating_add(ebpf.quic_blocked);

    let mut out = String::with_capacity(2048 + samples.len() * 140);
    let _ = write!(
        out,
        "{{\"ts\":{ts},\"uptime_s\":{},\"pid\":{},\"queue_start\":{},\"queues\":{},\"ua_mode\":",
        meta.uptime_s, meta.pid, meta.queue_start, meta.queues
    );
    push_json_escaped(&mut out, meta.ua_mode);
    out.push_str(",\"state\":");
    push_json_escaped(&mut out, if meta.stopping { "stopping" } else { "running" });
    out.push_str(",\"ebpf_direction\":");
    push_json_escaped(&mut out, if ebpf.attached { &ebpf.dir } else { "none" });
    let _ = write!(
        out,
        ",\"active_sessions\":{},\"nfq\":{{\"packets_seen\":{},\"l0_empty\":{},\"l1_hits\":{},\"not_http\":{},\"keepalive\":{},\"close_offload\":{},\"ua_rewritten\":{},\"l3_mutated\":{},\"ttl_rewritten\":{},\"ipid_zeroed\":{},\"tcp_ts_cleared\":{},\"tcp_win_rewritten\":{},\"quic_blocked\":{},\"desync_reordered\":{},\"desync_injected\":{},\"ct_destroyed\":{},\"verdicts_sent\":{},\"startup_accepted\":{},\"receive_errors\":{},\"verdict_errors\":{},\"ct_overruns\":{},\"ct_truncated\":{},\"ct_receive_errors\":{}}},\"ebpf\":{{\"attached\":{},\"iface\":",
        meta.active_sessions,
        nfq.packets_seen,
        nfq.l0_empty,
        nfq.l1_hits,
        nfq.not_http,
        nfq.keepalive,
        nfq.close_offload,
        nfq.ua_rewritten,
        nfq.l3_mutated,
        nfq.ttl_rewritten,
        nfq.ipid_zeroed,
        nfq.tcp_ts_cleared,
        nfq.tcp_win_rewritten,
        nfq.quic_blocked,
        nfq.desync_reordered,
        nfq.desync_injected,
        nfq.ct_destroyed,
        nfq.verdicts_sent,
        nfq.startup_accepted,
        nfq.receive_errors,
        nfq.verdict_errors,
        nfq.ct_overruns,
        nfq.ct_truncated,
        nfq.ct_receive_errors,

        if ebpf.attached { "true" } else { "false" }
    );
    push_json_escaped(&mut out, &ebpf.iface);
    out.push_str(",\"dir\":");
    push_json_escaped(&mut out, &ebpf.dir);
    let _ = write!(
        out,
        ",\"packets_seen\":{},\"ua_rewritten\":{},\"fallback_to_nfq\":{},\"ttl_rewritten\":{},\"ipid_zeroed\":{},\"tcp_ts_cleared\":{},\"tcp_win_rewritten\":{},\"quic_blocked\":{}}},\"totals\":{{\"packets_seen\":{},\"ua_rewritten\":{},\"ttl_rewritten\":{},\"ipid_zeroed\":{},\"tcp_ts_cleared\":{},\"tcp_win_rewritten\":{},\"quic_blocked\":{}}},\"ua_samples\":[",
        ebpf.packets_seen,
        ebpf.ua_rewritten,
        ebpf.fallback_to_nfq,
        ebpf.ttl_rewritten,
        ebpf.ipid_zeroed,
        ebpf.tcp_ts_cleared,
        ebpf.tcp_win_rewritten,
        ebpf.quic_blocked,
        total_packets,
        total_ua,
        total_ttl,
        total_ipid,
        total_tcpts,
        total_tcpwin,
        total_quic
    );
    for (idx, item) in samples.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"ip\":");
        push_json_escaped(&mut out, &item.src_ip);
        out.push_str(",\"ua\":");
        push_json_escaped(&mut out, &item.original_ua);
        let _ = write!(
            out,
            ",\"hits\":{},\"last_seen\":{}}}",
            item.hits, item.last_seen
        );
    }
    out.push_str("]}\n");
    out
}

pub fn write_stats_atomic(path: &Path, json: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing stats filename")
    })?;
    // Never unlink a stale or unrelated file in a caller-selected directory.
    for attempt in 0..16 {
        let mut tmp_name = name.to_owned();
        tmp_name.push(format!(".tmp.{}.{attempt}", std::process::id()));
        let tmp_path = path.with_file_name(tmp_name);
        let mut file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        };
        let result = file.write_all(json.as_bytes());
        drop(file);
        let result = result.and_then(|()| fs::rename(&tmp_path, path));
        if result.is_err() {
            if let Err(err) = fs::remove_file(&tmp_path) {
                eprintln!("[uarf-core] stats cleanup failed: {err}");
            }
        }
        return result;
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "no unused stats temporary name",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_publish_preserves_colliding_files_and_cleans_up_on_failure() -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("uarf-stats-{pid}"));
        fs::create_dir(&dir)?;
        let path = dir.join("stats");
        let collision = dir.join(format!("stats.tmp.{pid}.0"));
        fs::write(&collision, "keep")?;
        write_stats_atomic(&path, "first")?;
        write_stats_atomic(&path, "last")?;
        assert_eq!(fs::read_to_string(&path)?, "last");
        assert_eq!(fs::read_to_string(&collision)?, "keep");
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        fs::remove_file(&path)?;
        fs::create_dir(&path)?;
        assert!(write_stats_atomic(&path, "fail").is_err());
        fs::remove_dir(&path)?;
        fs::remove_file(collision)?;
        fs::remove_dir(dir)
    }

    #[test]
    fn json_escaping_handles_quotes_backslashes_and_controls() {
        let mut out = String::new();
        push_json_escaped(&mut out, "Mozilla/5.0 \"Test\" \\ \n\x07");
        assert_eq!(out, "\"Mozilla/5.0 \\\"Test\\\" \\\\ \\n\\u0007\"");
    }

    #[test]
    fn ua_sample_table_dedups_and_bounds_capacity() {
        let tbl = UaSampleTable::new();
        let mut pkt = [0u8; 20];
        pkt[0] = 0x45;
        pkt[12..16].copy_from_slice(&[192, 168, 100, 208]);
        tbl.record_packet(&pkt, b"Dalvik/2.1.0 (Linux; U; Android 15)");
        tbl.record_packet(&pkt, b"Dalvik/2.1.0 (Linux; U; Android 15)");
        let snap = tbl.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].src_ip, "192.168.100.208");
        assert_eq!(snap[0].hits, 2);

        for i in 0..(MAX_UA_SAMPLES + 10) {
            let ua = format!("Agent-{i}");
            tbl.record_packet(&pkt, ua.as_bytes());
        }
        assert_eq!(tbl.snapshot().len(), MAX_UA_SAMPLES);
    }

    #[test]
    fn recency_is_independent_of_clock_steps() {
        let table = UaSampleTable::new();
        let mut entries = Vec::new();
        for i in 0..MAX_UA_SAMPLES {
            table.record_locked(&mut entries, i.to_string(), "agent".into(), 100);
        }
        table.record_locked(&mut entries, "0".into(), "agent".into(), 50);
        table.record_locked(&mut entries, "new".into(), "agent".into(), 40);
        assert_eq!(entries.len(), MAX_UA_SAMPLES);
        assert_eq!(entries.last().unwrap().src_ip, "new");
        assert_eq!(entries[MAX_UA_SAMPLES - 2].hits, 2);
        assert!(!entries.iter().any(|e| e.src_ip == "1"));
    }

    #[test]
    fn render_stats_json_produces_valid_structure() {
        let meta = StatsMeta {
            stopping: false,
            uptime_s: 42,
            pid: 1234,
            queue_start: 10010,
            queues: 4,
            ua_mode: "custom",
            active_sessions: 7,
        };
        let nfq = NfqSnapshot {
            packets_seen: 100,
            l0_empty: 50,
            l1_hits: 5,
            not_http: 20,
            keepalive: 10,
            close_offload: 2,
            ua_rewritten: 9,
            l3_mutated: 3,
            ttl_rewritten: 1,
            ipid_zeroed: 3,
            tcp_ts_cleared: 4,
            tcp_win_rewritten: 2,
            quic_blocked: 0,
            desync_reordered: 0,
            desync_injected: 0,
            ct_destroyed: 12,
            verdicts_sent: 0,
            startup_accepted: 0,
            receive_errors: 0,
            verdict_errors: 0,
            ct_overruns: 0,
            ct_truncated: 0,
            ct_receive_errors: 0,
        };
        let ebpf = EbpfSnapshot {
            attached: true,
            iface: "br-lan".to_string(),
            dir: "ingress".to_string(),
            packets_seen: 5000,
            ua_rewritten: 1,
            fallback_to_nfq: 10,
            ttl_rewritten: 0,
            ipid_zeroed: 5000,
            tcp_ts_cleared: 0,
            tcp_win_rewritten: 200,
            quic_blocked: 3,
        };
        let samples = vec![UaSample {
            src_ip: "192.168.100.208".to_string(),
            original_ua: "okhttp/4.12.0".to_string(),
            hits: 5,
            last_seen: 1700000000,
        }];
        let json = render_stats_json(1_700_000_001, &meta, &nfq, &ebpf, &samples);
        assert!(json.contains("\"ts\":1700000001,\"uptime_s\":42"));
        assert!(json.contains("\"state\":\"running\""));
        assert!(json.contains("\"ebpf_direction\":\"ingress\""));
        let stopped = render_stats_json(
            1,
            &StatsMeta {
                stopping: true,
                ..meta
            },
            &nfq,
            &EbpfSnapshot::default(),
            &[],
        );
        assert!(stopped.contains("\"state\":\"stopping\""));
        assert!(stopped.contains("\"ebpf_direction\":\"none\""));
        assert!(json.contains("\"last_seen\":1700000000"));
        assert!(json.contains("\"ua_rewritten\":10"));
        assert!(json.contains("\"packets_seen\":5100"));
        assert!(json.contains("\"ip\":\"192.168.100.208\""));
        assert!(json.contains("\"ua\":\"okhttp/4.12.0\""));
    }
}
