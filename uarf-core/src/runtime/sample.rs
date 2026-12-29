use std::fmt::Write as _;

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
    #[cfg(test)]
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

    #[cfg(test)]
    pub fn snapshot(&self) -> Vec<UaSample> {
        let entries = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        entries.iter().rev().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
