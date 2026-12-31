//! Separate accumulators per listener. Merge only when the supervisor samples.
use crate::counters::StatCounter;
use crate::netlink::Heartbeat;
use crate::tcp_stream::{SegmentOutcome, Sequence};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

macro_rules! counters {
    ($($name:ident),+ $(,)?)=>{
        #[derive(Default)]
        pub struct RuntimeStats { pub heartbeat:Heartbeat, $(pub $name:StatCounter,)+ }
        impl RuntimeStats{
            pub fn snapshot(&self)->Value{
                let mut data=json!({});
                $(data[stringify!($name)]=Value::from(self.$name.load(Ordering::Relaxed));)+
                data
            }
        }
    }
}
counters!(
    packets_seen,
    empty_payload_fastpath,
    l1_non_http_hits,
    marked_not_http,
    marked_keepalive,
    marked_close_offload,
    ua_rewritten,
    l3_mutated,
    ttl_rewritten,
    ipid_zeroed,
    tcp_ts_cleared,
    tcp_win_rewritten,
    quic_blocked,
    desync_reordered,
    desync_injected,
    verdicts_sent,
    startup_accepted,
    receive_errors,
    verdict_errors,
    ct_overruns,
    ct_truncated,
    ct_receive_errors,
    packets_received,
    handler_entries,
    incomplete_copy_drops,
    malformed_drops,
    unknown_tails,
    drops_sent,
    admission_refused,
    capacity_refused,
    pressure_refused,
    ineligible_refused,
    ambiguous_refused,
    admitted,
    existing,
    contiguous_advance,
    complete_replay,
    partial_overlap,
    forward_gap,
    replay_floor_hit,
    held_body,
    range_exhaustion,
    after_close,
    oversized_history,
    fresh_feeds,
    reset_removed,
    terminal_removed,
    malformed_ct,
    ct_malformed,
    ct_unavailable,
);

impl RuntimeStats {
    pub fn record_segment(&self, event: SegmentOutcome) {
        let counter = match event.sequence {
            Sequence::Contiguous => &self.contiguous_advance,
            Sequence::Replay => &self.complete_replay,
            Sequence::Overlap => &self.partial_overlap,
            Sequence::Gap => &self.forward_gap,
            Sequence::Floor => &self.replay_floor_hit,
            Sequence::RangeFull => &self.range_exhaustion,
            Sequence::HeldBody => &self.held_body,
            Sequence::AfterClose => &self.after_close,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        if event.fresh_len > 0 {
            self.fresh_feeds.fetch_add(1, Ordering::Relaxed);
        }
        if event.oversized {
            self.oversized_history.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_destroy_error(&self, err: &std::io::Error) -> bool {
        if err.raw_os_error() == Some(libc::ENOBUFS) {
            self.ct_overruns.fetch_add(1, Ordering::Relaxed);
        } else if err.raw_os_error().is_none() && err.kind() == std::io::ErrorKind::InvalidData {
            self.ct_truncated.fetch_add(1, Ordering::Relaxed);
        } else if err.raw_os_error().is_none() && err.kind() == std::io::ErrorKind::InvalidInput {
            self.ct_malformed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.ct_receive_errors.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }
}

#[derive(Default, Clone, Copy)]
pub struct Reading {
    sent: u64,
    word: u32,
}

impl RuntimeStats {
    pub fn reading(&self) -> Option<Reading> {
        for _ in 0..3 {
            let word = self.heartbeat.word();
            let sent = self.verdicts_sent.load(Ordering::Relaxed);
            std::sync::atomic::fence(Ordering::Acquire);
            if word == self.heartbeat.word() {
                return Some(Reading { sent, word });
            }
        }
        None
    }
}

#[derive(Default)]
pub struct Progress {
    last: Option<Reading>,
    at: u64,
    port: u32,
    depth: u32,
    delta: Option<u64>,
    no_verdict: u8,
    stopped: u8,
    pub stalled: bool,
    growth: crate::budget::Backlog,
}
impl Progress {
    pub fn sample(
        &mut self,
        now: u64,
        port: u32,
        depth: u32,
        limit: u32,
        current: Option<Reading>,
    ) {
        let old = self.last;
        let gap = now.saturating_sub(self.at);
        let rebound = port != self.port;
        self.at = now;
        self.port = port;
        self.depth = depth;
        self.last = current;
        self.delta = None;
        if let Some((a, b)) = old
            .zip(current)
            .filter(|(a, b)| !rebound && (750..=1500).contains(&gap) && b.sent >= a.sent)
        {
            let delta = b.sent - a.sent;
            self.delta = Some(delta);
            self.no_verdict = if depth > 0 && delta == 0 {
                self.no_verdict.saturating_add(1)
            } else {
                0
            };
            let stopped = a.word >> 3 == b.word >> 3 && delta == 0;
            self.stopped = if stopped {
                self.stopped.saturating_add(1)
            } else {
                0
            };
            if self.no_verdict >= 3 || self.stopped >= 3 {
                self.stalled = true;
            } else if delta > 0 || (depth == 0 && !stopped) {
                self.stalled = false;
            }
            self.growth.sample(depth, limit, delta);
        } else {
            self.no_verdict = 0;
            self.stopped = 0;
            self.growth = Default::default();
            // Missing evidence cannot revive a known-stalled binding.
            if rebound {
                self.stalled = false;
            }
        }
    }
    pub fn warning(&self) -> bool {
        self.growth.warning()
    }
    pub fn describe(&self, queue: u16) -> Value {
        let stages = [
            "receive", "callback", "send", "eintr", "partial", "error", "idle", "unknown",
        ];
        json!({"queue":queue,"depth":self.depth,"verdict_delta":self.delta,
            "heartbeat":self.last.map(|r| r.word>>3),
            "phase":self.last.map(|r| stages[(r.word&7) as usize]),
            "stalled":self.stalled,"backlog_warning":self.warning()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::Stage;
    #[test]
    fn stopped_loop_and_nonempty_queue_revoke_independently() {
        assert!(size_of::<Progress>() + size_of::<Heartbeat>() <= 112);
        for stage in [Stage::Callback, Stage::Send, Stage::Receive] {
            let stats = RuntimeStats::new();
            stats.heartbeat.enter(stage);
            let mut progress = Progress::default();
            for tick in 0..=3 {
                progress.sample(tick * 1000, 42, 0, 256, stats.reading());
                assert_eq!(progress.stalled, tick == 3);
            }
            progress.sample(4000, 42, 0, 256, None);
            assert!(progress.stalled);
            progress.sample(5000, 43, 0, 256, stats.reading());
            assert!(!progress.stalled);
            for tick in 6..=65 {
                stats.heartbeat.complete(Stage::Idle);
                progress.sample(tick * 1000, 43, 0, 256, stats.reading());
                assert!(!progress.stalled);
            }
            for tick in 66..=68 {
                stats.heartbeat.complete(Stage::Interrupted);
                progress.sample(tick * 1000, 43, 20, 256, stats.reading());
                assert_eq!(progress.stalled, tick == 68);
                assert_eq!(progress.describe(1)["phase"], "eintr");
            }
            stats.verdicts_sent.fetch_add(2, Ordering::Relaxed);
            stats.heartbeat.complete(Stage::Partial);
            progress.sample(69000, 43, 20, 256, stats.reading());
            assert_eq!(progress.describe(1)["phase"], "partial");
            assert_eq!(progress.delta, Some(2));
            assert!(!progress.stalled);
        }
    }
    #[test]
    fn rebind_reset_torn_and_scheduling_gaps_discard_baselines() {
        let mut progress = Progress::default();
        let mut port = 1;
        let mut now = 0;
        let mut sent = 400;
        for n in 0..4 {
            for _ in 0..3 {
                now += 1000;
                progress.sample(now, port, 20, 256, Some(Reading { sent, word: 0 }));
                assert!(!progress.stalled);
            }
            match n {
                0 => port += 1,
                1 => sent = 0,
                2 => now += 5000,
                _ => {}
            }
            now += 1000;
            progress.sample(
                now,
                port,
                20,
                256,
                (n != 3).then_some(Reading { sent, word: 0 }),
            );
            assert!(progress.delta.is_none() && !progress.stalled);
            progress.sample(now + 1, port, 0, 256, None);
        }
    }
    #[test]
    fn rising_depth_only_warns_while_draining_verdicts() {
        for depths in [
            [10, 20, 30, 40, 50, 60, 70, 80, 90, 100],
            [60; 10],
            [60, 60, 60, 60, 60, 100, 60, 60, 60, 60],
            [0; 10],
        ] {
            let mut progress = Progress::default();
            for (i, depth) in std::iter::once(0).chain(depths).chain([0]).enumerate() {
                let sent = i as u64;
                progress.sample(sent * 1000, 10, depth, 100, Some(Reading { sent, word: 0 }));
                assert_eq!(progress.warning(), depths[0] == 10 && (7..=10).contains(&i));
                assert!(!progress.stalled);
            }
        }
    }
}
