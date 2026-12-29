//! Separate accumulators per listener. Merge only when the supervisor samples.
use crate::counters::StatCounter;
use crate::tcp_stream::{SegmentOutcome, Sequence};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

macro_rules! counters {
    ($($name:ident),+ $(,)?)=>{
        #[derive(Default)]
        pub struct RuntimeStats { $(pub $name:StatCounter,)+ }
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
    ct_destroyed,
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
    ct_unmatched,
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
        } else if err.kind() == std::io::ErrorKind::InvalidData {
            self.ct_truncated.fetch_add(1, Ordering::Relaxed);
        } else if err.kind() == std::io::ErrorKind::InvalidInput {
            self.ct_malformed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.ct_receive_errors.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }
}
