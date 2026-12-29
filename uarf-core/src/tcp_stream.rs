//! Sequence-aware owner of the HTTP DFA. Gaps are dropped, not parsed out of
//! order: TCP will retry them after the missing bytes have arrived. Old bytes
//! are rewritten from retained sequence ranges, never from a fresh parser.
use std::collections::VecDeque;

use smallvec::SmallVec;

use crate::http_dfa::{FlowVerdict, HttpStreamDfa, UaSpan};

const HISTORY_PACKETS: usize = 128;
const HISTORY_BYTES: usize = 65_536;
const MAX_SPANS_PER_STREAM: usize = HISTORY_PACKETS * 2;
const MAX_OOB_BODY_RANGES: usize = 8;

struct RewriteRecord {
    seq: u32,
    // Both segments and spans are nonempty. Store 1..=65536 in 16 bits.
    len_minus_one: u16,
    span_count: u16,
}

// One ring for the entire stream avoids a heap allocation per multi-header
// record. Record order and span order always advance together.
struct RewriteSpan {
    offset: u16,
    len_minus_one: u16,
    repl_offset: u32,
}

pub const REPLAY_BYTES_PER_STREAM: usize =
    HISTORY_PACKETS * size_of::<RewriteRecord>() + MAX_SPANS_PER_STREAM * size_of::<RewriteSpan>();

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sequence {
    #[default]
    Contiguous,
    Replay,
    Overlap,
    HeldBody,
    Gap,
    Floor,
    RangeFull,
    AfterClose,
}
#[derive(Default)]
pub struct SegmentOutcome {
    pub sequence: Sequence,
    pub oversized: bool,
    pub fresh_len: usize,
}
pub struct TcpStream {
    dfa: HttpStreamDfa,
    history: VecDeque<RewriteRecord>,
    history_bytes: usize,
    history_spans: VecDeque<RewriteSpan>,
    syn_seq: Option<u32>,
    next_seq: Option<u32>,
    verdict: FlowVerdict,
    /// Out-of-order TCP ranges already accepted strictly inside a `Content-Length` body.
    oob_body_ranges: SmallVec<[(u32, u32); MAX_OOB_BODY_RANGES]>,
}

impl TcpStream {
    pub fn new() -> Self {
        Self {
            dfa: HttpStreamDfa::new(),
            history: VecDeque::new(),
            history_bytes: 0,
            history_spans: VecDeque::new(),
            syn_seq: None,
            next_seq: None,
            verdict: FlowVerdict::NeedMore,
            oob_body_ranges: SmallVec::new(),
        }
    }

    fn record_oob_body_range(&mut self, start: u32, end: u32) -> bool {
        for r in &mut self.oob_body_ranges {
            let s_le_re = (start.wrapping_sub(r.1) as i32) <= 0;
            let e_ge_rs = (end.wrapping_sub(r.0) as i32) >= 0;
            if s_le_re && e_ge_rs {
                if (start.wrapping_sub(r.0) as i32) < 0 {
                    r.0 = start;
                }
                if (end.wrapping_sub(r.1) as i32) > 0 {
                    r.1 = end;
                }
                return true;
            }
        }
        if self.oob_body_ranges.len() >= MAX_OOB_BODY_RANGES {
            return false;
        }
        self.oob_body_ranges.push((start, end));
        true
    }

    fn drain_contiguous_oob_body(&mut self) {
        while let Some(expected) = self.next_seq {
            let mut progressed = false;
            let mut idx = 0;
            while idx < self.oob_body_ranges.len() {
                let (s, e) = self.oob_body_ranges[idx];
                if (s.wrapping_sub(expected) as i32) <= 0 {
                    self.oob_body_ranges.swap_remove(idx);
                    let advance = e.wrapping_sub(expected) as i32;
                    if advance > 0 {
                        let adv = advance as u32;
                        self.dfa.advance_fixed_body(adv as u64);
                        self.next_seq = Some(expected.wrapping_add(adv));
                        progressed = true;
                        break;
                    }
                } else {
                    idx += 1;
                }
            }
            if !progressed {
                break;
            }
        }
        if self.dfa.is_closed_offload() {
            self.verdict = FlowVerdict::HttpCloseOffload;
        }
    }

    /// Signed TCP serial distance from the first byte not yet consumed.
    pub fn sequence_offset(&self, seq: u32) -> Option<i32> {
        self.next_seq
            .map(|expected| seq.wrapping_sub(expected) as i32)
    }

    pub fn observe_syn(&mut self, seq: u32) -> bool {
        if self.syn_seq == Some(seq) {
            return true;
        }
        // Ignore mid-stream SYNs once payload has already been seen on this conntrack flow
        // (avoids spoofed/late SYN resetting DFA state mid-request).
        if self.next_seq.is_some()
            && (self.syn_seq.is_none() || self.next_seq != self.syn_seq.map(|s| s.wrapping_add(1)))
        {
            return false;
        }
        *self = Self::new();
        self.syn_seq = Some(seq);
        // RFC 7413 TFO SYNs carry payload starting at seq+1; keep next_seq at seq+1 either way.
        self.next_seq = Some(seq.wrapping_add(1));
        true
    }

    /// `None` means the packet must be dropped; no parser state was advanced.
    /// Retransmits older than our bounded history fail closed rather than leak.
    #[cfg(test)]
    pub fn reserved_ring_bytes(&self) -> usize {
        self.history.capacity() * size_of::<RewriteRecord>()
            + self.history_spans.capacity() * size_of::<RewriteSpan>()
    }

    #[cfg(test)]
    pub fn feed_segment(
        &mut self,
        seq: u32,
        payload: &[u8],
        spans: &mut SmallVec<[UaSpan; 8]>,
    ) -> Option<FlowVerdict> {
        self.observe_segment(seq, payload, spans, &mut SegmentOutcome::default())
    }
    pub fn observe_segment(
        &mut self,
        seq: u32,
        payload: &[u8],
        spans: &mut SmallVec<[UaSpan; 8]>,
        outcome: &mut SegmentOutcome,
    ) -> Option<FlowVerdict> {
        *outcome = SegmentOutcome::default();
        spans.clear();
        let diff = self.sequence_offset(seq).unwrap_or(0);
        if diff > 0 {
            // Allow out-of-order segments strictly inside a known fixed-length HTTP body
            // (zero chance of containing headers) so Wi-Fi reordering does not stall POST uploads.
            if self
                .dfa
                .is_within_fixed_body(diff as u64, payload.len() as u64)
            {
                if self.record_oob_body_range(seq, seq.wrapping_add(payload.len() as u32)) {
                    outcome.sequence = Sequence::HeldBody;
                    return Some(self.verdict);
                }
                outcome.sequence = Sequence::RangeFull;
            } else {
                outcome.sequence = Sequence::Gap;
            }
            return None;
        }
        let overlap = if diff < 0 {
            diff.unsigned_abs() as usize
        } else {
            0
        };
        let old_len = overlap.min(payload.len());
        if old_len > 0 {
            outcome.sequence = Sequence::Floor;
            let first = self.history.front()?;
            if (seq.wrapping_sub(first.seq) as i32) < 0 {
                return None;
            }
            let mut retained = self.history_spans.iter();
            for record in &self.history {
                for span in retained.by_ref().take(usize::from(record.span_count)) {
                    let relative = record
                        .seq
                        .wrapping_add(u32::from(span.offset))
                        .wrapping_sub(seq) as i32 as i64;
                    let start = relative.max(0) as usize;
                    let end = (relative + i64::from(span.len_minus_one) + 1)
                        .min(old_len as i64)
                        .max(0) as usize;
                    if end > start {
                        spans.push(UaSpan {
                            offset: start,
                            len: end - start,
                            repl_offset: span.repl_offset as usize
                                + (start as i64 - relative) as usize,
                        });
                    }
                }
            }
        }
        if overlap >= payload.len() {
            outcome.sequence = Sequence::Replay;
            return Some(self.verdict);
        }
        if self.verdict == FlowVerdict::HttpCloseOffload {
            spans.clear();
            outcome.sequence = Sequence::AfterClose;
            return None;
        }
        let new_seq = seq.wrapping_add(old_len as u32);
        let mut fresh = SmallVec::<[UaSpan; 8]>::new();
        self.verdict = self.dfa.feed(&payload[old_len..], &mut fresh);
        let len = payload.len() - old_len;
        spans.extend(fresh.iter().map(|span| UaSpan {
            offset: span.offset + old_len,
            ..*span
        }));
        outcome.fresh_len = len;
        outcome.sequence = if old_len == 0 {
            Sequence::Contiguous
        } else {
            Sequence::Overlap
        };
        self.retain_segment(new_seq, len, &fresh);
        outcome.oversized = self.history.is_empty();
        self.next_seq = Some(seq.wrapping_add(payload.len() as u32));
        if !self.oob_body_ranges.is_empty() {
            self.drain_contiguous_oob_body();
        }
        Some(self.verdict)
    }
    fn retain_segment(&mut self, seq: u32, len: usize, spans: &[UaSpan]) {
        // Never retain a partial record. An unrepresentable segment advances
        // the replay floor, so a retry fails closed instead of missing spans.
        if len > HISTORY_BYTES
            || spans.len() > MAX_SPANS_PER_STREAM
            || spans.iter().any(|s| u32::try_from(s.repl_offset).is_err())
        {
            self.history.clear();
            self.history_spans.clear();
            self.history_bytes = 0;
            return;
        }
        // Evict before pushing into either power-of-two ring to avoid doubling.
        while self.history.len() >= HISTORY_PACKETS
            || len > HISTORY_BYTES - self.history_bytes
            || self.history_spans.len() + spans.len() > MAX_SPANS_PER_STREAM
        {
            let Some(old) = self.history.pop_front() else {
                break;
            };
            self.history_bytes -= usize::from(old.len_minus_one) + 1;
            self.history_spans.drain(..usize::from(old.span_count));
        }
        for span in spans {
            self.history_spans.push_back(RewriteSpan {
                offset: span.offset as u16,
                len_minus_one: (span.len - 1) as u16,
                repl_offset: span.repl_offset as u32,
            });
        }
        self.history.push_back(RewriteRecord {
            seq,
            len_minus_one: (len - 1) as u16,
            span_count: spans.len() as u16,
        });
        self.history_bytes += len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_dfa::fill_ua_replacement;

    #[test]
    fn syn_and_payload_wrap_the_sequence_space() {
        let mut stream = TcpStream::new();
        stream.observe_syn(u32::MAX);
        assert_eq!(stream.sequence_offset(0), Some(0));
        let mut spans = SmallVec::new();
        assert!(stream.feed_segment(0, b"GET ", &mut spans).is_some());
        stream.observe_syn(u32::MAX);
        assert_eq!(stream.sequence_offset(4), Some(0));
        assert_eq!(stream.sequence_offset(u32::MAX), Some(-5));
    }

    fn rewrite(stream: &mut TcpStream, seq: u32, input: &[u8]) -> Option<Vec<u8>> {
        let mut spans = SmallVec::new();
        stream.feed_segment(seq, input, &mut spans)?;
        let mut output = input.to_vec();
        for span in spans {
            fill_ua_replacement(
                &mut output[span.offset..span.offset + span.len],
                b"CustomAgent",
                span.repl_offset,
            );
        }
        Some(output)
    }

    #[test]
    fn split_name_and_value_retransmit_with_original_template_offsets() {
        let mut stream = TcpStream::new();
        let first = b"GET / HTTP/1.1\r\nUser-Ag";
        let second = b"ent: Secret";
        let third = b"UA/1.0\r\n\r\n";
        rewrite(&mut stream, 100, first).unwrap();
        let seq2 = 100 + first.len() as u32;
        let seq3 = seq2 + second.len() as u32;
        let o2 = rewrite(&mut stream, seq2, second).unwrap();
        let o3 = rewrite(&mut stream, seq3, third).unwrap();
        assert_eq!(o2, b"ent: Custom");
        assert_eq!(o3, b"Agent \r\n\r\n");
        assert_eq!(rewrite(&mut stream, seq2, second).unwrap(), o2);
        assert_eq!(rewrite(&mut stream, seq3, third).unwrap(), o3);
        let joined = [second.as_slice(), third.as_slice()].concat();
        assert_eq!(
            rewrite(&mut stream, seq2, &joined).unwrap(),
            [o2, o3].concat()
        );
    }

    #[test]
    fn gap_is_dropped_without_advancing_and_retry_succeeds() {
        let mut stream = TcpStream::new();
        stream.observe_syn(99);
        let first = b"GET / HTTP/1.1\r\nUser-Ag";
        let second = b"ent: ";
        let third = b"SecretUA/1.0\r\n\r\n";
        let seq2 = 100 + first.len() as u32;
        let seq3 = seq2 + second.len() as u32;
        assert!(rewrite(&mut stream, seq3, third).is_none());
        rewrite(&mut stream, 100, first).unwrap();
        assert!(rewrite(&mut stream, seq3, third).is_none());
        assert_eq!(stream.next_seq, Some(seq2));
        rewrite(&mut stream, seq2, second).unwrap();
        assert_eq!(
            rewrite(&mut stream, seq3, third).unwrap(),
            b"CustomAgent \r\n\r\n"
        );
    }

    #[test]
    fn partial_overlap_only_feeds_new_suffix_and_sequence_wraps() {
        let mut stream = TcpStream::new();
        let request = b"GET / HTTP/1.1\r\nUser-Agent: SecretUA/1.0\r\n\r\n";
        let seq = u32::MAX - 20;
        rewrite(&mut stream, seq, &request[..34]).unwrap();
        let output = rewrite(&mut stream, seq.wrapping_add(30), &request[30..]).unwrap();
        assert_eq!(output, b"stomAgent \r\n\r\n");
        assert_eq!(
            stream.next_seq,
            Some(seq.wrapping_add(request.len() as u32))
        );
    }

    #[test]
    fn close_retransmits_still_rewrite_and_fin_does_not_need_to_evict_history() {
        let mut stream = TcpStream::new();
        let request = b"GET / HTTP/1.1\r\nUser-Agent: SecretUA/1.0\r\nConnection: close\r\n\r\n";
        let first = rewrite(&mut stream, 100, request).unwrap();
        assert_eq!(stream.verdict, FlowVerdict::HttpCloseOffload);
        assert_eq!(rewrite(&mut stream, 100, request).unwrap(), first);
        assert!(rewrite(&mut stream, 100 + request.len() as u32, b"extra").is_none());
    }

    #[test]
    fn bounded_history_retains_allocation_and_replay_window() {
        let mut stream = TcpStream::new();
        let req = b"GET / HTTP/1.1\r\nUser-Agent: Secret\r\n\r\n";
        let seq = |i: usize| u32::MAX.wrapping_add((i * req.len()) as u32);
        for i in 0..4096 {
            rewrite(&mut stream, seq(i), req).unwrap();
            if i >= HISTORY_PACKETS - 1 {
                assert_eq!(stream.history.capacity(), HISTORY_PACKETS);
                assert_eq!(stream.history.len(), HISTORY_PACKETS);
                assert_eq!(stream.history_bytes, HISTORY_PACKETS * req.len());
                assert_eq!(stream.history[0].seq, seq(i + 1 - HISTORY_PACKETS));
            }
        }
        assert!(rewrite(&mut stream, seq(4096 - HISTORY_PACKETS - 1), req).is_none());
        assert!(rewrite(&mut stream, seq(4096 - HISTORY_PACKETS), req).is_some());
    }

    #[test]
    fn byte_limit_evicts_whole_records_and_skips_oversized_segments() {
        let mut stream = TcpStream::new();
        let mut spans = SmallVec::new();
        let body = vec![b'x'; HISTORY_BYTES + 1];
        let mut seq = 0;
        for (len, retained) in [(65535, 65535), (1, 65536), (1, 2), (65537, 0)] {
            stream.feed_segment(seq, &body[..len], &mut spans).unwrap();
            seq += len as u32;
            assert_eq!(stream.history_bytes, retained);
        }
        assert!(stream.history.is_empty());
        assert_eq!(stream.next_seq, Some(seq));
    }

    #[test]
    fn pipelined_spans_replay_across_wrap_and_changed_boundaries() {
        let req = b"GET / HTTP/1.1\r\nUser-Agent: Secret\r\n\r\n";
        let seq = u32::MAX - 30;
        for count in [2, 8, 9] {
            let mut stream = TcpStream::new();
            let input = req.repeat(count);
            let output = rewrite(&mut stream, seq, &input).unwrap();
            assert_eq!(
                usize::from(stream.history.back().unwrap().span_count),
                count
            );
            let suffix = rewrite(&mut stream, seq.wrapping_add(31), &input[31..]).unwrap();
            assert_eq!(suffix, output[31..]);
        }
    }

    #[test]
    fn two_spans_replay_across_the_full_window_and_overflow_expires_whole_records() {
        let req = b"GET / HTTP/1.1\r\nUser-Agent: abc\r\nUser-Agent: def\r\n\r\n";
        let mut stream = TcpStream::new();
        let seq = |i: usize| (u32::MAX - 80).wrapping_add((i * req.len()) as u32);
        let expected = rewrite(&mut stream, seq(0), req).unwrap();
        for i in 1..=HISTORY_PACKETS {
            assert_eq!(rewrite(&mut stream, seq(i), req).unwrap(), expected);
        }
        for i in 1..=HISTORY_PACKETS {
            assert_eq!(rewrite(&mut stream, seq(i), req).unwrap(), expected);
        }
        assert_eq!(stream.history_spans.capacity(), MAX_SPANS_PER_STREAM);
        assert!(rewrite(&mut stream, seq(0), req).is_none());
        let dense = req.repeat(HISTORY_PACKETS + 1);
        let next = seq(HISTORY_PACKETS + 1);
        assert_eq!(
            rewrite(&mut stream, next, &dense).unwrap(),
            expected.repeat(HISTORY_PACKETS + 1)
        );
        assert!(stream.history.is_empty());
        assert!(stream.history_spans.is_empty());
        assert!(rewrite(&mut stream, next, &dense).is_none());
        assert_eq!(
            rewrite(&mut stream, next.wrapping_add(dense.len() as u32), req).unwrap(),
            expected
        );
    }

    #[test]
    fn out_of_order_fixed_body_passes_and_rewrites_next_keepalive_request() {
        let mut stream = TcpStream::new();
        stream.observe_syn(99);
        let hdr = b"POST /up HTTP/1.1\r\nContent-Length: 10\r\nUser-Agent: Secret1\r\n\r\n";
        let body1 = b"01234";
        let body2 = b"56789";
        let next = b"GET /next HTTP/1.1\r\nUser-Agent: Secret2\r\n\r\n";

        let seq_body1 = 100 + hdr.len() as u32;
        let seq_body2 = seq_body1 + body1.len() as u32;
        let seq_next = seq_body2 + body2.len() as u32;

        let out_hdr = rewrite(&mut stream, 100, hdr).unwrap();
        assert!(!out_hdr.windows(7).any(|w| w == b"Secret1"));
        // Out-of-order body2 arrives before body1: passes cleanly without stalling.
        assert_eq!(rewrite(&mut stream, seq_body2, body2).unwrap(), body2);
        // Out-of-order next request headers still fail closed until body completes!
        assert!(rewrite(&mut stream, seq_next, next).is_none());
        // Missing body1 arrives -> coalesces body2 and reaches next_seq == seq_next.
        assert_eq!(rewrite(&mut stream, seq_body1, body1).unwrap(), body1);
        assert_eq!(stream.next_seq, Some(seq_next));
        // Next request is parsed and rewritten cleanly.
        let out_next = rewrite(&mut stream, seq_next, next).unwrap();
        assert!(!out_next.windows(7).any(|w| w == b"Secret2"));
    }
}

#[cfg(test)]
mod recovery_metrics {
    use super::*;
    #[test]
    fn sequence_decisions_have_one_reason_and_no_payload_retention() {
        let mut stream = TcpStream::new();
        let mut spans = SmallVec::new();
        let mut event = SegmentOutcome::default();
        let mut check = |seq, payload: &[u8], expected: Sequence, fresh| {
            let verdict = stream.observe_segment(seq, payload, &mut spans, &mut event);
            assert_eq!((event.sequence, event.fresh_len), (expected, fresh));
            verdict
        };
        assert!(check(0, b"GET ", Sequence::Contiguous, 4).is_some());
        assert!(check(0, b"GET ", Sequence::Replay, 0).is_some());
        assert!(check(1, b"ET /", Sequence::Overlap, 1).is_some());
        assert!(check(9, b"x", Sequence::Gap, 0).is_none());
        assert!(check(u32::MAX, b"xy", Sequence::Floor, 0).is_none());
        let mut stream = TcpStream::new();
        let header = b"POST / HTTP/1.1\r\nContent-Length: 1000\r\n\r\n";
        stream
            .observe_segment(0, header, &mut spans, &mut event)
            .unwrap();
        for i in 1..=9 {
            let result =
                stream.observe_segment(header.len() as u32 + 2 * i, b"x", &mut spans, &mut event);
            assert_eq!(result.is_some(), i <= 8);
            assert_eq!(
                event.sequence,
                if i == 9 {
                    Sequence::RangeFull
                } else {
                    Sequence::HeldBody
                }
            );
        }
        let mut stream = TcpStream::new();
        stream
            .observe_segment(0, &vec![b'x'; 65537], &mut spans, &mut event)
            .unwrap();
        assert!(event.oversized);
        assert_eq!(event.sequence, Sequence::Contiguous);
        assert_eq!(stream.history_bytes, 0);
        println!("contiguous=1 replay=1 overlap=1 gap=1 floor=1 held=8 exhausted=1 oversized=1");
    }
}
