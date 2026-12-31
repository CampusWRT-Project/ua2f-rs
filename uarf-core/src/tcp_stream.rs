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
    // False only when accumulated body gaps leave serial order ambiguous.
    ordered: bool,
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
            ordered: true,
            oob_body_ranges: SmallVec::new(),
        }
    }

    // All stored endpoints are forward of the cursor by < 2^31 bytes.
    // Keep a sorted, disjoint union. Merge before charging a new slot.
    fn record_oob_body_range(&mut self, mut start: u32, mut end: u32) -> bool {
        let Some(cursor) = self.next_seq else {
            return false;
        };
        let distance = |v: u32| v.wrapping_sub(cursor);
        let ranges = &mut self.oob_body_ranges;
        let i = ranges.partition_point(|&(_, e)| distance(e) < distance(start));
        let mut j = i;
        while let Some(&(a, b)) = ranges.get(j) {
            if distance(a) > distance(end) {
                break;
            }
            if distance(a) < distance(start) {
                start = a;
            }
            if distance(b) > distance(end) {
                end = b;
            }
            j += 1;
        }
        if j == i {
            if ranges.len() == MAX_OOB_BODY_RANGES {
                return false;
            }
            ranges.insert(i, (start, end));
        } else {
            ranges[i] = (start, end);
            ranges.drain(i + 1..j);
        }
        true
    }
    fn drain_contiguous_oob_body(&mut self) {
        let Some(expected) = self.next_seq else {
            return;
        };
        let ranges = &mut self.oob_body_ranges;
        let n = ranges.partition_point(|&(start, _)| start.wrapping_sub(expected) as i32 <= 0);
        if n > 0 {
            let end = ranges[n - 1].1;
            ranges.drain(..n);
            let advance = end.wrapping_sub(expected) as i32;
            if advance > 0 {
                self.dfa.advance_fixed_body(advance as u64);
                self.next_seq = Some(end);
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
            self.replay(seq, old_len, spans);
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
        let prefix = spans.len();
        self.verdict = if prefix == 0 {
            self.dfa.feed(&payload[old_len..], spans)
        } else {
            self.dfa.append(&payload[old_len..], spans)
        };
        let len = payload.len() - old_len;
        self.retain_segment(new_seq, len, &spans[prefix..]);
        if old_len > 0 {
            for span in &mut spans[prefix..] {
                span.offset += old_len;
            }
        }
        outcome.fresh_len = len;
        outcome.sequence = if old_len == 0 {
            Sequence::Contiguous
        } else {
            Sequence::Overlap
        };
        outcome.oversized = self.history.is_empty();
        self.next_seq = Some(seq.wrapping_add(payload.len() as u32));
        if !self.oob_body_ranges.is_empty() {
            self.drain_contiguous_oob_body();
        }
        Some(self.verdict)
    }
    fn replay(&self, seq: u32, old_len: usize, spans: &mut SmallVec<[UaSpan; 8]>) {
        if self.history_spans.is_empty() {
            return;
        }
        if self.ordered {
            let (Some(first), Some(last)) = (self.history.front(), self.history.back()) else {
                return;
            };
            if seq.wrapping_sub(last.seq) <= u32::from(last.len_minus_one) {
                let from = self.history_spans.len() - usize::from(last.span_count);
                self.clip(last, from, seq, old_len, spans);
                return;
            }
            let start = seq.wrapping_sub(first.seq);
            if u64::from(start) + old_len as u64 <= u64::from(first.len_minus_one) + 1 {
                self.clip(first, 0, seq, old_len, spans);
                return;
            }
            // A drained body gap contributes to serial distance but not
            // history_bytes. Check the actual right edge before skipping
            // clipping and walking both rings once in insertion order.
            if start == 0
                && old_len > last.seq.wrapping_sub(seq) as usize + usize::from(last.len_minus_one)
            {
                spans.reserve(self.history_spans.len());
                let mut retained = self.history_spans.iter();
                for record in &self.history {
                    let base = record.seq.wrapping_sub(seq) as usize;
                    for span in retained.by_ref().take(usize::from(record.span_count)) {
                        spans.push(UaSpan {
                            offset: base + usize::from(span.offset),
                            len: usize::from(span.len_minus_one) + 1,
                            repl_offset: span.repl_offset as usize,
                        });
                    }
                }
                return;
            }
        }
        let mut from = 0;
        for record in &self.history {
            let relative = i64::from(record.seq.wrapping_sub(seq) as i32);
            if self.ordered && relative >= old_len as i64 {
                break;
            }
            if !self.ordered || relative + i64::from(record.len_minus_one) + 1 > 0 {
                self.clip(record, from, seq, old_len, spans);
            }
            from += usize::from(record.span_count);
        }
    }
    fn clip(
        &self,
        record: &RewriteRecord,
        from: usize,
        seq: u32,
        old_len: usize,
        spans: &mut SmallVec<[UaSpan; 8]>,
    ) {
        for span in self
            .history_spans
            .range(from..from + usize::from(record.span_count))
        {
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
                    repl_offset: span.repl_offset as usize + (start as i64 - relative) as usize,
                });
            }
        }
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
        if let Some(first) = self.history.front() {
            // A single drain is bounded by the checked half-space. Once
            // multiple gaps exceed it, fall back to individual span clipping.
            self.ordered &= u64::from(seq.wrapping_sub(first.seq)) + len as u64 <= i32::MAX as u64;
        } else {
            self.ordered = true;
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
    #[test]
    fn every_body_bridge_order_matches_coverage_including_wrap() {
        fn visit(order: &mut [u32], i: usize) {
            if i < order.len() {
                for j in i..order.len() {
                    order.swap(i, j);
                    visit(order, i + 1);
                    order.swap(i, j);
                }
                return;
            }
            for cursor in [0, u32::MAX - 8] {
                let mut s = TcpStream::new();
                s.next_seq = Some(cursor);
                let mut covered = [false; 20];
                for (a, b) in order
                    .iter()
                    .map(|n| (*n, *n + 1))
                    .chain([(3, 16), (3, 16), (18, 19)])
                {
                    assert!(s.record_oob_body_range(cursor.wrapping_add(a), cursor.wrapping_add(b)));
                    covered[a as usize..b as usize].fill(true);
                    let mut mask = [false; 20];
                    for &(l, r) in &s.oob_body_ranges {
                        mask[l.wrapping_sub(cursor) as usize..r.wrapping_sub(cursor) as usize]
                            .fill(true);
                    }
                    assert_eq!(mask, covered);
                }
                assert_eq!(s.oob_body_ranges.len(), 2);
                assert!(!s.oob_body_ranges.spilled());
            }
        }
        visit(&mut [2, 4, 6, 8, 10, 12, 14, 16], 0);
        let mut s = TcpStream::new();
        let header = b"POST / HTTP/1.1\r\nContent-Length: 19\r\n\r\n";
        let cursor = u32::MAX - 8;
        rewrite(&mut s, cursor.wrapping_sub(header.len() as u32), header).unwrap();
        for i in (2..=16).step_by(2) {
            rewrite(&mut s, cursor.wrapping_add(i), b"x").unwrap();
        }
        assert_eq!(rewrite(&mut s, cursor.wrapping_add(18), b"x"), None);
        rewrite(&mut s, cursor.wrapping_add(3), &[b'x'; 13]).unwrap();
        rewrite(&mut s, cursor.wrapping_add(18), b"x").unwrap();
        rewrite(&mut s, cursor, b"xx").unwrap();
        assert_eq!(s.sequence_offset(cursor.wrapping_add(17)), Some(0));
        rewrite(&mut s, cursor.wrapping_add(17), b"x").unwrap();
        let req = b"GET / HTTP/1.1\r\nUser-Agent: secret\r\n\r\n";
        let out = rewrite(&mut s, cursor.wrapping_add(19), req).unwrap();
        assert!(out.windows(6).any(|w| w == b"Custom"));
        assert_eq!(rewrite(&mut s, cursor.wrapping_add(19), req).unwrap(), out);
    }

    #[test]
    fn shared_output_keeps_fresh_offsets_relative_and_replay_clipped() {
        for n in [0, 1, 8, 9, 256, 257] {
            let mut stream = TcpStream::new();
            let mut spans = SmallVec::new();
            let head = b"GET / HTTP/1.1\r\nUser-Agent: old\r\n";
            stream.feed_segment(0, head, &mut spans).unwrap();
            let mut body = b"User-Agent: xyz\r\n".repeat(n);
            body.extend(b"\r\n");
            let seq = head.len() as u32;
            let overlap = [&head[head.len() - 4..], &body].concat();
            stream.feed_segment(seq - 4, &overlap, &mut spans).unwrap();
            assert_eq!(spans.len(), n + 1);
            assert_eq!(spans[0], span(0, 2, 1));
            for (i, s) in spans[1..].iter().enumerate() {
                assert_eq!(*s, span(16 + 17 * i, 3, 0));
            }
            if n > 256 {
                assert!(stream.feed_segment(seq, &body, &mut spans).is_none());
            } else {
                stream.feed_segment(seq, &body, &mut spans).unwrap();
                assert_eq!(spans.len(), n);
                for (i, s) in spans.iter().enumerate() {
                    assert_eq!(*s, span(12 + 17 * i, 3, 0));
                }
            }
            stream
                .feed_segment(seq + body.len() as u32, head, &mut spans)
                .unwrap();
            assert_eq!(spans.len(), 1);
        }
    }

    fn span(offset: usize, len: usize, repl_offset: usize) -> UaSpan {
        UaSpan {
            offset,
            len,
            repl_offset,
        }
    }

    fn check_replay(s: &TcpStream, seq: u32, len: usize) {
        let mut actual = SmallVec::new();
        s.replay(seq, len, &mut actual);
        let mut expected = Vec::new();
        let mut spans = s.history_spans.iter();
        for r in &s.history {
            for a in spans.by_ref().take(usize::from(r.span_count)) {
                let pos = r.seq.wrapping_add(a.offset.into()).wrapping_sub(seq) as i32;
                let end = (pos + 1 + i32::from(a.len_minus_one)).min(len as i32);
                if end > pos.max(0) {
                    expected.push(UaSpan {
                        offset: pos.max(0) as usize,
                        len: (end - pos.max(0)) as usize,
                        repl_offset: a.repl_offset as usize + (-pos).max(0) as usize,
                    });
                }
            }
        }
        assert_eq!(actual.as_slice(), expected, "seq={seq} len={len}");
    }

    #[test]
    fn every_replay_interval_matches_full_walk_across_wrap_and_gaps() {
        let first = u32::MAX - 13;
        for gap in [0, 5] {
            let mut stream = TcpStream::new();
            let mut cursor = first;
            let spans = [span(0, 3, 7), span(4, 4, 11)];
            for count in [2, 0, 1, 2] {
                stream.retain_segment(cursor, 8, &spans[..count]);
                cursor = cursor.wrapping_add(8 + gap);
            }
            let width = cursor.wrapping_sub(first);
            for left in 0..width {
                for right in left + 1..=width + 1 {
                    check_replay(&stream, first.wrapping_add(left), (right - left) as usize);
                }
            }
        }
    }

    #[test]
    fn replay_matches_full_walk_at_all_wrapped_record_edges() {
        let mut s = TcpStream::new();
        let mut cursor = u32::MAX - 2011;
        for i in 0..321 {
            s.retain_segment(cursor, 16, &[span(0, 5, i), span(9, 7, 2 * i)]);
            cursor = cursor.wrapping_add(if i % 8 == 0 { 37 } else { 16 });
        }
        assert_eq!((s.history.len(), s.history_spans.len()), (128, 256));
        let first = s.history.front().unwrap().seq;
        // Exhaust every right edge from the oldest record, including gaps,
        // history_bytes, and the last byte before full coverage.
        for len in 1..=cursor.wrapping_sub(first) as usize + 1 {
            check_replay(&s, first, len);
        }
        for rec in &s.history {
            for offset in [0, 1, 4, 5, 8, 9, 14, 15, 16] {
                let seq = rec.seq.wrapping_add(offset);
                for len in [1, 7, 16, 21, 42, 7000] {
                    check_replay(&s, seq, len);
                }
            }
        }
        s.retain_segment(cursor.wrapping_add(i32::MAX as u32), 1, &[]);
        assert!(!s.ordered);
        s.next_seq = Some(cursor);
        let mut out = SmallVec::new();
        assert_eq!(
            s.feed_segment(
                s.history.front().unwrap().seq.wrapping_sub(1),
                b"x",
                &mut out
            ),
            None
        );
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
