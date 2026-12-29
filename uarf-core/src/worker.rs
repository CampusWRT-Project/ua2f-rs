//! Per-queue packet processing. Startup and shutdown stay in main.
use smallvec::SmallVec;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;
use uarf_common::{sanitize_preserve_mark_mask, ConnMark, DESYNC_REORDER_SO_MARK};

use crate::cache::SessionTable;
use crate::checksum::update_tcp_checksum_incremental;
use crate::config::Config;
use crate::http_dfa::{fill_ua_replacement, looks_like_http_start, FlowVerdict, UaSpan};
use crate::l3_desync::{
    apply_l3_l4_mutations, build_desync_inject_packet, build_desync_reorder_first_half,
    build_desync_reorder_second_half, choose_desync_split_point, is_intranet_dst, RawInjector,
};
use crate::netlink::NfqSocket;
use crate::packet::{parse_ip_packet, parse_tcp_from_ip, udp_dst_port, IpFamily, TCP_RST};
use crate::stats_export::{UaSampleTable, MAX_UA_SAMPLE_LEN};
use crate::{
    compute_desired_connmark, resolve_verdict_after_reorder, split_connmark, MarkUpdate,
    ReorderStatus, RuntimeStats, SHUTDOWN,
};

pub(super) fn run_worker(
    queue_num: u16,
    mut sock: NfqSocket,
    cfg: Config,
    sessions: Arc<SessionTable>,
    stats: Arc<RuntimeStats>,
    ua_samples: Option<Arc<UaSampleTable>>,
) {
    let mut spans: SmallVec<[UaSpan; 8]> = SmallVec::new();
    let mut old_tmp = [0u8; 512];
    let mut new_tmp = [0u8; 512];
    let mut inject_buf = [0u8; 128];
    let mut reorder_buf = if cfg.pkt_cfg.desync_reorder != 0 {
        Vec::with_capacity(2048)
    } else {
        Vec::new()
    };
    let mut reorder_first_buf = if cfg.pkt_cfg.desync_reorder != 0 {
        Vec::with_capacity(2048)
    } else {
        Vec::new()
    };
    let raw_injector = if cfg.pkt_cfg.desync_inject != 0 || cfg.pkt_cfg.desync_reorder != 0 {
        match RawInjector::open() {
            Ok(inj) => Some(inj),
            Err(e) => {
                eprintln!(
                    "[uarf-core q={queue_num}] warning: raw injector unavailable ({e}); desync disabled"
                );
                None
            }
        }
    } else {
        None
    };

    while !SHUTDOWN.load(Ordering::Relaxed) {
        let res = sock.recv_batch(|buf, view| {
            stats.packets_seen.fetch_add(1, Ordering::Relaxed);

            let Some((p_start, p_end)) = view.payload_range else {
                return (false, None, None);
            };
            let pkt = &mut buf[p_start..p_end];
            let orig_len = pkt.len();

            let Some(ip) = parse_ip_packet(pkt) else {
                return (false, None, None);
            };

            // Block QUIC (UDP/443) if routed to NFQUEUE.
            if cfg.pkt_cfg.block_quic != 0 && udp_dst_port(pkt, ip) == Some(443) {
                stats.quic_blocked.fetch_add(1, Ordering::Relaxed);
                return (true, None, None);
            }

            let tcp_info = parse_tcp_from_ip(pkt, ip);
            let (ct_high, cur_mark) = split_connmark(view.ct_mark, cfg.preserve_mark_mask);
            let preserved_mark =
                ct_high | (view.skb_mark & sanitize_preserve_mark_mask(cfg.preserve_mark_mask));

            // Defense-in-depth: honor bypass_intranet on original-direction packets even if
            // redirected here via fragmentation or non-standard nftables rules.
            let is_reply_synack = tcp_info.is_some_and(|info| (info.tcp_flags & 0x12) == 0x12);
            if cfg.pkt_cfg.bypass_intranet != 0 && !is_reply_synack {
                let dst_intranet = if ip.family == IpFamily::V6 {
                    if pkt.len() >= 40 {
                        let mut dst16 = [0u8; 16];
                        dst16.copy_from_slice(&pkt[24..40]);
                        is_intranet_dst(IpFamily::V6, &dst16)
                    } else {
                        false
                    }
                } else if pkt.len() >= 20 {
                    let mut dst16 = [0u8; 16];
                    dst16[..4].copy_from_slice(&pkt[16..20]);
                    is_intranet_dst(IpFamily::V4, &dst16)
                } else {
                    false
                };
                if dst_intranet {
                    return (false, None, None);
                }
            }

            // Desync Inject: on incoming reply-direction SYN-ACK, inject low-TTL fake PSH+ACK to confuse DPI.
            if cfg.pkt_cfg.desync_inject != 0 {
                if let Some(info) = tcp_info {
                    if (info.tcp_flags & 0x12) == 0x12 {
                        if !ip.is_fragmented
                            && ip.frag_off == 0
                            && info.src_port != 22
                            && cfg.pkt_cfg.port_matches_desync(info.src_port)
                            && raw_injector
                                .as_ref()
                                .is_some_and(|inj| inj.supports(ip.family))
                        {
                            if let Some(ref inj) = raw_injector {
                                if let Some((ilen, family, dst)) = build_desync_inject_packet(
                                    pkt,
                                    ip,
                                    cfg.pkt_cfg.desync_inject_ttl,
                                    &mut inject_buf,
                                ) {
                                    let skip_intranet = cfg.pkt_cfg.bypass_intranet != 0
                                        && is_intranet_dst(family, &dst);
                                    if !skip_intranet {
                                        match inj.send_packet_marked(
                                            &inject_buf[..ilen],
                                            family,
                                            dst,
                                            preserved_mark,
                                        ) {
                                            Ok(()) => {
                                                stats.desync_injected.fetch_add(1, Ordering::Relaxed);
                                            }
                                            Err(e) if cfg.verbose => {
                                                eprintln!(
                                                    "[uarf-core q={queue_num}] desync inject failed: {e}"
                                                );
                                            }
                                            Err(_) => {}
                                        }
                                    }
                                }
                            }
                        }
                        return (false, None, None);
                    }
                }
            }

            let l3_res = apply_l3_l4_mutations(pkt, ip, &cfg.pkt_cfg);
            if l3_res.modified {
                stats.l3_mutated.fetch_add(1, Ordering::Relaxed);
                if l3_res.ttl_rewritten {
                    stats.ttl_rewritten.fetch_add(1, Ordering::Relaxed);
                }
                if l3_res.ipid_zeroed {
                    stats.ipid_zeroed.fetch_add(1, Ordering::Relaxed);
                }
                if l3_res.tcp_ts_cleared {
                    stats.tcp_ts_cleared.fetch_add(1, Ordering::Relaxed);
                }
                if l3_res.tcp_win_rewritten {
                    stats.tcp_win_rewritten.fetch_add(1, Ordering::Relaxed);
                }
            }

            let Some(info) = tcp_info else {
                return (false, None, if l3_res.modified { Some(orig_len) } else { None });
            };

            let conn_id = view.ct_id.unwrap_or(info.flow_hash);
            let is_syn = info.tcp_flags & 0x12 == 0x02;
            if is_syn {
                sessions.with_session(conn_id, Instant::now(), |stream| {
                    stream.observe_syn(info.seq)
                });
            }
            // Keep FIN history until conntrack destruction: data may still retransmit.
            if info.payload_len == 0 {
                stats.empty_payload_fastpath.fetch_add(1, Ordering::Relaxed);
                if (info.tcp_flags & TCP_RST) != 0 {
                    sessions.remove(conn_id);
                }
                return (false, None, if l3_res.modified { Some(orig_len) } else { None });
            }

            // Only proven non-HTTP streams may bypass rewriting.
            if cur_mark == ConnMark::NotHttp {
                return (false, None, if l3_res.modified { Some(orig_len) } else { None });
            }

            let now = Instant::now();
            let payload_slice = &pkt[info.payload_offset..info.payload_offset + info.payload_len];

            let desync_reorder_candidate = cfg.pkt_cfg.desync_reorder != 0
                && !ip.is_fragmented
                && ip.frag_off == 0
                && raw_injector
                    .as_ref()
                    .is_some_and(|inj| inj.supports(ip.family))
                && cfg.pkt_cfg.port_matches_desync(info.dst_key.dst_port)
                && info.payload_len > 1
                && (info.tcp_flags & 0x07) == 0;

            // L2 Streaming HTTP DFA (supports cross-TCP-segment UA & Keep-Alive).
            let mut can_reorder = false;

            let verdict = sessions.with_session(conn_id, now, |dfa| {
                // Missing state after expiry/restart cannot safely classify a continuation.
                let payload_seq = info.seq.wrapping_add(is_syn as u32);
                let offset = dfa.sequence_offset(payload_seq);
                if offset.is_none() && (cur_mark != ConnMark::Unclassified || !looks_like_http_start(payload_slice)) {
                    // Midstream attach cannot distinguish a UA continuation from
                    // non-HTTP. Without SYN sequence state, fail closed.
                    return None;
                }
                if desync_reorder_candidate {
                    // Only decide here; packet budget/state is committed after the raw
                    // second-half send and first-half truncation both succeed.
                    can_reorder = !dfa.is_reordered_retransmit(info.seq)
                        && dfa.desync_reorder_budget_remaining(
                            cfg.pkt_cfg.desync_reorder_bytes,
                            cfg.pkt_cfg.desync_reorder_packets,
                        );
                }
                let result = dfa.feed_segment(
                    payload_seq,
                    payload_slice,
                    &mut spans,
                );
                if result.is_none() && cfg.verbose {
                    eprintln!("[uarf-core q={queue_num}] stream drop: ct={conn_id} seq={} len={} offset={offset:?}", info.seq, info.payload_len);
                }
                result
            });
            let Some(verdict) = verdict else {
                return (true, None, None);
            };

            let mut modified_len = if l3_res.modified { Some(orig_len) } else { None };
            if !spans.is_empty() {
                if let Some(ref tbl) = ua_samples {
                    if let Some(first) = spans.iter().find(|s| s.repl_offset == 0 && s.len > 0) {
                        let abs_start = info.payload_offset + first.offset;
                        let sample_end = (abs_start + first.len.min(MAX_UA_SAMPLE_LEN)).min(pkt.len());
                        if abs_start < sample_end {
                            tbl.record_packet(pkt, &pkt[abs_start..sample_end]);
                        }
                    }
                }
                for span in &spans {
                    let abs_start = info.payload_offset + span.offset;
                    let mut done = 0usize;
                    while done < span.len {
                        let chunk_len = (span.len - done).min(old_tmp.len());
                        let cur_abs = abs_start + done;
                        old_tmp[..chunk_len].copy_from_slice(&pkt[cur_abs..cur_abs + chunk_len]);
                        fill_ua_replacement(
                            &mut new_tmp[..chunk_len],
                            &cfg.ua_template,
                            span.repl_offset + done,
                        );
                        pkt[cur_abs..cur_abs + chunk_len].copy_from_slice(&new_tmp[..chunk_len]);
                        let rel_offset = cur_abs - info.tcp_offset;
                        update_tcp_checksum_incremental(
                            pkt,
                            info.tcp_offset,
                            rel_offset,
                            &old_tmp[..chunk_len],
                            &new_tmp[..chunk_len],
                        );
                        done += chunk_len;
                    }
                }
                modified_len = Some(orig_len);
                stats.ua_rewritten.fetch_add(1, Ordering::Relaxed);
            }

            let mut reorder = ReorderStatus::Unchanged;
            let mut drop_original = false;
            if can_reorder {
                if let Some(ref inj) = raw_injector {
                    // Never cut through a User-Agent value: the second half is sent
                    // out-of-order and may be lost/retransmitted, which would leak the
                    // original UA bytes if the split landed inside the UA span.
                    let min_split = spans.iter().map(|s| s.offset + s.len).max().unwrap_or(0);
                    if let Some(split_point) =
                        choose_desync_split_point(info.payload_len, min_split)
                    {
                        if let (Some(second), Some(first)) = (
                            build_desync_reorder_second_half(
                                pkt,
                                ip,
                                info.tcp_offset,
                                info.payload_offset,
                                info.payload_len,
                                split_point,
                                &mut reorder_buf,
                            ),
                            build_desync_reorder_first_half(
                                pkt,
                                ip,
                                info.tcp_offset,
                                info.payload_offset,
                                info.payload_len,
                                split_point,
                                &mut reorder_first_buf,
                            ),
                        ) {
                            // Inject BOTH split halves via raw socket and NF_DROP the original
                            // skb instead of shrinking NFQA_PAYLOAD in-place. Shrinking a NATted
                            // TCP packet inside NFQUEUE triggers ctnetlink_glue_seqadj /
                            // nf_ct_seqadj_set kernel WARNINGs (Linux 6.x) and corrupts SEQ/ACK
                            // translation when seqadj is active.
                            match inj.send_packet_with_base_mark(
                                &reorder_buf[..second.pkt_len],
                                second.family,
                                second.dst_ip,
                                DESYNC_REORDER_SO_MARK,
                                preserved_mark,
                            ) {
                                Ok(()) => match inj.send_packet_with_base_mark(
                                    &reorder_first_buf[..first.pkt_len],
                                    first.family,
                                    first.dst_ip,
                                    DESYNC_REORDER_SO_MARK,
                                    preserved_mark,
                                ) {
                                    Ok(()) => {
                                        drop_original = true;
                                        modified_len = None;
                                        stats.desync_reordered.fetch_add(1, Ordering::Relaxed);
                                        let remaining = sessions.with_session(conn_id, now, |dfa| {
                                                dfa.commit_desync_reorder(
                                                    info.seq,
                                                    info.payload_len,
                                                    cfg.pkt_cfg.desync_reorder_bytes,
                                                    cfg.pkt_cfg.desync_reorder_packets,
                                                )
                                        });
                                        reorder = if remaining {
                                            ReorderStatus::BudgetRemaining
                                        } else {
                                            ReorderStatus::BudgetExhausted
                                        };
                                    }
                                    Err(e) if cfg.verbose => {
                                        eprintln!(
                                            "[uarf-core q={queue_num}] desync reorder first-half send failed: {e}"
                                        );
                                    }
                                    Err(_) => {}
                                },
                                Err(e) if cfg.verbose => {
                                    eprintln!(
                                        "[uarf-core q={queue_num}] desync reorder send failed: {e}"
                                    );
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
            }

            let verdict = resolve_verdict_after_reorder(verdict, reorder);
            if matches!(verdict, FlowVerdict::NotHttp) {
                sessions.remove(conn_id);
            }
            let desired_mark = match compute_desired_connmark(verdict, cur_mark, preserved_mark) {
                Some(MarkUpdate::NotHttp(m)) => {
                    stats.marked_not_http.fetch_add(1, Ordering::Relaxed);
                    Some(m)
                }
                Some(MarkUpdate::KeepAlive(m)) => {
                    stats.marked_keepalive.fetch_add(1, Ordering::Relaxed);
                    Some(m)
                }
                None => None,
            };

            (drop_original, desired_mark, modified_len)
        });

        if let Err(e) = res {
            if !SHUTDOWN.load(Ordering::Relaxed) {
                eprintln!("[uarf-core q={queue_num}] recv error: {e}");
            }
        }
    }
}
