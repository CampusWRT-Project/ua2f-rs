use crate::{
    pkt_at,
    rewrite::{Ipv4, Syn},
    Outcome, ScratchState, ETH_HDR_LEN, ETH_P_IP, ETH_P_IPV6, IPPROTO_TCP, IPPROTO_UDP,
};
use aya_ebpf::programs::TcContext;
use uarf_common::{PacketConfig, Stats, EBPF_SKB_MARK_BYPASS_EMPTY, UARF_RESERVED_MARK_MASK};

#[inline(always)]
fn is_intranet_v4_pair(b0: u8, b1: u8) -> bool {
    if b0 == 10 || b0 == 127 || b0 == 0 || b0 >= 224 {
        return true;
    }
    if b0 == 172 && (b1 & 0xf0) == 16 {
        return true;
    }
    if b0 == 192 && b1 == 168 {
        return true;
    }
    if b0 == 100 && (b1 & 0xc0) == 64 {
        return true;
    }
    if b0 == 169 && b1 == 254 {
        return true;
    }
    b0 == 198 && (b1 == 18 || b1 == 19)
}

/// A linear IPv4 header takes no scratch lookup. Defer all side effects until
/// after the desync selection so a scratch fallback never counts twice.
#[inline(always)]
pub(super) fn direct(ctx: &TcContext, pcfg: &PacketConfig, stats: &mut Stats) -> Option<Outcome> {
    let data = ctx.data();
    let data_end = ctx.data_end();
    if data + 54 > data_end {
        return None;
    }
    let ptr = data as *const u8;
    // SAFETY: The 54-byte data_end check covers EtherType at 12..14, before any skb mutation.
    let eth_proto = unsafe { u16::from_be_bytes([*ptr.add(12), *ptr.add(13)]) };
    if eth_proto != ETH_P_IP {
        if eth_proto == ETH_P_IPV6 {
            return None;
        }
        return Some(Outcome::Ineligible);
    }

    // SAFETY: The 54-byte data_end check covers version/IHL at 14, before any skb mutation.
    let ver_ihl = unsafe { *ptr.add(ETH_HDR_LEN) };
    if ver_ihl != 0x45 {
        return None;
    }

    // Load all header scalars BEFORE any bpf_skb_store_bytes (which invalidates packet pointers)
    // SAFETY: The 54-byte data_end check covers TOS at 15, before any skb mutation.
    let cur_tos = unsafe { *ptr.add(ETH_HDR_LEN + 1) };
    // SAFETY: The 54-byte data_end check covers length at 16..18, before any skb mutation.
    let ip_tot_len = unsafe {
        u16::from_be_bytes([*ptr.add(ETH_HDR_LEN + 2), *ptr.add(ETH_HDR_LEN + 3)]) as usize
    };
    let old_id_be =
        // SAFETY: The 54-byte data_end check covers ID at 18..20, before any skb mutation.
        unsafe { u16::from_ne_bytes([*ptr.add(ETH_HDR_LEN + 4), *ptr.add(ETH_HDR_LEN + 5)]) };
    let frag_flags =
        // SAFETY: The 54-byte data_end check covers fragment field at 20..22, before any skb mutation.
        unsafe { u16::from_be_bytes([*ptr.add(ETH_HDR_LEN + 6), *ptr.add(ETH_HDR_LEN + 7)]) };
    // SAFETY: The 54-byte data_end check covers TTL at 22, before any skb mutation.
    let cur_ttl = unsafe { *ptr.add(ETH_HDR_LEN + 8) };
    // SAFETY: The 54-byte data_end check covers protocol at 23, before any skb mutation.
    let proto = unsafe { *ptr.add(ETH_HDR_LEN + 9) };
    // SAFETY: The 54-byte data_end check covers destination byte 0 at 30, before any skb mutation.
    let dst0 = unsafe { *ptr.add(ETH_HDR_LEN + 16) };
    // SAFETY: The 54-byte data_end check covers destination byte 1 at 31, before any skb mutation.
    let dst1 = unsafe { *ptr.add(ETH_HDR_LEN + 17) };
    // SAFETY: The 54-byte data_end check covers destination byte 2 at 32, before any skb mutation.
    let dst2 = unsafe { *ptr.add(ETH_HDR_LEN + 18) };
    // SAFETY: The 54-byte data_end check covers destination byte 3 at 33, before any skb mutation.
    let dst3 = unsafe { *ptr.add(ETH_HDR_LEN + 19) };
    // SAFETY: The 54-byte data_end check covers port bytes at 36..38, before any skb mutation.
    let dport = unsafe { u16::from_be_bytes([*ptr.add(36), *ptr.add(37)]) };
    // SAFETY: The 54-byte data_end check covers offset byte at 46, before any skb mutation.
    let doff_byte = unsafe { *ptr.add(46) };
    // SAFETY: The 54-byte data_end check covers flags byte at 47, before any skb mutation.
    let tcp_flags = unsafe { *ptr.add(47) };
    // SAFETY: The 54-byte data_end check covers window bytes at 48..50, before any skb mutation.
    let old_win_be = unsafe { u16::from_ne_bytes([*ptr.add(48), *ptr.add(49)]) };

    if proto == IPPROTO_TCP
        && frag_flags & 0x1fff == 0
        && pcfg.desync_reorder != 0
        && pcfg.port_matches_desync(dport)
    {
        return None;
    }
    let ip = Ipv4 {
        ver_ihl,
        tos: cur_tos,
        id_be: old_id_be,
        frag: frag_flags,
        ttl: cur_ttl,
        proto,
    };
    let tcp = Syn {
        offset: ETH_HDR_LEN + 20,
        doff: doff_byte,
        flags: tcp_flags,
        window_be: old_win_be,
    };
    Some(handle(
        ctx,
        pcfg,
        stats,
        ip,
        ip_tot_len,
        [dst0, dst1, dst2, dst3],
        dport,
        tcp,
        true,
    ))
}

#[inline(always)]
pub(super) fn scratch(
    ctx: &TcContext,
    pcfg: &PacketConfig,
    stats: &mut Stats,
    sc: &ScratchState,
    load_len: usize,
) -> Outcome {
    let buf = &sc.pkt;
    let ver_ihl = pkt_at(buf, ETH_HDR_LEN);
    let ihl = ((ver_ihl & 0x0f) as usize) * 4;
    let off = ETH_HDR_LEN + ihl;
    if ver_ihl >> 4 != 4 || ihl < 20 || off > load_len {
        stats.ipv4 += 1;
        return Outcome::Malformed;
    }
    let ip = Ipv4 {
        ver_ihl,
        tos: pkt_at(buf, ETH_HDR_LEN + 1),
        id_be: u16::from_ne_bytes([pkt_at(buf, ETH_HDR_LEN + 4), pkt_at(buf, ETH_HDR_LEN + 5)]),
        frag: sc.be16(ETH_HDR_LEN + 6),
        ttl: pkt_at(buf, ETH_HDR_LEN + 8),
        proto: pkt_at(buf, ETH_HDR_LEN + 9),
    };
    let dst = [
        pkt_at(buf, 30),
        pkt_at(buf, 31),
        pkt_at(buf, 32),
        pkt_at(buf, 33),
    ];
    let mut tcp = Syn {
        offset: off,
        doff: 0,
        flags: 0,
        window_be: 0,
    };
    let mut dport = 0;
    if ip.frag & 0x1fff == 0 {
        if off + 8 <= load_len {
            dport = sc.be16(off + 2);
        }
        if ip.proto == IPPROTO_TCP && off + 20 <= load_len {
            tcp = sc.tcp(off);
        }
    }
    handle(
        ctx,
        pcfg,
        stats,
        ip,
        sc.be16(ETH_HDR_LEN + 2) as usize,
        dst,
        dport,
        tcp,
        false,
    )
}

#[inline(always)]
fn handle(
    ctx: &TcContext,
    cfg: &PacketConfig,
    stats: &mut Stats,
    ip: Ipv4,
    total: usize,
    dst: [u8; 4],
    dport: u16,
    tcp: Syn,
    direct: bool,
) -> Outcome {
    stats.ipv4 += 1;
    let ihl = tcp.offset - ETH_HDR_LEN;
    let frame_len = ctx.len() as usize;
    if total < ihl || total + ETH_HDR_LEN > frame_len || ip.frag & 0x8000 != 0 {
        return Outcome::Malformed;
    }
    if dst[0] & 0xf0 == 0xe0
        || dst == [255; 4]
        || (cfg.bypass_intranet != 0 && is_intranet_v4_pair(dst[0], dst[1]))
    {
        return Outcome::Ineligible;
    }
    let initial = ip.frag & 0x1fff == 0;
    if ip.proto == IPPROTO_UDP && initial {
        if total < ihl + 8 {
            return Outcome::Malformed;
        }
        if cfg.block_quic != 0 && dport == 443 {
            return Outcome::QuicDrop;
        }
    }
    let skb = ctx.skb.skb;
    if !ip.rewrite(skb, cfg, stats) {
        return Outcome::HelperError;
    }
    if ip.frag & 0x3fff != 0 {
        return Outcome::Ineligible;
    }
    if ip.proto != IPPROTO_TCP {
        return Outcome::Handled;
    }
    let doff = ((tcp.doff >> 4) as usize) * 4;
    if doff < 20 || total < ihl + doff {
        return Outcome::Malformed;
    }
    stats.packets_seen += 1;
    if cfg.desync_reorder != 0 && cfg.port_matches_desync(dport) {
        // A policy match only. The userspace stream owns the byte and packet budgets.
        stats.desync_hint += 1;
    }
    if tcp.flags & 0x12 == 0x02 && dport != 22 {
        if !tcp.rewrite(skb, cfg, stats) {
            return Outcome::HelperError;
        }
        // Both an empty SYN and a TFO SYN with payload initialize userspace sequence tracking.
        return Outcome::Deferred;
    }

    // Only the managed postrouting rule can prove ct direction original. This
    // provisional hint cannot authorize a bypass on its own. Refuse options,
    // padding, non-linear headers, reserved bits and any pending CPU work.
    if direct
        && cfg.is_ingress == 1
        && frame_len == ETH_HDR_LEN + 40
        && total == 40
        && tcp.doff == 0x50
        && tcp.flags == 0x10
        && cfg.ttl == 0
        && cfg.tcp_ts_clear == 0
        && cfg.desync_reorder == 0
        && cfg.desync_inject == 0
    {
        // SAFETY: The TC context owns this live skb. Its mark is writable even after packet data moves.
        unsafe {
            let cur_mark = (*skb).mark;
            if cur_mark & UARF_RESERVED_MARK_MASK == 0 {
                (*skb).mark = (cur_mark & !UARF_RESERVED_MARK_MASK) | EBPF_SKB_MARK_BYPASS_EMPTY;
                return Outcome::EmptyAck;
            }
        }
    }
    // HTTP, resegmentation, replay and all uncertain cases stay with NFQUEUE.
    Outcome::Deferred
}
