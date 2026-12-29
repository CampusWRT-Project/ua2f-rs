use crate::{
    pkt_at, rewrite, Outcome, ScratchState, BUF_CAP, ETH_HDR_LEN, IPPROTO_TCP, IPPROTO_UDP,
};
use aya_ebpf::programs::TcContext;
use uarf_common::{PacketConfig, Stats};

#[inline(always)]
fn is_intranet_ipv6(buf: &[u8; BUF_CAP]) -> bool {
    let b0 = pkt_at(buf, ETH_HDR_LEN + 24);
    let b1 = pkt_at(buf, ETH_HDR_LEN + 25);
    (b0 & 0xfe) == 0xfc || (b0 == 0xfe && (b1 & 0xc0) == 0x80) || b0 == 0xff
}

#[inline(always)]
fn read_u32(p: &u32) -> u32 {
    // SAFETY: The shared reference guarantees a live, aligned u32 for this volatile read.
    unsafe { core::ptr::read_volatile(p) }
}

#[inline(always)]
fn write_u32(p: &mut u32, v: u32) {
    // SAFETY: The exclusive reference guarantees a writable, aligned u32 for this volatile store.
    unsafe { core::ptr::write_volatile(p, v) }
}

// A single caller. Inline to avoid embedding a build-path-dependent Rust
// disambiguator in the ELF symbol table.
#[inline(always)]
pub(super) fn handle(
    ctx: &TcContext,
    sc: &mut ScratchState,
    pcfg: &PacketConfig,
    stats: &mut Stats,
    load_len: usize,
) -> Outcome {
    stats.ipv6 += 1;
    if load_len < ETH_HDR_LEN + 40 || pkt_at(&sc.pkt, ETH_HDR_LEN) >> 4 != 6 {
        return Outcome::Malformed;
    }
    let end = ETH_HDR_LEN + 40 + sc.be16(ETH_HDR_LEN + 4) as usize;
    if end > ctx.len() as usize {
        return Outcome::Malformed;
    }
    let load_len = load_len.min(end);
    if pkt_at(&sc.pkt, ETH_HDR_LEN + 24) == 0xff
        || (pcfg.bypass_intranet != 0 && is_intranet_ipv6(&sc.pkt))
    {
        return Outcome::Ineligible;
    }
    let skb = ctx.skb.skb;
    if !rewrite::ipv6(
        skb,
        pcfg,
        stats,
        pkt_at(&sc.pkt, ETH_HDR_LEN + 1),
        pkt_at(&sc.pkt, ETH_HDR_LEN + 7),
    ) {
        return Outcome::HelperError;
    }
    let mut fragment = false;
    // Extension-walk state is parked in SCRATCH so each iteration reloads a
    // fresh bounded scalar instead of carrying
    // a distinct `l4_off`/`next_hdr` value per path.
    write_u32(&mut sc.flags, pkt_at(&sc.pkt, ETH_HDR_LEN + 6) as u32);
    write_u32(&mut sc.pad, (ETH_HDR_LEN + 40) as u32);
    let mut ext_steps: usize = 0;
    while ext_steps < 4 {
        let next_hdr = (read_u32(&sc.flags) & 0xff) as u8;
        if next_hdr == 0 || next_hdr == 43 || next_hdr == 60 {
            let l4_off = (read_u32(&sc.pad) as usize) & 0x7f;
            if l4_off + 2 > load_len {
                return Outcome::Malformed;
            }
            let ext_len = ((pkt_at(&sc.pkt, (l4_off + 1) & 0x7f) as usize) + 1) * 8;
            let next_off = l4_off + ext_len;
            if next_off >= load_len {
                return Outcome::Malformed;
            }
            write_u32(&mut sc.flags, pkt_at(&sc.pkt, l4_off & 0x7f) as u32);
            write_u32(&mut sc.pad, (next_off & 0x7f) as u32);
            ext_steps += 1;
        } else if next_hdr == 44 {
            let l4_off = (read_u32(&sc.pad) as usize) & 0x7f;
            if l4_off + 8 > load_len {
                return Outcome::Malformed;
            }
            fragment = true;
            let frag_off = u16::from_be_bytes([
                pkt_at(&sc.pkt, (l4_off + 2) & 0x7f),
                pkt_at(&sc.pkt, (l4_off + 3) & 0x7f),
            ]) & 0xfff8;
            if frag_off != 0 {
                // Non-initial fragment: no L4 header to inspect.
                return Outcome::Ineligible;
            }
            let next_off = l4_off + 8;
            if next_off >= load_len {
                return Outcome::Malformed;
            }
            write_u32(&mut sc.flags, pkt_at(&sc.pkt, l4_off & 0x7f) as u32);
            write_u32(&mut sc.pad, (next_off & 0x7f) as u32);
            ext_steps += 1;
        } else {
            break;
        }
    }
    let next_hdr = (read_u32(&sc.flags) & 0xff) as u8;
    let l4_off = (read_u32(&sc.pad) as usize) & 0x7f;

    if next_hdr == IPPROTO_UDP {
        if l4_off + 8 > load_len {
            return Outcome::Malformed;
        }
        if pcfg.block_quic != 0 && sc.be16(l4_off + 2) == 443 {
            return Outcome::QuicDrop;
        }
    }
    if fragment || matches!(next_hdr, 0 | 43 | 44 | 50 | 51 | 60) {
        return Outcome::Ineligible;
    }
    if next_hdr != IPPROTO_TCP {
        return Outcome::Handled;
    }
    if l4_off + 20 > load_len {
        return Outcome::Malformed;
    }
    let tcp = sc.tcp(l4_off);
    let doff = ((tcp.doff >> 4) as usize) * 4;
    if doff < 20 || l4_off + doff > end {
        return Outcome::Malformed;
    }
    let dport = sc.be16(l4_off + 2);
    if pcfg.desync_reorder != 0 && pcfg.port_matches_desync(dport) {
        stats.desync_hint += 1;
    }
    if tcp.flags & 0x12 == 0x02 && dport != 22 && !tcp.rewrite(skb, pcfg, stats) {
        return Outcome::HelperError;
    }
    Outcome::Deferred
}
