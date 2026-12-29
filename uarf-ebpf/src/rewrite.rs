//! Shared scalar header updates. No packet pointers survive a store.
use aya_ebpf::{
    bindings::__sk_buff,
    helpers::{bpf_l3_csum_replace, bpf_l4_csum_replace, bpf_skb_store_bytes},
};
use uarf_common::{PacketConfig, Stats, MIN_REWRITE_TTL};

use crate::ETH_HDR_LEN;

#[inline(always)]
fn store_byte(skb: *mut __sk_buff, offset: usize, byte: u8) -> bool {
    // SAFETY: The live local supplies one byte. The helper bounds-checks the TC skb write.
    unsafe { bpf_skb_store_bytes(skb, offset as u32, &byte as *const u8 as *const _, 1, 0) == 0 }
}

#[inline(always)]
fn store_word(skb: *mut __sk_buff, offset: usize, word: u16) -> bool {
    // SAFETY: The live local supplies two bytes. The helper bounds-checks the TC skb write.
    unsafe { bpf_skb_store_bytes(skb, offset as u32, &word as *const u16 as *const _, 2, 0) == 0 }
}

#[inline(always)]
fn l3_checksum(skb: *mut __sk_buff, old: u16, new: u16) -> bool {
    // SAFETY: The IPv4 delta uses 16-bit words. The helper checks the checksum offset on the live skb.
    unsafe { bpf_l3_csum_replace(skb, (ETH_HDR_LEN + 10) as u32, old as u64, new as u64, 2) == 0 }
}

#[inline(always)]
fn wire_ttl(cfg: &PacketConfig) -> u8 {
    if cfg.is_ingress != 0 {
        cfg.ttl.saturating_add(1)
    } else {
        cfg.ttl
    }
}

pub(super) struct Ipv4 {
    pub ver_ihl: u8,
    pub tos: u8,
    pub id_be: u16,
    pub frag: u16,
    pub ttl: u8,
    pub proto: u8,
}

impl Ipv4 {
    #[inline(always)]
    pub fn rewrite(&self, skb: *mut __sk_buff, cfg: &PacketConfig, stats: &mut Stats) -> bool {
        // RFC 6864: only atomic datagrams (DF=1, MF=0, offset=0) may lose the ID.
        if cfg.ipid_zero != 0 && self.frag & 0x7fff == 0x4000 && self.id_be != 0 {
            if !store_word(skb, ETH_HDR_LEN + 4, 0) || !l3_checksum(skb, self.id_be, 0) {
                return false;
            }
            stats.ipid_zeroed += 1;
        }
        if cfg.clear_ecn != 0 && self.tos & 3 != 0 {
            let new = self.tos & !3;
            if !store_byte(skb, ETH_HDR_LEN + 1, new)
                || !l3_checksum(
                    skb,
                    u16::from_ne_bytes([self.ver_ihl, self.tos]),
                    u16::from_ne_bytes([self.ver_ihl, new]),
                )
            {
                return false;
            }
            stats.ecn_cleared += 1;
        }
        let ttl = wire_ttl(cfg);
        if cfg.ttl > 0 && self.ttl >= MIN_REWRITE_TTL && self.ttl != ttl {
            if !store_byte(skb, ETH_HDR_LEN + 8, ttl)
                || !l3_checksum(
                    skb,
                    u16::from_ne_bytes([self.ttl, self.proto]),
                    u16::from_ne_bytes([ttl, self.proto]),
                )
            {
                return false;
            }
            stats.ttl_rewritten += 1;
        }
        true
    }
}

#[inline(always)]
pub(super) fn ipv6(
    skb: *mut __sk_buff,
    cfg: &PacketConfig,
    stats: &mut Stats,
    b1: u8,
    hop: u8,
) -> bool {
    if cfg.clear_ecn != 0 && b1 & 0x30 != 0 {
        if !store_byte(skb, ETH_HDR_LEN + 1, b1 & !0x30) {
            return false;
        }
        stats.ecn_cleared += 1;
    }
    let ttl = wire_ttl(cfg);
    if cfg.ttl > 0 && hop >= MIN_REWRITE_TTL && hop != ttl {
        if !store_byte(skb, ETH_HDR_LEN + 7, ttl) {
            return false;
        }
        stats.ttl_rewritten += 1;
    }
    true
}

/// NFQUEUE owns timestamp option walking and sequence tracking, including TFO.
pub(super) struct Syn {
    pub offset: usize,
    pub doff: u8,
    pub flags: u8,
    pub window_be: u16,
}

impl Syn {
    #[inline(always)]
    pub fn rewrite(&self, skb: *mut __sk_buff, cfg: &PacketConfig, stats: &mut Stats) -> bool {
        let new = cfg.tcp_init_window.to_be();
        if new != 0 && self.window_be != new {
            if !store_word(skb, self.offset + 14, new) || !self.checksum(skb, self.window_be, new) {
                return false;
            }
            stats.tcp_win_rewritten += 1;
        }
        if cfg.clear_ecn != 0 && self.flags & 0xc0 != 0 {
            let flags = self.flags & !0xc0;
            if !store_byte(skb, self.offset + 13, flags)
                || !self.checksum(
                    skb,
                    u16::from_ne_bytes([self.doff, self.flags]),
                    u16::from_ne_bytes([self.doff, flags]),
                )
            {
                return false;
            }
            stats.ecn_cleared += 1;
        }
        true
    }

    #[inline(always)]
    fn checksum(&self, skb: *mut __sk_buff, old: u16, new: u16) -> bool {
        // SAFETY: The TCP delta uses 16-bit words. The helper checks the checksum offset on the live skb.
        unsafe {
            bpf_l4_csum_replace(skb, (self.offset + 16) as u32, old as u64, new as u64, 2) == 0
        }
    }
}
