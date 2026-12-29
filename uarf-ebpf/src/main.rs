#![no_std]
#![no_main]

mod ipv4;
mod ipv6;
mod rewrite;

use aya_ebpf::{
    bindings::TC_ACT_SHOT,
    helpers::bpf_skb_load_bytes,
    macros::{classifier, map},
    maps::PerCpuArray,
    programs::TcContext,
};
use uarf_common::{
    PacketConfig, Stats, DESYNC_INJECT_SO_MARK, DESYNC_REORDER_SO_MARK, EBPF_SKB_MARK_BYPASS_EMPTY,
    UARF_EBPF_ABI_VERSION, UARF_RESERVED_MARK_MASK,
};

const _: () = assert!(UARF_EBPF_ABI_VERSION == 3);

// TCX_NEXT lets sibling classifiers continue on both TCX and classic TC.
const TC_ACT_UNSPEC: i32 = -1;

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const BUF_CAP: usize = 256;
const MAX_LOAD: usize = 128;

#[repr(C, align(4))]
#[derive(Clone, Copy)]
pub struct ScratchState {
    pub pkt: [u8; BUF_CAP],
    pub pad: u32,
    pub flags: u32,
}

const _: () = assert!(core::mem::size_of::<ScratchState>() == 264);

impl ScratchState {
    #[inline(always)]
    fn be16(&self, off: usize) -> u16 {
        u16::from_be_bytes([pkt_at(&self.pkt, off), pkt_at(&self.pkt, off + 1)])
    }

    #[inline(always)]
    fn tcp(&self, off: usize) -> rewrite::Syn {
        rewrite::Syn {
            offset: off,
            doff: pkt_at(&self.pkt, off + 12),
            flags: pkt_at(&self.pkt, off + 13),
            window_be: u16::from_ne_bytes([
                pkt_at(&self.pkt, off + 14),
                pkt_at(&self.pkt, off + 15),
            ]),
        }
    }
}

#[map]
static PKT_CONFIG: PerCpuArray<PacketConfig> = PerCpuArray::with_max_entries(1, 0);

#[map]
static SCRATCH: PerCpuArray<ScratchState> = PerCpuArray::with_max_entries(1, 0);

#[map]
static STATS: PerCpuArray<Stats> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn pkt_at(buf: &[u8; BUF_CAP], idx: usize) -> u8 {
    // SAFETY: Masking a 256-byte array index keeps the volatile byte read inside the borrowed buffer.
    unsafe { core::ptr::read_volatile(&buf[idx & (BUF_CAP - 1)]) }
}

#[derive(Clone, Copy)]
enum Outcome {
    Ineligible,
    Malformed,
    Handled,
    EmptyAck,
    Deferred,
    HelperError,
    QuicDrop,
}

impl Outcome {
    /// One entry, one terminal bucket. No continuation implies a queue receipt.
    #[inline(always)]
    fn finish(self, stats: &mut Stats) -> i32 {
        stats.entered += 1;
        match self {
            Self::Ineligible | Self::Malformed => {
                stats.ineligible += 1;
                stats.parse_error += matches!(self, Self::Malformed) as u64;
            }
            Self::Handled | Self::EmptyAck => {
                stats.handled += 1;
                stats.empty_fast_handled += matches!(self, Self::EmptyAck) as u64;
            }
            Self::Deferred | Self::HelperError => {
                stats.deferred += 1;
                stats.helper_error += matches!(self, Self::HelperError) as u64;
            }
            Self::QuicDrop => {
                stats.dropped += 1;
                stats.quic_blocked += 1;
                return TC_ACT_SHOT;
            }
        }
        TC_ACT_UNSPEC
    }
}

#[classifier]
pub fn uarf_tc_fastpath(ctx: TcContext) -> i32 {
    // Index zero is preallocated and cannot be deleted. The loader checks the
    // array and every CPU slot before attach. A missing map is never a zero sample.
    let Some(slot) = STATS.get_ptr_mut(0) else {
        return TC_ACT_UNSPEC;
    };
    // SAFETY: The classifier owns this aligned CPU-local Stats slot until return.
    let stats = unsafe { &mut *slot };
    classify(&ctx, stats).finish(stats)
}

#[inline(always)]
fn classify(ctx: &TcContext, stats: &mut Stats) -> Outcome {
    // SAFETY: The classifier receives a live __sk_buff with a readable mark field.
    let low_mark = unsafe { (*ctx.skb.skb).mark } & UARF_RESERVED_MARK_MASK;
    if low_mark == DESYNC_INJECT_SO_MARK || low_mark == DESYNC_REORDER_SO_MARK {
        return Outcome::Ineligible;
    }
    // A recycled skb can arrive with a stale hint. Only this invocation can
    // nominate it again, after validating the current packet.
    if low_mark == EBPF_SKB_MARK_BYPASS_EMPTY {
        // SAFETY: The live TC context allows writes to mark independent of packet storage.
        unsafe { (*ctx.skb.skb).mark &= !UARF_RESERVED_MARK_MASK };
    }
    let Some(config) = PKT_CONFIG.get_ptr(0) else {
        return Outcome::HelperError;
    };
    // SAFETY: The loader initializes this aligned CPU-local config before attaching and never mutates it.
    let pcfg = unsafe { &*config };
    if let Some(outcome) = ipv4::direct(ctx, pcfg, stats) {
        return outcome;
    }

    let skb_len = ctx.len() as usize;
    if skb_len < ETH_HDR_LEN {
        return Outcome::Malformed;
    }

    let Some(sc_ptr) = SCRATCH.get_ptr_mut(0) else {
        return Outcome::HelperError;
    };
    // SAFETY: This invocation uses one exclusive reference to its CPU-local scratch slot, never exported.
    let sc = unsafe { &mut *sc_ptr };

    let load_len: usize = if skb_len >= MAX_LOAD {
        // SAFETY: The skb has at least MAX_LOAD bytes and the writable scratch array holds 256 bytes.
        let rc = unsafe {
            bpf_skb_load_bytes(
                ctx.skb.skb as *const _,
                0,
                sc.pkt.as_mut_ptr() as *mut _,
                MAX_LOAD as u32,
            )
        };
        if rc < 0 {
            return Outcome::HelperError;
        }
        MAX_LOAD
    } else {
        let bounded = (skb_len as u32) & 0x7f;
        if bounded < ETH_HDR_LEN as u32 {
            return Outcome::Malformed;
        }
        // SAFETY: bounded is at most 127 and no larger than skb_len, within the writable 256-byte array.
        let rc = unsafe {
            bpf_skb_load_bytes(
                ctx.skb.skb as *const _,
                0,
                sc.pkt.as_mut_ptr() as *mut _,
                bounded,
            )
        };
        if rc < 0 {
            return Outcome::HelperError;
        }
        bounded as usize
    };

    match sc.be16(12) {
        ETH_P_IPV6 => ipv6::handle(ctx, sc, pcfg, stats, load_len),
        ETH_P_IP if load_len >= ETH_HDR_LEN + 20 => ipv4::scratch(ctx, pcfg, stats, sc, load_len),
        ETH_P_IP => Outcome::Malformed,
        _ => Outcome::Ineligible,
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
