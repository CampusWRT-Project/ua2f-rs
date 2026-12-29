use std::cell::Cell;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use uarf_common::{
    sanitize_preserve_mark_mask, PacketConfig, DESYNC_INJECT_SO_MARK, MIN_REWRITE_TTL,
    UARF_RESERVED_MARK_MASK,
};

use crate::checksum::{
    compute_ipv4_header_checksum, compute_tcp_checksum_ipv4, compute_tcp_checksum_ipv6,
    update_ipv4_checksum_u16, update_tcp_checksum_incremental,
};
use crate::packet::{IpFamily, IpPacketInfo, IPPROTO_TCP};

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct L3MutationFlags {
    pub modified: bool,
    pub ttl_rewritten: bool,
    pub ipid_zeroed: bool,
    pub tcp_ts_cleared: bool,
    pub tcp_win_rewritten: bool,
}

pub fn apply_l3_l4_mutations(
    pkt: &mut [u8],
    ip: IpPacketInfo,
    pcfg: &PacketConfig,
) -> L3MutationFlags {
    let mut res = L3MutationFlags::default();
    if ip.family == IpFamily::V6 {
        if pkt.len() < 40 {
            return res;
        }
        if pcfg.clear_ecn != 0 && (pkt[1] & 0x30) != 0 {
            pkt[1] &= !0x30;
            res.modified = true;
        }
        if pcfg.ttl > 0 {
            let cur_hop = pkt[7];
            if cur_hop >= MIN_REWRITE_TTL && cur_hop != pcfg.ttl {
                pkt[7] = pcfg.ttl;
                res.modified = true;
                res.ttl_rewritten = true;
            }
        }
    } else {
        let ihl = ip.ip_hdr_len;
        if ihl < 20 || pkt.len() < ihl {
            return res;
        }
        if pcfg.ipid_zero != 0
            && !ip.is_fragmented
            && (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x7fff) == 0x4000
        {
            let old_id = u16::from_be_bytes([pkt[4], pkt[5]]);
            if old_id != 0 {
                pkt[4] = 0;
                pkt[5] = 0;
                update_ipv4_checksum_u16(&mut pkt[..ihl], old_id, 0);
                res.modified = true;
                res.ipid_zeroed = true;
            }
        }
        if pcfg.clear_ecn != 0 && (pkt[1] & 0x03) != 0 {
            let old_word = u16::from_be_bytes([pkt[0], pkt[1]]);
            pkt[1] &= !0x03;
            let new_word = u16::from_be_bytes([pkt[0], pkt[1]]);
            update_ipv4_checksum_u16(&mut pkt[..ihl], old_word, new_word);
            res.modified = true;
        }
        if pcfg.ttl > 0 {
            let cur_ttl = pkt[8];
            if cur_ttl >= MIN_REWRITE_TTL && cur_ttl != pcfg.ttl {
                let old_word = u16::from_be_bytes([pkt[8], pkt[9]]);
                pkt[8] = pcfg.ttl;
                let new_word = u16::from_be_bytes([pkt[8], pkt[9]]);
                update_ipv4_checksum_u16(&mut pkt[..ihl], old_word, new_word);
                res.modified = true;
                res.ttl_rewritten = true;
            }
        }
    }

    let tcp_offset = ip.l4_offset;
    if ip.proto != IPPROTO_TCP || ip.ip_end < tcp_offset + 20 || pkt.len() < tcp_offset + 20 {
        return res;
    }
    if ip.frag_off != 0 {
        return res;
    }
    let tcp_flags = pkt[tcp_offset + 13];
    // SYN && !ACK
    if (tcp_flags & 0x12) != 0x02 {
        return res;
    }

    if pcfg.clear_ecn != 0 && (tcp_flags & 0xc0) != 0 {
        let old_word = [pkt[tcp_offset + 12], pkt[tcp_offset + 13]];
        let new_word = [pkt[tcp_offset + 12], tcp_flags & !0xc0];
        pkt[tcp_offset + 13] = new_word[1];
        update_tcp_checksum_incremental(pkt, tcp_offset, 12, &old_word, &new_word);
        res.modified = true;
    }

    if pcfg.tcp_init_window > 0 {
        let old_win = [pkt[tcp_offset + 14], pkt[tcp_offset + 15]];
        let new_win = pcfg.tcp_init_window.to_be_bytes();
        if old_win != new_win {
            pkt[tcp_offset + 14..tcp_offset + 16].copy_from_slice(&new_win);
            update_tcp_checksum_incremental(pkt, tcp_offset, 14, &old_win, &new_win);
            res.modified = true;
            res.tcp_win_rewritten = true;
        }
    }

    if pcfg.tcp_ts_clear != 0 {
        let data_offset = ((pkt[tcp_offset + 12] >> 4) as usize) * 4;
        if data_offset >= 30 && pkt.len() >= tcp_offset + data_offset {
            let mut opt_i = 20usize;
            while opt_i < data_offset {
                let kind = pkt[tcp_offset + opt_i];
                if kind == 0 {
                    break;
                }
                if kind == 1 {
                    opt_i += 1;
                    continue;
                }
                if opt_i + 1 >= data_offset {
                    break;
                }
                let len = pkt[tcp_offset + opt_i + 1] as usize;
                if len < 2 || opt_i + len > data_offset {
                    break;
                }
                if kind == 8 && len == 10 {
                    let mut old_ts = [0u8; 10];
                    old_ts.copy_from_slice(&pkt[tcp_offset + opt_i..tcp_offset + opt_i + 10]);
                    let new_ts = [1u8; 10];
                    pkt[tcp_offset + opt_i..tcp_offset + opt_i + 10].copy_from_slice(&new_ts);
                    update_tcp_checksum_incremental(pkt, tcp_offset, opt_i, &old_ts, &new_ts);
                    res.modified = true;
                    res.tcp_ts_cleared = true;
                    break;
                }
                opt_i += len;
            }
        }
    }

    res
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReorderSecondHalf {
    pub pkt_len: usize,
    pub split_point: usize,
    pub second_seq: u32,
    pub family: IpFamily,
    pub dst_ip: [u8; 16],
}

fn finalize_reordered_packet(
    pkt: &mut [u8],
    tcp_offset: usize,
    new_pkt_len: usize,
) -> Option<(IpFamily, [u8; 16])> {
    if pkt.len() < new_pkt_len || new_pkt_len < tcp_offset + 20 {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if tcp_offset < 20
                || ((pkt[0] & 0x0f) as usize) * 4 != tcp_offset
                || new_pkt_len > u16::MAX as usize
            {
                return None;
            }
            pkt[2..4].copy_from_slice(&(new_pkt_len as u16).to_be_bytes());
            let ip_csum = compute_ipv4_header_checksum(&pkt[..tcp_offset]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
            let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
            let tcp_csum = compute_tcp_checksum_ipv4(src, dst, &pkt[tcp_offset..new_pkt_len]);
            pkt[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&tcp_csum.to_be_bytes());
            let mut dst16 = [0u8; 16];
            dst16[..4].copy_from_slice(&dst);
            Some((IpFamily::V4, dst16))
        }
        6 => {
            if tcp_offset < 40 || new_pkt_len - 40 > u16::MAX as usize {
                return None;
            }
            let v6_payload_len = (new_pkt_len - 40) as u16;
            pkt[4..6].copy_from_slice(&v6_payload_len.to_be_bytes());
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&pkt[8..24]);
            dst.copy_from_slice(&pkt[24..40]);
            let tcp_csum = compute_tcp_checksum_ipv6(&src, &dst, &pkt[tcp_offset..new_pkt_len]);
            pkt[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&tcp_csum.to_be_bytes());
            Some((IpFamily::V6, dst))
        }
        _ => None,
    }
}

pub fn choose_desync_split_point(payload_len: usize, min_split: usize) -> Option<usize> {
    if payload_len <= 1 {
        return None;
    }
    let sp = (payload_len / 2).max(min_split);
    if sp == 0 || sp >= payload_len {
        None
    } else {
        Some(sp)
    }
}

pub fn build_desync_reorder_second_half(
    pkt: &[u8],
    ip: IpPacketInfo,
    tcp_offset: usize,
    payload_offset: usize,
    payload_len: usize,
    split_point: usize,
    out_buf: &mut Vec<u8>,
) -> Option<ReorderSecondHalf> {
    if ip.is_fragmented
        || ip.frag_off != 0
        || split_point == 0
        || split_point >= payload_len
        || payload_offset < tcp_offset + 20
        || pkt.len() < payload_offset + payload_len
    {
        return None;
    }
    if (pkt[tcp_offset + 13] & 0x07) != 0 {
        return None; // Do not split FIN, SYN, or RST packets
    }

    let second_len = payload_len - split_point;
    let second_pkt_len = payload_offset + second_len;
    let old_seq = u32::from_be_bytes([
        pkt[tcp_offset + 4],
        pkt[tcp_offset + 5],
        pkt[tcp_offset + 6],
        pkt[tcp_offset + 7],
    ]);
    let second_seq = old_seq.wrapping_add(split_point as u32);

    out_buf.clear();
    out_buf.extend_from_slice(&pkt[..payload_offset]);
    out_buf.extend_from_slice(&pkt[payload_offset + split_point..payload_offset + payload_len]);
    out_buf[tcp_offset + 4..tcp_offset + 8].copy_from_slice(&second_seq.to_be_bytes());

    let (family, dst_ip) =
        finalize_reordered_packet(&mut out_buf[..second_pkt_len], tcp_offset, second_pkt_len)?;

    Some(ReorderSecondHalf {
        pkt_len: second_pkt_len,
        split_point,
        second_seq,
        family,
        dst_ip,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReorderFirstHalf {
    pub pkt_len: usize,
    pub family: IpFamily,
    pub dst_ip: [u8; 16],
}

pub fn build_desync_reorder_first_half(
    pkt: &[u8],
    ip: IpPacketInfo,
    tcp_offset: usize,
    payload_offset: usize,
    payload_len: usize,
    split_point: usize,
    out_buf: &mut Vec<u8>,
) -> Option<ReorderFirstHalf> {
    if ip.is_fragmented
        || ip.frag_off != 0
        || split_point == 0
        || split_point >= payload_len
        || payload_offset < tcp_offset + 20
        || pkt.len() < payload_offset + payload_len
    {
        return None;
    }
    if (pkt[tcp_offset + 13] & 0x07) != 0 {
        return None; // Do not split FIN, SYN, or RST packets
    }

    let first_pkt_len = payload_offset + split_point;
    out_buf.clear();
    out_buf.extend_from_slice(&pkt[..first_pkt_len]);

    let (family, dst_ip) =
        finalize_reordered_packet(&mut out_buf[..first_pkt_len], tcp_offset, first_pkt_len)?;

    Some(ReorderFirstHalf {
        pkt_len: first_pkt_len,
        family,
        dst_ip,
    })
}

#[cfg(test)]
pub fn truncate_desync_reorder_first_half(
    pkt: &mut [u8],
    ip: IpPacketInfo,
    tcp_offset: usize,
    payload_offset: usize,
    payload_len: usize,
    split_point: usize,
) -> Option<usize> {
    if ip.is_fragmented
        || ip.frag_off != 0
        || split_point == 0
        || split_point >= payload_len
        || payload_offset < tcp_offset + 20
        || pkt.len() < payload_offset + payload_len
    {
        return None;
    }
    if (pkt[tcp_offset + 13] & 0x07) != 0 {
        return None; // Do not split FIN, SYN, or RST packets
    }

    let first_pkt_len = payload_offset + split_point;
    finalize_reordered_packet(pkt, tcp_offset, first_pkt_len)?;
    Some(first_pkt_len)
}

fn is_intranet_ipv4(dst: &[u8; 4]) -> bool {
    let b0 = dst[0];
    let b1 = dst[1];
    b0 == 10
        || b0 == 127
        || b0 == 0
        || b0 >= 224
        || (b0 == 172 && (16..=31).contains(&b1))
        || (b0 == 192 && b1 == 168)
        || (b0 == 100 && (64..=127).contains(&b1))
        || (b0 == 169 && b1 == 254)
        || (b0 == 198 && (b1 == 18 || b1 == 19))
}

pub fn is_intranet_dst(family: IpFamily, dst: &[u8; 16]) -> bool {
    if family == IpFamily::V6 {
        let is_loopback = dst[..15].iter().all(|&b| b == 0) && dst[15] == 1;
        let is_unspecified = dst.iter().all(|&b| b == 0);
        let is_v4_mapped = dst[..10].iter().all(|&b| b == 0) && dst[10] == 0xff && dst[11] == 0xff;
        let mapped_v4 = [dst[12], dst[13], dst[14], dst[15]];
        is_loopback
            || is_unspecified
            || (dst[0] & 0xfe) == 0xfc
            || (dst[0] == 0xfe && (dst[1] & 0xc0) == 0x80)
            || (dst[0] == 0xfe && (dst[1] & 0xc0) == 0xc0)
            || dst[0] == 0xff
            || (is_v4_mapped && is_intranet_ipv4(&mapped_v4))
    } else {
        is_intranet_ipv4(&[dst[0], dst[1], dst[2], dst[3]])
    }
}

fn write_fake_tcp_segment(synack_tcp: &[u8], out_tcp: &mut [u8], fake_payload: &[u8]) {
    out_tcp[0..2].copy_from_slice(&synack_tcp[2..4]);
    out_tcp[2..4].copy_from_slice(&synack_tcp[0..2]);
    let sa_seq = u32::from_be_bytes([synack_tcp[4], synack_tcp[5], synack_tcp[6], synack_tcp[7]]);
    out_tcp[4..8].copy_from_slice(&synack_tcp[8..12]);
    out_tcp[8..12].copy_from_slice(&sa_seq.wrapping_add(1).to_be_bytes());
    out_tcp[12] = 0x50;
    out_tcp[13] = 0x18; // PSH+ACK
    out_tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    out_tcp[20..20 + fake_payload.len()].copy_from_slice(fake_payload);
}

fn is_unspecified_or_loopback_v4(ip: &[u8; 4]) -> bool {
    ip[0] == 0 || ip[0] == 127
}

fn is_unspecified_or_loopback_v6(ip: &[u8; 16]) -> bool {
    ip.iter().all(|&b| b == 0) || (ip[..15].iter().all(|&b| b == 0) && ip[15] == 1)
}

// Avoid both representations of one's-complement zero and the correct checksum.
// The two exceptional XOR inputs (0x5555/0xaaaa) use a second nonzero mask.
fn invalid_tcp_checksum(correct: u16) -> u16 {
    let candidate = correct ^ 0x5555;
    if candidate == 0 || candidate == 0xffff {
        correct ^ 0x5554
    } else {
        candidate
    }
}

pub fn build_desync_inject_packet(
    synack_pkt: &[u8],
    ip: IpPacketInfo,
    inject_ttl: u8,
    out_buf: &mut [u8; 128],
) -> Option<(usize, IpFamily, [u8; 16])> {
    const FAKE_PAYLOAD: &[u8; 16] = b"GET / HTTP/1.1\r\n";
    if ip.is_fragmented
        || ip.frag_off != 0
        || ip.proto != IPPROTO_TCP
        || ip.ip_end < ip.l4_offset + 20
        || synack_pkt.len() < ip.l4_offset + 20
    {
        return None;
    }
    let synack_tcp = &synack_pkt[ip.l4_offset..ip.l4_offset + 20];
    if (synack_tcp[13] & 0x12) != 0x12 {
        return None;
    }
    let ttl = if inject_ttl == 0 {
        3
    } else {
        inject_ttl.min(8)
    };

    if ip.family == IpFamily::V6 {
        if synack_pkt.len() < 40 {
            return None;
        }
        let mut src16 = [0u8; 16];
        let mut dst16 = [0u8; 16];
        src16.copy_from_slice(&synack_pkt[24..40]);
        dst16.copy_from_slice(&synack_pkt[8..24]);
        if src16 == dst16
            || is_unspecified_or_loopback_v6(&src16)
            || is_unspecified_or_loopback_v6(&dst16)
        {
            return None;
        }

        let tot_len = 60 + FAKE_PAYLOAD.len();
        out_buf[..tot_len].fill(0);
        out_buf[0] = 0x60;
        out_buf[4..6].copy_from_slice(&((20 + FAKE_PAYLOAD.len()) as u16).to_be_bytes());
        out_buf[6] = IPPROTO_TCP;
        out_buf[7] = ttl;
        out_buf[8..24].copy_from_slice(&src16);
        out_buf[24..40].copy_from_slice(&dst16);
        write_fake_tcp_segment(synack_tcp, &mut out_buf[40..tot_len], FAKE_PAYLOAD);

        let tcp_csum = compute_tcp_checksum_ipv6(&src16, &dst16, &out_buf[40..tot_len]);
        let bad_csum = invalid_tcp_checksum(tcp_csum);
        out_buf[56..58].copy_from_slice(&bad_csum.to_be_bytes());
        Some((tot_len, IpFamily::V6, dst16))
    } else {
        if synack_pkt.len() < 20 {
            return None;
        }
        let mut src4 = [0u8; 4];
        let mut dst4 = [0u8; 4];
        src4.copy_from_slice(&synack_pkt[16..20]);
        dst4.copy_from_slice(&synack_pkt[12..16]);
        if src4 == dst4
            || is_unspecified_or_loopback_v4(&src4)
            || is_unspecified_or_loopback_v4(&dst4)
        {
            return None;
        }

        let tot_len = 40 + FAKE_PAYLOAD.len();
        out_buf[..tot_len].fill(0);
        out_buf[0] = 0x45;
        out_buf[2..4].copy_from_slice(&(tot_len as u16).to_be_bytes());
        out_buf[8] = ttl;
        out_buf[9] = IPPROTO_TCP;
        out_buf[12..16].copy_from_slice(&src4);
        out_buf[16..20].copy_from_slice(&dst4);
        write_fake_tcp_segment(synack_tcp, &mut out_buf[20..tot_len], FAKE_PAYLOAD);

        let ip_csum = compute_ipv4_header_checksum(&out_buf[..20]);
        out_buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        let tcp_csum = compute_tcp_checksum_ipv4(src4, dst4, &out_buf[20..tot_len]);
        let bad_csum = invalid_tcp_checksum(tcp_csum);
        out_buf[36..38].copy_from_slice(&bad_csum.to_be_bytes());

        let mut dst16 = [0u8; 16];
        dst16[..4].copy_from_slice(&dst4);
        Some((tot_len, IpFamily::V4, dst16))
    }
}

pub struct RawInjector {
    fd4: Option<OwnedFd>,
    fd6: Option<OwnedFd>,
    mark4: Cell<u32>,
    mark6: Cell<u32>,
}

impl RawInjector {
    pub fn open() -> io::Result<Self> {
        let open = |family| {
            open_raw_socket(family).inspect_err(|err| {
                eprintln!(
                    "[uarf-core] warning: failed to open {family:?} raw injector socket: {err}"
                );
            })
        };
        let (fd4, fd6) = match (open(IpFamily::V4), open(IpFamily::V6)) {
            (Err(err), Err(_)) => return Err(err),
            (v4, v6) => (v4.ok(), v6.ok()),
        };
        Ok(Self {
            fd4,
            fd6,
            mark4: Cell::new(DESYNC_INJECT_SO_MARK),
            mark6: Cell::new(DESYNC_INJECT_SO_MARK),
        })
    }

    pub fn supports(&self, family: IpFamily) -> bool {
        if family == IpFamily::V6 {
            self.fd6.is_some()
        } else {
            self.fd4.is_some()
        }
    }

    #[cfg(test)]
    pub fn send_packet(&self, pkt: &[u8], family: IpFamily, dst_ip: [u8; 16]) -> io::Result<()> {
        self.send_packet_marked(pkt, family, dst_ip, 0)
    }

    pub fn send_packet_marked(
        &self,
        pkt: &[u8],
        family: IpFamily,
        dst_ip: [u8; 16],
        preserved_mark: u32,
    ) -> io::Result<()> {
        self.send_packet_with_base_mark(pkt, family, dst_ip, DESYNC_INJECT_SO_MARK, preserved_mark)
    }

    pub fn send_packet_with_base_mark(
        &self,
        pkt: &[u8],
        family: IpFamily,
        dst_ip: [u8; 16],
        base_mark: u32,
        preserved_mark: u32,
    ) -> io::Result<()> {
        let target_mark =
            (base_mark & UARF_RESERVED_MARK_MASK) | sanitize_preserve_mark_mask(preserved_mark);
        if family == IpFamily::V6 {
            let Some(fd) = &self.fd6 else {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "IPv6 raw injector socket unavailable",
                ));
            };
            if self.mark6.get() != target_mark {
                set_socket_mark(fd.as_raw_fd(), target_mark)?;
                self.mark6.set(target_mark);
            }
            // SAFETY: sockaddr_in6 contains integer fields and a byte array, all valid when zeroed.
            let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            addr.sin6_addr.s6_addr = dst_ip;
            // SAFETY: sendto borrows the live packet slice and initialized address for their exact lengths.
            let n = unsafe {
                libc::sendto(
                    fd.as_raw_fd(),
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else if (n as usize) != pkt.len() {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short raw packet write",
                ))
            } else {
                Ok(())
            }
        } else {
            let Some(fd) = &self.fd4 else {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "IPv4 raw injector socket unavailable",
                ));
            };
            if self.mark4.get() != target_mark {
                set_socket_mark(fd.as_raw_fd(), target_mark)?;
                self.mark4.set(target_mark);
            }
            // SAFETY: sockaddr_in accepts zero for the port, address, padding and family.
            let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_addr.s_addr = u32::from_ne_bytes([dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3]]);
            // SAFETY: sendto borrows the live packet slice and initialized address for their exact lengths.
            let n = unsafe {
                libc::sendto(
                    fd.as_raw_fd(),
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else if (n as usize) != pkt.len() {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short raw packet write",
                ))
            } else {
                Ok(())
            }
        }
    }
}

fn set_socket_mark(fd: RawFd, mark: u32) -> io::Result<()> {
    // SAFETY: SO_MARK reads one u32 from the live mark value on this socket.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const _ as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn open_raw_socket(family: IpFamily) -> io::Result<OwnedFd> {
    let domain = if family == IpFamily::V6 {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    // SAFETY: socket takes only scalar domain, type and protocol values.
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::IPPROTO_RAW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socket returned a new nonnegative descriptor. Transfer its sole ownership once.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    // SAFETY: Both header options read a c_int. The owned socket and one remain live.
    let hdrincl_rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            if family == IpFamily::V6 {
                libc::IPPROTO_IPV6
            } else {
                libc::IPPROTO_IP
            },
            if family == IpFamily::V6 {
                libc::IPV6_HDRINCL
            } else {
                libc::IP_HDRINCL
            },
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if hdrincl_rc < 0 {
        return Err(io::Error::last_os_error());
    }
    set_socket_mark(fd.as_raw_fd(), DESYNC_INJECT_SO_MARK)?;
    Ok(fd)
}

#[cfg(test)]
mod tests;
