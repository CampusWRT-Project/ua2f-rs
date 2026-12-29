//! Linux AF_PACKET capture and JSON diagnostics for wire_inspector.
use super::{
    bind, recvfrom, socket, SockAddrLl, AF_PACKET, ETH_P_ALL_BE, PACKET_OUTGOING, SOCK_RAW,
};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

fn json_escape(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 8);
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\u{:04x}", b)),
        }
    }
    out
}

fn csum_add_bytes(mut sum: u32, data: &[u8]) -> u32 {
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    sum
}

fn csum_fold_ok(mut sum: u32) -> bool {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (sum as u16) == 0xffff
}

fn ipv4_hdr_csum_ok(hdr: &[u8]) -> bool {
    csum_fold_ok(csum_add_bytes(0, hdr))
}

fn l4_csum_ok_v4(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> bool {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src);
    pseudo[4..8].copy_from_slice(&dst);
    pseudo[8] = 0;
    pseudo[9] = proto;
    pseudo[10..12].copy_from_slice(&(l4.len() as u16).to_be_bytes());
    let sum = csum_add_bytes(csum_add_bytes(0, &pseudo), l4);
    csum_fold_ok(sum)
}

fn l4_csum_ok_v6(src: [u8; 16], dst: [u8; 16], proto: u8, l4: &[u8]) -> bool {
    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src);
    pseudo[16..32].copy_from_slice(&dst);
    pseudo[32..36].copy_from_slice(&(l4.len() as u32).to_be_bytes());
    pseudo[39] = proto;
    let sum = csum_add_bytes(csum_add_bytes(0, &pseudo), l4);
    csum_fold_ok(sum)
}

fn tcp_has_timestamp_option(tcp_hdr: &[u8]) -> bool {
    if tcp_hdr.len() <= 20 {
        return false;
    }
    let mut i = 20;
    while i < tcp_hdr.len() {
        let kind = tcp_hdr[i];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= tcp_hdr.len() {
            break;
        }
        let len = tcp_hdr[i + 1] as usize;
        if len < 2 || i + len > tcp_hdr.len() {
            break;
        }
        if kind == 8 && len == 10 {
            return true;
        }
        i += len;
    }
    false
}

pub(super) fn capture_socket(ifindex: i32) -> io::Result<OwnedFd> {
    // SAFETY: The packet socket call uses scalar arguments and returns a new descriptor or -1.
    let fd = unsafe { socket(AF_PACKET, SOCK_RAW, ETH_P_ALL_BE) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Only this owner is created for the successful packet socket call.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };

    let sll = SockAddrLl {
        sll_family: AF_PACKET as u16,
        sll_protocol: ETH_P_ALL_BE as u16,
        sll_ifindex: ifindex,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    };
    // SAFETY: The initialized repr(C) link address is borrowed for exactly its size.
    let rc = unsafe { bind(fd, &sll, std::mem::size_of::<SockAddrLl>() as u32) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

pub(super) fn capture_loop(socket: OwnedFd, file: File) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    let mut writer = BufWriter::new(file);
    let mut seq_no = 0u64;
    let mut buf = vec![0u8; 66000];

    loop {
        let mut from = SockAddrLl {
            sll_family: 0,
            sll_protocol: 0,
            sll_ifindex: 0,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        let mut from_len = std::mem::size_of::<SockAddrLl>() as u32;
        // SAFETY: Both buffers are exclusive and from_len advertises the full writable SockAddrLl.
        let n = unsafe { recvfrom(fd, buf.as_mut_ptr(), buf.len(), 0, &mut from, &mut from_len) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n < 34 {
            continue;
        }
        if from.sll_pkttype == PACKET_OUTGOING {
            continue;
        }
        let n = n as usize;
        let eth_type = u16::from_be_bytes([buf[12], buf[13]]);
        let ip_slice = &buf[14..n];

        let (
            ip_ver,
            src_str,
            dst_str,
            ttl,
            ip_id,
            ip_csum_ok,
            proto,
            l4_slice,
            frag_off,
            l4_csum_ok_fn,
        ): (
            u8,
            String,
            String,
            u8,
            Option<u16>,
            bool,
            u8,
            &[u8],
            u16,
            bool,
        ) = match eth_type {
            0x0800 => {
                if ip_slice.len() < 20 || (ip_slice[0] >> 4) != 4 {
                    continue;
                }
                let ihl = ((ip_slice[0] & 0x0f) as usize) * 4;
                if ihl < 20 || ip_slice.len() < ihl {
                    continue;
                }
                let tot_len = u16::from_be_bytes([ip_slice[2], ip_slice[3]]) as usize;
                let end = if tot_len >= ihl && tot_len <= ip_slice.len() {
                    tot_len
                } else {
                    ip_slice.len()
                };
                let ip_id = u16::from_be_bytes([ip_slice[4], ip_slice[5]]);
                let frag_field = u16::from_be_bytes([ip_slice[6], ip_slice[7]]);
                let frag_off = frag_field & 0x1fff;
                let ttl = ip_slice[8];
                let proto = ip_slice[9];
                let src = [ip_slice[12], ip_slice[13], ip_slice[14], ip_slice[15]];
                let dst = [ip_slice[16], ip_slice[17], ip_slice[18], ip_slice[19]];
                let l4 = &ip_slice[ihl..end];
                let csum_ok = if frag_off == 0 && (proto == 6 || proto == 17) {
                    l4_csum_ok_v4(src, dst, proto, l4)
                } else {
                    true
                };
                (
                    4,
                    Ipv4Addr::from(src).to_string(),
                    Ipv4Addr::from(dst).to_string(),
                    ttl,
                    Some(ip_id),
                    ipv4_hdr_csum_ok(&ip_slice[..ihl]),
                    proto,
                    l4,
                    frag_off,
                    csum_ok,
                )
            }
            0x86dd => {
                if ip_slice.len() < 40 || (ip_slice[0] >> 4) != 6 {
                    continue;
                }
                let plen = u16::from_be_bytes([ip_slice[4], ip_slice[5]]) as usize;
                let end = (40 + plen).min(ip_slice.len());
                let mut next_hdr = ip_slice[6];
                let ttl = ip_slice[7];
                let mut src = [0u8; 16];
                let mut dst = [0u8; 16];
                src.copy_from_slice(&ip_slice[8..24]);
                dst.copy_from_slice(&ip_slice[24..40]);
                let mut off = 40usize;
                let mut frag_off = 0u16;
                for _ in 0..8 {
                    match next_hdr {
                        0 | 43 | 60 => {
                            if off + 2 > end {
                                break;
                            }
                            next_hdr = ip_slice[off];
                            off += (ip_slice[off + 1] as usize + 1) * 8;
                        }
                        44 => {
                            if off + 8 > end {
                                break;
                            }
                            let f = u16::from_be_bytes([ip_slice[off + 2], ip_slice[off + 3]]);
                            frag_off = f >> 3;
                            if frag_off != 0 {
                                break;
                            }
                            next_hdr = ip_slice[off];
                            off += 8;
                        }
                        _ => break,
                    }
                }
                if off > end {
                    continue;
                }
                let l4 = &ip_slice[off..end];
                let csum_ok = if frag_off == 0 && (next_hdr == 6 || next_hdr == 17) {
                    l4_csum_ok_v6(src, dst, next_hdr, l4)
                } else {
                    true
                };
                (
                    6,
                    Ipv6Addr::from(src).to_string(),
                    Ipv6Addr::from(dst).to_string(),
                    ttl,
                    None,
                    true,
                    next_hdr,
                    l4,
                    frag_off,
                    csum_ok,
                )
            }
            _ => continue,
        };

        if frag_off != 0 {
            continue;
        }
        seq_no = seq_no.wrapping_add(1);
        let ip_id_json = match ip_id {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };

        if proto == 6 && l4_slice.len() >= 20 {
            let sport = u16::from_be_bytes([l4_slice[0], l4_slice[1]]);
            let dport = u16::from_be_bytes([l4_slice[2], l4_slice[3]]);
            let tcp_seq = u32::from_be_bytes([l4_slice[4], l4_slice[5], l4_slice[6], l4_slice[7]]);
            let doff = ((l4_slice[12] >> 4) as usize) * 4;
            if doff < 20 || doff > l4_slice.len() {
                continue;
            }
            let flags = l4_slice[13];
            let win = u16::from_be_bytes([l4_slice[14], l4_slice[15]]);
            let has_ts = tcp_has_timestamp_option(&l4_slice[..doff]);
            let payload = &l4_slice[doff..];
            let preview = json_escape(&payload[..payload.len().min(180)]);
            writeln!(
                writer,
                "{{\"seq_no\":{seq_no},\"ip_ver\":{ip_ver},\"src\":\"{src_str}\",\"dst\":\"{dst_str}\",\"proto\":\"tcp\",\"sport\":{sport},\"dport\":{dport},\"ttl\":{ttl},\"ip_id\":{ip_id_json},\"ip_csum_ok\":{ip_csum_ok},\"tcp_flags\":{flags},\"tcp_seq\":{tcp_seq},\"tcp_win\":{win},\"has_tcp_ts\":{has_ts},\"l4_csum_ok\":{l4_csum_ok_fn},\"payload_len\":{},\"payload\":\"{preview}\"}}",
                payload.len()
            )?;
            writer.flush()?;
        } else if proto == 17 && l4_slice.len() >= 8 {
            let sport = u16::from_be_bytes([l4_slice[0], l4_slice[1]]);
            let dport = u16::from_be_bytes([l4_slice[2], l4_slice[3]]);
            let payload = &l4_slice[8..];
            let preview = json_escape(&payload[..payload.len().min(64)]);
            writeln!(
                writer,
                "{{\"seq_no\":{seq_no},\"ip_ver\":{ip_ver},\"src\":\"{src_str}\",\"dst\":\"{dst_str}\",\"proto\":\"udp\",\"sport\":{sport},\"dport\":{dport},\"ttl\":{ttl},\"ip_id\":{ip_id_json},\"ip_csum_ok\":{ip_csum_ok},\"l4_csum_ok\":{l4_csum_ok_fn},\"payload_len\":{},\"payload\":\"{preview}\"}}",
                payload.len()
            )?;
            writer.flush()?;
        }
    }
}
