mod attrs;
use crate::session_key::Conntrack;
use attrs::parse_nfq_packet;
use std::sync::atomic::{
    AtomicU32,
    Ordering::{Acquire, Relaxed, Release},
};
mod conntrack;
mod startup;
pub use conntrack::{Monitor, Subscription};

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

// A single NFQUEUE writer publishes its current blocking point. Increment the
// generation once per datagram/receive outcome, never per header or byte.
#[repr(u32)]
#[derive(Clone, Copy)]
pub enum Stage {
    Receive,
    Callback,
    Send,
    Interrupted,
    Partial,
    Error,
    Idle,
}

#[derive(Default)]
pub struct Heartbeat(AtomicU32);
impl Heartbeat {
    pub fn word(&self) -> u32 {
        self.0.load(Acquire)
    }
    pub fn enter(&self, phase: Stage) {
        let generation = self.0.load(Relaxed) & !7;
        self.0.store(generation | phase as u32, Release);
    }
    pub fn complete(&self, phase: Stage) {
        let generation = (self.0.load(Relaxed) & !7).wrapping_add(8);
        self.0.store(generation | phase as u32, Release);
    }
}

// Netlink & Netfilter protocol constants (Linux UAPI)
const AF_NETLINK: libc::c_int = libc::AF_NETLINK;
const NETLINK_NETFILTER: libc::c_int = 12;
const SOL_NETLINK: libc::c_int = 270;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLMSG_ERROR: u16 = 0x02;

const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = !(1 << 15 | 1 << 14);

const NFNETLINK_V0: u8 = 0;
const NFNL_SUBSYS_QUEUE: u16 = 3;

// Conntrack attributes (enum ctattr_type)
const CTA_MARK: u16 = 8;
const CTA_ID: u16 = 12;

// NFQUEUE message types (enum nfqnl_msg_types)
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_VERDICT: u16 = 1;
const NFQNL_MSG_CONFIG: u16 = 2;

// NFQUEUE config attributes (enum nfqnl_attr_config)
const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_QUEUE_MAXLEN: u16 = 3;
const NFQA_CFG_MASK: u16 = 4;
const NFQA_CFG_FLAGS: u16 = 5;

// NFQUEUE config commands & copy mode
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_CFG_CMD_UNBIND: u8 = 2;
const NFQNL_COPY_PACKET: u8 = 2;

// NFQUEUE config flags
const NFQA_CFG_F_CONNTRACK: u32 = 1 << 1;

// NFQUEUE packet/verdict attributes (enum nfqnl_attr_type)
const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_MARK: u16 = 3;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_CT: u16 = 11;
const NFQA_CAP_LEN: u16 = 13;

// nla_len includes its four-byte header. IPv4/IPv6 packets exceeding this
// representable payload are detected using CAP_LEN and fail closed.
pub const MAX_PACKET_COPY: u32 = u16::MAX as u32 - 4;
const RECEIVE_BUFFER_LEN: usize = 69632;

pub const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;

#[inline]
const fn nla_align(len: usize) -> usize {
    (len + 3) & !3
}

#[inline]
const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Small stack/reusable Netlink message builder (zero heap allocations on hot path).
struct NlMsgBuilder<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> NlMsgBuilder<'a> {
    fn new(
        buf: &'a mut [u8],
        msg_type: u16,
        flags: u16,
        seq: u32,
        family: u8,
        res_id: u16,
    ) -> Self {
        // Netlink uses native byte order except for the nfgenmsg resource ID.
        buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        buf[6..8].copy_from_slice(&flags.to_ne_bytes());
        buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        buf[12..16].fill(0);
        buf[16] = family;
        buf[17] = NFNETLINK_V0;
        buf[18..20].copy_from_slice(&res_id.to_be_bytes());
        Self { buf, pos: 20 }
    }

    fn put_attr(&mut self, attr_type: u16, data: &[u8]) -> bool {
        let total = 4 + data.len();
        let aligned = nla_align(total);
        if self.pos + aligned > self.buf.len() || total > u16::MAX as usize {
            return false;
        }
        let nla_len = (total as u16).to_ne_bytes();
        let nla_ty = attr_type.to_ne_bytes();
        self.buf[self.pos..self.pos + 2].copy_from_slice(&nla_len);
        self.buf[self.pos + 2..self.pos + 4].copy_from_slice(&nla_ty);
        self.buf[self.pos + 4..self.pos + 4 + data.len()].copy_from_slice(data);
        for b in &mut self.buf[self.pos + total..self.pos + aligned] {
            *b = 0;
        }
        self.pos += aligned;
        true
    }

    fn put_u32_be(&mut self, attr_type: u16, val: u32) -> bool {
        self.put_attr(attr_type, &val.to_be_bytes())
    }

    fn put_nested_ct_mark(&mut self, ct_mark: u32) -> bool {
        // Nested NFQA_CT containing a single CTA_MARK (4-byte header + 4-byte be32 = 8 bytes).
        let mut inner = [0u8; 8];
        inner[0..2].copy_from_slice(&(8u16).to_ne_bytes());
        inner[2..4].copy_from_slice(&CTA_MARK.to_ne_bytes());
        inner[4..8].copy_from_slice(&ct_mark.to_be_bytes());
        self.put_attr(NFQA_CT | NLA_F_NESTED, &inner)
    }

    fn finish(self) -> &'a [u8] {
        let len_bytes = (self.pos as u32).to_ne_bytes();
        self.buf[0..4].copy_from_slice(&len_bytes);
        &self.buf[..self.pos]
    }
}

fn open_nf_netlink_socket(rcvbuf_bytes: i32, timeout: libc::timeval) -> io::Result<OwnedFd> {
    // SAFETY: Netlink socket creation takes only integer arguments and returns a fresh descriptor or -1.
    let fd = unsafe {
        libc::socket(
            AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_NETFILTER,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: The fresh descriptor is nonnegative and has no previous Rust owner.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    // A blocking receiver could prevent shutdown. Buffer sizing is verified before bind.
    // SAFETY: timeout is a live timeval. The descriptor remains owned through the call.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &timeout as *const _ as *const libc::c_void,
            mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let tune = |level, option, value: libc::c_int| {
        // SAFETY: These options read exactly one live c_int on the owned netlink socket.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                option,
                &value as *const _ as *const libc::c_void,
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    };
    // Keep ENOBUFS visible to both queue and destroy-event consumers.
    // SO_RCVBUF is capped by rmem_max. Only use it if the privileged option failed.
    tune(libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, rcvbuf_bytes)
        .or_else(|_| tune(libc::SOL_SOCKET, libc::SO_RCVBUF, rcvbuf_bytes))?;
    if receive_grant(fd)?
        != rcvbuf_bytes
            .checked_mul(2)
            .ok_or(io::ErrorKind::InvalidInput)?
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SO_RCVBUF outside approved grant",
        ));
    }

    // SAFETY: A zeroed sockaddr_nl has valid integer fields and clears the reserved padding.
    let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
    addr.nl_family = AF_NETLINK as libc::sa_family_t;
    addr.nl_pid = 0;
    addr.nl_groups = 0;

    // SAFETY: The initialized sockaddr_nl stays live and bind receives its exact size.
    let ret = unsafe {
        libc::bind(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

fn receive_grant(fd: RawFd) -> io::Result<i32> {
    let mut value = 0i32;
    let mut len = mem::size_of_val(&value) as libc::socklen_t;
    // SAFETY: len describes the live writable option value and the socket is borrowed.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw mut value).cast(),
            &mut len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != mem::size_of_val(&value) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(value)
}

fn send_to_kernel(fd: RawFd, data: &[u8]) -> io::Result<()> {
    // SAFETY: Zero is valid for every sockaddr_nl field and addresses kernel port zero.
    let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
    addr.nl_family = AF_NETLINK as libc::sa_family_t;
    addr.nl_pid = 0;
    addr.nl_groups = 0;

    // SAFETY: The initialized kernel address and data slice remain live for their supplied lengths.
    let n = unsafe {
        libc::sendto(
            fd,
            data.as_ptr() as *const libc::c_void,
            data.len(),
            0,
            &addr as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else if n as usize != data.len() {
        Err(io::ErrorKind::WriteZero.into())
    } else {
        Ok(())
    }
}

fn parse_ack(buf: &[u8], seq: u32) -> io::Result<()> {
    let Some((length, _)) = buf.split_first_chunk::<4>() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing netlink length",
        ));
    };
    if !(20..=buf.len()).contains(&(u32::from_ne_bytes(*length) as usize))
        || buf[4..6] != NLMSG_ERROR.to_ne_bytes()
        || buf[8..12] != seq.to_ne_bytes()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected netlink acknowledgement",
        ));
    }
    let code = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
    match code.checked_neg() {
        Some(0) => Ok(()),
        Some(errno) if errno > 0 => Err(io::Error::from_raw_os_error(errno)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid netlink errno",
        )),
    }
}

/// Parsed view into a received `NFQNL_MSG_PACKET` inside the worker's reusable receive buffer.
pub struct NfqPacketView {
    pub packet_id: u32,
    pub ct: Conntrack,
    pub reply: bool,
    pub malformed: bool,
    pub skb_mark: u32,
    pub payload_range: Option<(usize, usize)>,
    pub original_len: Option<u32>,
}

impl NfqPacketView {
    fn complete_payload(&self, buf: &[u8]) -> bool {
        let Some((start, end)) = self.payload_range else {
            return false;
        };
        let Some(pkt) = buf.get(start..end) else {
            return false;
        };
        if self
            .original_len
            .is_some_and(|len| len as usize != pkt.len())
        {
            return false;
        }
        // Do not rely on parse_ip_packet: it intentionally clamps ip_end to
        // the available bytes. This check must precede parsing and mutation.
        match pkt.first().map(|b| b >> 4) {
            Some(4) if pkt.len() >= 20 => {
                let len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
                len >= 20 && len <= pkt.len()
            }
            Some(6) if pkt.len() >= 40 => {
                let len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
                // IPv6 jumbograms cannot fit in NFQA_PAYLOAD either.
                (len != 0 || pkt.len() == 40) && len + 40 <= pkt.len()
            }
            _ => false,
        }
    }
}

// Keep retry policy independently testable without root or netfilter modules.
// At most 40 pauses (2 seconds in production), and never retry other errors.
pub(crate) fn retry_queue_busy<T>(
    mut open: impl FnMut() -> io::Result<T>,
    mut pause: impl FnMut() -> bool,
) -> io::Result<T> {
    for _ in 0..40 {
        match open() {
            Err(err) if err.raw_os_error() == Some(libc::EBUSY) => {
                if !pause() {
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
            }
            result => return result,
        }
    }
    open()
}

fn replacement_range(payload_range: Option<(usize, usize)>, len: usize) -> Option<(usize, usize)> {
    let (start, end) = payload_range?;
    let available = end.checked_sub(start)?;
    if len > available || len > MAX_PACKET_COPY as usize {
        return None;
    }
    Some((start, start + len))
}

fn normalize_bind_error(err: io::Error, queue_num: u16, listing: Option<&str>) -> io::Error {
    // nfqnl_recv_config returns EPERM before processing BIND when an existing
    // instance belongs to another netlink port. Only classify that as busy
    // when the kernel queue listing corroborates an existing listener.
    let owned = listing.is_some_and(|text| {
        text.lines().any(|line| {
            line.split_whitespace()
                .next()
                .and_then(|q| q.parse::<u16>().ok())
                == Some(queue_num)
        })
    });
    if err.raw_os_error() == Some(libc::EPERM) && owned {
        io::Error::from_raw_os_error(libc::EBUSY)
    } else {
        err
    }
}

#[derive(Debug)]
pub enum QueueError {
    Receive(io::Error),
    Verdict(io::Error),
}

/// Native Netlink NFQUEUE socket bound to one queue number, with reusable buffers (zero per-packet heap allocation).
pub struct NfqSocket {
    fd: OwnedFd,
    queue_num: u16,
    seq: u32,
    recv_buf: Box<[u8]>,
    bound: bool,
    pub startup_accepted: u64,
}

impl NfqSocket {
    pub fn open(
        queue_num: u16,
        queue_maxlen: u32,
        copy_range: u32,
        request: i32,
    ) -> io::Result<Self> {
        let fd = open_nf_netlink_socket(
            request,
            libc::timeval {
                tv_sec: 0,
                tv_usec: 250_000,
            },
        )?;
        let mut sock = Self {
            fd,
            queue_num,
            seq: 1,
            recv_buf: vec![0u8; RECEIVE_BUFFER_LEN].into_boxed_slice(),
            bound: false,
            startup_accepted: 0,
        };
        sock.configure(queue_maxlen, copy_range)?;
        Ok(sock)
    }

    pub fn binding(&self) -> io::Result<(u32, i32)> {
        let fd = self.fd.as_raw_fd();
        // SAFETY: sockaddr_nl consists of integer fields and reserved zeroed padding.
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        let mut len = mem::size_of_val(&addr) as libc::socklen_t;
        // SAFETY: addr is writable for exactly len bytes and fd remains owned.
        if unsafe { libc::getsockname(fd, (&raw mut addr).cast(), &mut len) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if len as usize != mem::size_of_val(&addr) || addr.nl_pid == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((addr.nl_pid, receive_grant(fd)?))
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    fn configure(&mut self, queue_maxlen: u32, copy_range: u32) -> io::Result<()> {
        let mut cfg_buf = [0u8; 256];
        let deadline = startup::StartupDeadline::after(std::time::Duration::from_secs(1));

        // 1. Bind queue
        let seq = self.next_seq();
        let mut b = NlMsgBuilder::new(
            &mut cfg_buf,
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG,
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            libc::AF_UNSPEC as u8,
            self.queue_num,
        );
        let cmd = [NFQNL_CFG_CMD_BIND, 0, 0, 0]; // command, _pad, pf(be16=0)
        b.put_attr(NFQA_CFG_CMD, &cmd);
        let msg = b.finish();
        send_to_kernel(self.fd.as_raw_fd(), msg)?;
        if let Err(err) = self.recv_ack(seq, deadline) {
            let listing = if err.raw_os_error() == Some(libc::EPERM) {
                std::fs::read_to_string("/proc/net/netfilter/nfnetlink_queue").ok()
            } else {
                None
            };
            return Err(normalize_bind_error(
                err,
                self.queue_num,
                listing.as_deref(),
            ));
        }
        self.bound = true;

        // 2. Copy mode, maxlen, and conntrack flags (fail closed).
        let seq = self.next_seq();
        let mut b = NlMsgBuilder::new(
            &mut cfg_buf,
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG,
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            libc::AF_UNSPEC as u8,
            self.queue_num,
        );
        let mut params = [0u8; 5];
        params[0..4].copy_from_slice(&copy_range.to_be_bytes());
        params[4] = NFQNL_COPY_PACKET;
        b.put_attr(NFQA_CFG_PARAMS, &params);
        b.put_u32_be(NFQA_CFG_QUEUE_MAXLEN, queue_maxlen);
        // NFQA_CFG_F_FAIL_OPEN stays clear: a full bound queue drops packets.
        // nft queue bypass only applies when no listener is bound.
        let flags = NFQA_CFG_F_CONNTRACK;
        b.put_u32_be(NFQA_CFG_FLAGS, flags);
        b.put_u32_be(NFQA_CFG_MASK, flags);
        let msg = b.finish();
        send_to_kernel(self.fd.as_raw_fd(), msg)?;
        self.recv_ack(seq, deadline)?;

        Ok(())
    }

    /// Receives the next datagram from the NFQUEUE socket and invokes `handler` for each packet message.
    /// Returns `Ok(true)` if data was processed, `Ok(false)` on receive timeout/EINTR.
    pub fn recv_batch<F>(
        &mut self,
        mut handler: F,
        stats: &crate::RuntimeStats,
    ) -> Result<bool, QueueError>
    where
        F: FnMut(&mut [u8], NfqPacketView) -> (bool, Option<u32>, Option<usize>),
    {
        // The last receive outcome remains visible while waiting for the next datagram.
        // SAFETY: recv writes at most recv_buf.len() bytes. MSG_TRUNC lengths are rejected below.
        let n = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                self.recv_buf.as_mut_ptr() as *mut libc::c_void,
                self.recv_buf.len(),
                libc::MSG_TRUNC,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock
                || err.kind() == io::ErrorKind::TimedOut
                || err.kind() == io::ErrorKind::Interrupted
            {
                stats
                    .heartbeat
                    .complete(if err.kind() == io::ErrorKind::Interrupted {
                        Stage::Interrupted
                    } else {
                        Stage::Idle
                    });
                return Ok(false);
            }
            stats.heartbeat.complete(Stage::Error);
            return Err(QueueError::Receive(err));
        }
        let total_len = n as usize;
        if total_len > self.recv_buf.len() {
            stats.heartbeat.complete(Stage::Error);
            return Err(QueueError::Receive(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized NFQUEUE netlink datagram",
            )));
        }
        let mut sent = false;
        let result = self.dispatch(total_len, &mut handler, stats, &mut sent);
        stats.heartbeat.complete(match (&result, sent) {
            (Ok(()), _) => Stage::Receive,
            (Err(_), true) => Stage::Partial,
            (Err(_), false) => Stage::Error,
        });
        result.map(|()| true)
    }

    fn dispatch<F>(
        &mut self,
        total: usize,
        handler: &mut F,
        stats: &crate::RuntimeStats,
        sent: &mut bool,
    ) -> Result<(), QueueError>
    where
        F: FnMut(&mut [u8], NfqPacketView) -> (bool, Option<u32>, Option<usize>),
    {
        let mut offset = 0;
        let mut failure = None;
        while offset < total {
            let base = offset;
            let data = &self.recv_buf[base..total];
            let Some(header) = data.first_chunk::<20>() else {
                stats.unknown_tails.fetch_add(1, Relaxed);
                return Err(QueueError::Receive(io::ErrorKind::InvalidData.into()));
            };
            let len = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) as usize;
            // The last skb payload can end exactly at nlmsg_len. Padding
            // aligns a following message and is not itself payload.
            if len < 20 || (len != data.len() && nlmsg_align(len) > data.len()) {
                stats.unknown_tails.fetch_add(1, Relaxed);
                return Err(QueueError::Receive(io::ErrorKind::InvalidData.into()));
            }
            offset += nlmsg_align(len).min(data.len());
            let kind = u16::from_ne_bytes([header[4], header[5]]);
            let view = if kind == ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET)
                && header[18..20] == self.queue_num.to_be_bytes()
            {
                parse_nfq_packet(&data[20..len], base + 20)
            } else {
                None
            };
            let Some(view) = view else {
                stats.receive_errors.fetch_add(1, Relaxed);
                continue;
            };
            stats.packets_received.fetch_add(1, Relaxed);
            let id = view.packet_id;
            let (verdict, mark, replacement) = if view.malformed {
                stats.malformed_drops.fetch_add(1, Relaxed);
                (NF_DROP, None, None)
            } else if !view.complete_payload(&self.recv_buf) {
                stats.incomplete_copy_drops.fetch_add(1, Relaxed);
                (NF_DROP, None, None)
            } else {
                stats.handler_entries.fetch_add(1, Relaxed);
                let payload = view.payload_range;
                stats.heartbeat.enter(Stage::Callback);
                let (drop_pkt, mark, modified) = handler(&mut self.recv_buf, view);
                let range = modified.and_then(|len| replacement_range(payload, len));
                if drop_pkt || modified.is_some() && range.is_none() {
                    (NF_DROP, mark, None)
                } else {
                    (NF_ACCEPT, mark, range)
                }
            };
            stats.heartbeat.enter(Stage::Send);
            if let Err(e) = self.send_verdict(id, verdict, mark, replacement) {
                stats.verdict_errors.fetch_add(1, Relaxed);
                failure = Some(QueueError::Verdict(e));
            } else {
                *sent = true;
                stats.verdicts_sent.fetch_add(1, Relaxed);
                if verdict == NF_DROP {
                    stats.drops_sent.fetch_add(1, Relaxed);
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }

    fn send_verdict(
        &mut self,
        packet_id: u32,
        verdict: u32,
        new_ct_mark: Option<u32>,
        modified_payload_range: Option<(usize, usize)>,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        // Small stack-allocated Netlink header buffer (eliminates per-worker heap verdict_buf).
        let mut hdr_buf = [0u8; 128];
        let mut b = NlMsgBuilder::new(
            &mut hdr_buf[..],
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT,
            NLM_F_REQUEST,
            seq,
            libc::AF_UNSPEC as u8,
            self.queue_num,
        );
        let mut vhdr = [0u8; 8];
        vhdr[0..4].copy_from_slice(&verdict.to_be_bytes());
        vhdr[4..8].copy_from_slice(&packet_id.to_be_bytes());
        b.put_attr(NFQA_VERDICT_HDR, &vhdr);

        if let Some(mark) = new_ct_mark {
            b.put_nested_ct_mark(mark);
        }

        let Some((s, e)) = modified_payload_range else {
            let msg = b.finish();
            return send_to_kernel(self.fd.as_raw_fd(), msg);
        };

        // Scatter-gather sendmsg: header + NFQA_PAYLOAD nla_hdr + in-place modified payload + align pad.
        let payload = self.recv_buf.get(s..e).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid NFQUEUE payload range")
        })?;
        let attr_total = 4 + payload.len();
        if attr_total > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NFQUEUE replacement exceeds nla_len",
            ));
        }
        let attr_aligned = nla_align(attr_total);
        let pad_len = attr_aligned - attr_total;
        let hdr_len = b.pos;
        let total_nl_len = hdr_len + attr_aligned;

        // Append the 4-byte NLA header for NFQA_PAYLOAD onto hdr_buf.
        hdr_buf[hdr_len..hdr_len + 2].copy_from_slice(&(attr_total as u16).to_ne_bytes());
        hdr_buf[hdr_len + 2..hdr_len + 4].copy_from_slice(&NFQA_PAYLOAD.to_ne_bytes());
        hdr_buf[0..4].copy_from_slice(&(total_nl_len as u32).to_ne_bytes());

        let pad = [0u8; 4];
        let mut iov = [
            libc::iovec {
                iov_base: hdr_buf.as_ptr() as *mut libc::c_void,
                iov_len: hdr_len + 4,
            },
            libc::iovec {
                iov_base: payload.as_ptr() as *mut libc::c_void,
                iov_len: payload.len(),
            },
            libc::iovec {
                iov_base: pad.as_ptr() as *mut libc::c_void,
                iov_len: pad_len,
            },
        ];
        // SAFETY: Zeroed integer port and group fields select the kernel as the netlink destination.
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = AF_NETLINK as libc::sa_family_t;

        // SAFETY: Null pointers and zero counts describe empty iov and control buffers in msghdr.
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = &mut addr as *mut _ as *mut libc::c_void;
        msg.msg_namelen = mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        msg.msg_iov = iov.as_mut_ptr();
        msg.msg_iovlen = if pad_len > 0 { 3 } else { 2 };

        // SAFETY: The address, iovec array, header, payload and padding live until sendmsg returns.
        let n = unsafe { libc::sendmsg(self.fd.as_raw_fd(), &msg, 0) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else if n as usize != total_nl_len {
            Err(io::ErrorKind::WriteZero.into())
        } else {
            Ok(())
        }
    }
}

impl Drop for NfqSocket {
    fn drop(&mut self) {
        if !self.bound {
            return;
        }
        let mut cfg_buf = [0u8; 128];
        let seq = self.next_seq();
        let mut b = NlMsgBuilder::new(
            &mut cfg_buf,
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG,
            NLM_F_REQUEST,
            seq,
            libc::AF_UNSPEC as u8,
            self.queue_num,
        );
        let cmd = [NFQNL_CFG_CMD_UNBIND, 0, 0, 0];
        b.put_attr(NFQA_CFG_CMD, &cmd);
        if let Err(err) = send_to_kernel(self.fd.as_raw_fd(), b.finish()) {
            eprintln!("[uarf-core] cannot unbind queue {}: {err}", self.queue_num);
        }
    }
}

#[cfg(test)]
mod tests;
