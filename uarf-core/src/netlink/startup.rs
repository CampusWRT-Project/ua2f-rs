//! Configuration ACKs can share the receive queue with early packets.
use super::{
    nlmsg_align, parse_ack, parse_nfq_packet, NfqSocket, NlMsgBuilder, NFNL_SUBSYS_QUEUE,
    NFQA_VERDICT_HDR, NFQNL_MSG_PACKET, NFQNL_MSG_VERDICT, NF_ACCEPT, NLMSG_ERROR, NLM_F_REQUEST,
};
use std::io;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub(super) struct StartupDeadline(Instant);

impl StartupDeadline {
    pub(super) fn after(timeout: Duration) -> Self {
        Self(Instant::now() + timeout)
    }
}

impl NfqSocket {
    pub(super) fn recv_ack(&mut self, seq: u32, deadline: StartupDeadline) -> io::Result<()> {
        let mut poll = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let remaining = deadline.0.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // SAFETY: poll has one writable descriptor, owned for the duration of this call.
            let ready = unsafe { libc::poll(&mut poll, 1, remaining.as_millis().max(1) as i32) };
            if ready == 0 {
                continue;
            }
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            // SAFETY: recv is bounded by the live exclusive buffer. Check the full wire length.
            let n = unsafe {
                libc::recv(
                    poll.fd,
                    self.recv_buf.as_mut_ptr().cast(),
                    self.recv_buf.len(),
                    libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if matches!(
                    err.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) {
                    continue;
                }
                return Err(err);
            }
            if n == 0 || n as usize > self.recv_buf.len() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if self.startup_messages(n as usize, seq)? {
                return Ok(());
            }
        }
    }

    fn startup_messages(&mut self, total: usize, seq: u32) -> io::Result<bool> {
        let mut offset = 0;
        let mut matched = false;
        while offset < total {
            let data = &self.recv_buf[offset..total];
            if data.len() < 20 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let len = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]) as usize;
            if !(20..=data.len()).contains(&len) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let kind = u16::from_ne_bytes([data[4], data[5]]);
            if kind == NLMSG_ERROR && data[8..12] == seq.to_ne_bytes() {
                parse_ack(&data[..len], seq)?;
                matched = true;
            } else if kind == ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET) {
                if data[18..20] != self.queue_num.to_be_bytes() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let view =
                    parse_nfq_packet(&data[20..len], 20).ok_or(io::ErrorKind::InvalidData)?;
                if view.malformed {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                self.accept_startup(view.packet_id)?;
            }
            offset += nlmsg_align(len);
        }
        Ok(matched)
    }

    fn accept_startup(&mut self, packet_id: u32) -> io::Result<()> {
        // Omit mark, conntrack and replacement attributes. Leave the original
        // skb intact. Unconnected netlink sockets default to kernel port 0.
        let mut buf = [0; 32];
        let mut builder = NlMsgBuilder::new(
            &mut buf,
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT,
            NLM_F_REQUEST,
            self.next_seq(),
            libc::AF_UNSPEC as u8,
            self.queue_num,
        );
        let mut verdict = [0; 8];
        verdict[..4].copy_from_slice(&NF_ACCEPT.to_be_bytes());
        verdict[4..].copy_from_slice(&packet_id.to_be_bytes());
        builder.put_attr(NFQA_VERDICT_HDR, &verdict);
        let msg = builder.finish();
        // SAFETY: the descriptor and initialized message are live until send returns.
        let sent = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                msg.as_ptr().cast(),
                msg.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent as usize != msg.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.startup_accepted += 1;
        Ok(())
    }
}
