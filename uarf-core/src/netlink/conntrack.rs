//! Conntrack multicast events for session cleanup.
use super::{nlmsg_align, open_nf_netlink_socket, parse_ct_attrs, SOL_NETLINK};
use std::os::fd::{AsRawFd, OwnedFd};
use std::{io, mem};

const NETLINK_ADD_MEMBERSHIP: libc::c_int = 1;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const NFNLGRP_CONNTRACK_DESTROY: libc::c_int = 3;

/// Subscribes to `NFNLGRP_CONNTRACK_DESTROY` multicast events to immediately reclaim session state.
pub struct ConntrackDestroyListener {
    fd: OwnedFd,
    buf: Box<[u8; 4096]>,
}

impl ConntrackDestroyListener {
    pub fn open() -> io::Result<Self> {
        let fd = open_nf_netlink_socket(
            crate::budget::CT_REQUEST,
            libc::timeval {
                tv_sec: 1,
                tv_usec: 0,
            },
        )?;
        let group = NFNLGRP_CONNTRACK_DESTROY;
        // SAFETY: The live group integer has exactly the membership option size passed to the kernel.
        let ret = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                SOL_NETLINK,
                NETLINK_ADD_MEMBERSHIP,
                &group as *const _ as *const libc::c_void,
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            buf: Box::new([0u8; 4096]),
        })
    }

    pub fn grant(&self) -> io::Result<i32> {
        super::receive_grant(self.fd.as_raw_fd())
    }

    pub fn poll_destroyed<F: FnMut(crate::session_key::Conntrack)>(
        &mut self,
        mut on_destroy: F,
    ) -> io::Result<()> {
        // SAFETY: The exclusive listener borrow keeps the buffer writable for its full advertised length.
        let n = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                self.buf.as_mut_ptr() as *mut libc::c_void,
                self.buf.len(),
                libc::MSG_TRUNC,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock
                || err.kind() == io::ErrorKind::TimedOut
                || err.kind() == io::ErrorKind::Interrupted
            {
                return Ok(());
            }
            return Err(err);
        }
        let total_len = n as usize;
        if total_len > self.buf.len() {
            // The tail may contain another destroy event. Never parse partial data.
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut events = smallvec::SmallVec::<[crate::session_key::Conntrack; 4]>::new();
        let mut data = &self.buf[..total_len];
        while !data.is_empty() {
            let header = data
                .first_chunk::<20>()
                .ok_or(io::ErrorKind::InvalidInput)?;
            let len = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) as usize;
            let kind = u16::from_ne_bytes([header[4], header[5]]);
            if kind != ((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE)
                || len < 20
                || nlmsg_align(len) > data.len()
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let ct = parse_ct_attrs(&data[20..len]).ok_or(io::ErrorKind::InvalidInput)?;
            if ct.original.is_some_and(|t| {
                (t.family == 4 && header[16] != libc::AF_INET as u8)
                    || (t.family == 6 && header[16] != libc::AF_INET6 as u8)
            }) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            events.push(ct);
            data = &data[nlmsg_align(len)..];
        }
        for event in events {
            on_destroy(event)
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn truncated_destroy_datagram_is_reported_and_never_parsed() {
        let (fd, peer) = UnixDatagram::pair().unwrap();
        let mut listener = ConntrackDestroyListener {
            fd: fd.into(),
            buf: Box::new([0; 4096]),
        };
        peer.send(&[0; 4097]).unwrap();
        let err = listener
            .poll_destroyed(|_| panic!("partial event"))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

#[cfg(test)]
mod nested {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    fn attr(kind: u16, data: &[u8]) -> Vec<u8> {
        let n = 4 + data.len();
        let mut out = Vec::from((n as u16).to_ne_bytes());
        out.extend(kind.to_ne_bytes());
        out.extend(data);
        out.resize(super::super::nla_align(n), 0);
        out
    }
    #[test]
    fn whole_datagram_is_validated_before_any_destroy() {
        let (socket, peer) = UnixDatagram::pair().unwrap();
        let mut listener = ConntrackDestroyListener {
            fd: socket.into(),
            buf: Box::new([0; 4096]),
        };
        for family in [4, 6] {
            let (k, n, af) = if family == 4 {
                (1, 4, libc::AF_INET)
            } else {
                (3, 16, libc::AF_INET6)
            };
            let ip = [attr(k, &[1; 16][..n]), attr(k + 1, &[2; 16][..n])].concat();
            let proto = [
                attr(1, &[6]),
                attr(2, &123u16.to_be_bytes()),
                attr(3, &80u16.to_be_bytes()),
            ]
            .concat();
            let tuple = [attr(1, &ip), attr(2, &proto)].concat();
            let attrs = [
                attr(1, &tuple),
                attr(12, &7u32.to_be_bytes()),
                attr(18, &2u16.to_be_bytes()),
                attr(20, &attr(1, &123u64.to_be_bytes())),
            ]
            .concat();
            let mut msg = vec![0u8; 20];
            msg[16] = af as u8;
            msg[4..6].copy_from_slice(&0x102u16.to_ne_bytes());
            msg.extend(&attrs);
            let len = msg.len() as u32;
            msg[..4].copy_from_slice(&len.to_ne_bytes());
            let mut bad = msg.clone();
            bad[24..26].copy_from_slice(&2u16.to_ne_bytes());
            for tail in [bad, vec![0, 0, 1]] {
                peer.send(&[msg.clone(), tail].concat()).unwrap();
                assert_eq!(
                    listener
                        .poll_destroyed(|_| panic!("partial commit"))
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            peer.send(&msg).unwrap();
            let mut calls = 0;
            listener
                .poll_destroyed(|ct| {
                    let t = ct.original.unwrap();
                    assert_eq!((t.family, t.proto, t.sport, t.dport), (family, 6, 123, 80));
                    assert_eq!((ct.zone, ct.id, ct.birth), (Some(2), Some(7), Some(123)));
                    calls += 1;
                })
                .unwrap();
            assert_eq!(calls, 1);
            assert!(parse_ct_attrs(&[attrs, attr(12, &8u32.to_be_bytes())].concat()).is_none());
        }
    }
}
