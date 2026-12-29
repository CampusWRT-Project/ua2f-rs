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
            256 * 1024,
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

    pub fn poll_destroyed<F: FnMut(u32)>(&mut self, mut on_destroy: F) -> io::Result<()> {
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
        let mut offset = 0usize;
        while offset + 20 <= total_len {
            let nlmsg_len = u32::from_ne_bytes([
                self.buf[offset],
                self.buf[offset + 1],
                self.buf[offset + 2],
                self.buf[offset + 3],
            ]) as usize;
            if nlmsg_len < 20 || nlmsg_len > total_len - offset {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let nlmsg_type = u16::from_ne_bytes([self.buf[offset + 4], self.buf[offset + 5]]);
            if nlmsg_type == ((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE) {
                let mut ct_id = None;
                let mut ct_mark = 0u32;
                parse_ct_attrs(
                    &self.buf[offset + 20..offset + nlmsg_len],
                    &mut ct_id,
                    &mut ct_mark,
                );
                if let Some(id) = ct_id {
                    on_destroy(id);
                }
            }
            offset += nlmsg_align(nlmsg_len);
        }
        if offset < total_len {
            return Err(io::ErrorKind::InvalidData.into());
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
