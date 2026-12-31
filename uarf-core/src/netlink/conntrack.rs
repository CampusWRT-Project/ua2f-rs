//! Conntrack multicast events for session cleanup.
#[cfg(test)]
use super::attrs::parse_ct_attrs;
use super::{attrs::parse_event, nlmsg_align, open_nf_netlink_socket, SOL_NETLINK};
use crate::{RuntimeStats, SessionTable, SHUTDOWN};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{atomic::Ordering::Relaxed, Mutex};
use std::{
    io, mem, thread,
    time::{Duration, Instant},
};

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
    fn open() -> io::Result<(Self, i32)> {
        let fd = open_nf_netlink_socket(
            crate::budget::CT_REQUEST,
            libc::timeval {
                tv_sec: 0,
                tv_usec: 250_000,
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
        // Membership is an output of bind + ADD_MEMBERSHIP, not an assumption.
        // SAFETY: All-zero sockaddr_nl is a valid output buffer.
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        let mut size = mem::size_of_val(&addr) as libc::socklen_t;
        // SAFETY: Both output pointers remain valid through getsockname.
        if unsafe { libc::getsockname(fd.as_raw_fd(), (&raw mut addr).cast(), &mut size) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if size as usize != mem::size_of_val(&addr) || addr.nl_groups != 1 << (group - 1) {
            return Err(io::Error::other("CT subscription readback mismatch"));
        }
        let grant = super::receive_grant(fd.as_raw_fd())?;
        let listener = Self {
            fd,
            buf: Box::new([0u8; 4096]),
        };
        Ok((listener, grant))
    }

    fn qualified(source: &mut impl ListenerIo) -> io::Result<(Self, i32)> {
        let (socket, grant) = source.open()?;
        if grant != 2 * crate::budget::CT_REQUEST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unqualified CT grant",
            ));
        }
        Ok((socket, grant))
    }

    pub fn poll_destroyed<F: FnMut(crate::session_key::Conntrack, Option<u8>)>(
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
        if total_len == 0 || total_len > self.buf.len() {
            // The tail may contain another destroy event. Never parse partial data.
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut events =
            smallvec::SmallVec::<[(crate::session_key::Conntrack, Option<u8>); 4]>::new();
        let mut data = &self.buf[..total_len];
        while !data.is_empty() {
            if data.get(4..6) == Some(&4u16.to_ne_bytes()) {
                // NLMSG_OVERRUN, including after a valid prefix.
                return Err(io::Error::from_raw_os_error(libc::ENOBUFS));
            }
            let header = data
                .first_chunk::<20>()
                .ok_or(io::ErrorKind::InvalidInput)?;
            let len = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) as usize;
            let kind = u16::from_ne_bytes([header[4], header[5]]);
            if kind != ((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE)
                || len < 20
                || len > data.len()
                || nlmsg_align(len) > data.len()
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let (ct, protocol) = parse_event(&data[20..len]).ok_or(io::ErrorKind::InvalidInput)?;
            if ct.original.is_some_and(|t| {
                (t.family == 4 && header[16] != libc::AF_INET as u8)
                    || (t.family == 6 && header[16] != libc::AF_INET6 as u8)
            }) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            events.push((ct, protocol));
            data = &data[nlmsg_align(len)..];
        }
        for (ct, protocol) in events {
            on_destroy(ct, protocol)
        }
        Ok(())
    }
}

// Keep kernel I/O and the scheduling clock separate from receipt timestamps.
trait ListenerIo {
    fn open(&mut self) -> io::Result<(ConntrackDestroyListener, i32)>;
    fn elapsed(&self, start: Instant) -> Duration;
    fn sleep(&mut self, duration: Duration);
    fn stopping(&self) -> bool;
}

struct Kernel;
impl ListenerIo for Kernel {
    fn open(&mut self) -> io::Result<(ConntrackDestroyListener, i32)> {
        ConntrackDestroyListener::open()
    }
    fn elapsed(&self, start: Instant) -> Duration {
        start.elapsed()
    }
    fn sleep(&mut self, duration: Duration) {
        thread::sleep(duration);
    }
    fn stopping(&self) -> bool {
        SHUTDOWN.load(Relaxed)
    }
}

#[derive(Default, Clone, Copy)]
pub struct Retirements {
    unrelated: u64,
    missing_identity: u64,
    missing_birth: u64,
    missed: u64,
    removed: u64,
}
impl Retirements {
    fn record(
        &mut self,
        ct: crate::session_key::Conntrack,
        protocol: Option<u8>,
        sessions: &SessionTable,
    ) {
        let count = if protocol.is_some_and(|n| n != 6) {
            &mut self.unrelated
        } else if let Some(id) = ct.destroy_identity() {
            if id.birth.is_none_or(|v| v == 0) {
                &mut self.missing_birth
            } else if sessions.destroy(id) {
                &mut self.removed
            } else {
                &mut self.missed
            }
        } else {
            &mut self.missing_identity
        };
        *count += 1;
    }
    fn add(&mut self, other: Self) {
        self.unrelated += other.unrelated;
        self.missing_identity += other.missing_identity;
        self.missing_birth += other.missing_birth;
        self.missed += other.missed;
        self.removed += other.removed;
    }
    pub fn export(&self, out: &mut serde_json::Value) {
        out["ct_unrelated"] = self.unrelated.into();
        out["ct_missing_identity"] = self.missing_identity.into();
        out["ct_missing_birth"] = self.missing_birth.into();
        out["ct_tcp_miss"] = self.missed.into();
        out["ct_destroyed"] = self.removed.into();
        out["ct_unmatched"] =
            (self.unrelated + self.missing_identity + self.missing_birth + self.missed).into();
    }
}

// One snapshot keeps the disjoint totals and the current subscription coherent.
#[derive(Default, Clone, Copy)]
pub struct Subscription {
    pub grant: Option<i32>,
    pub last_recovery_ms: Option<u64>,
    pub generation: u64,
    pub window: Retirements,
    pub total: Retirements,
}
#[derive(Default)]
pub struct Monitor(Mutex<Subscription>);
impl Monitor {
    pub fn snapshot(&self) -> Subscription {
        *self.0.lock().unwrap_or_else(|p| p.into_inner())
    }
    fn connected(&self, grant: i32, recovery: Option<u64>) {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        state.last_recovery_ms = recovery;
        state.generation += 1;
        state.window = Retirements::default();
        state.grant = Some(grant);
    }
    pub fn start(&self, stats: &RuntimeStats) -> io::Result<Option<ConntrackDestroyListener>> {
        self.start_with(stats, &mut Kernel)
    }
    fn start_with(
        &self,
        stats: &RuntimeStats,
        source: &mut impl ListenerIo,
    ) -> io::Result<Option<ConntrackDestroyListener>> {
        match ConntrackDestroyListener::qualified(source) {
            Ok((listener, grant)) => {
                self.connected(grant, None);
                Ok(Some(listener))
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidData => Err(e),
            Err(e) => {
                stats.ct_unavailable.fetch_add(1, Relaxed);
                eprintln!("[uarf-core] CT subscription unavailable: {e}");
                Ok(None)
            }
        }
    }

    pub fn listen(
        &self,
        socket: Option<ConntrackDestroyListener>,
        sessions: &SessionTable,
        stats: &RuntimeStats,
        clock: impl Fn() -> io::Result<u64>,
    ) -> io::Result<()> {
        self.run(socket, sessions, stats, clock, &mut Kernel)
    }

    fn run(
        &self,
        mut socket: Option<ConntrackDestroyListener>,
        sessions: &SessionTable,
        stats: &RuntimeStats,
        clock: impl Fn() -> io::Result<u64>,
        source: &mut impl ListenerIo,
    ) -> io::Result<()> {
        let start = Instant::now();
        let mut last_sweep = Duration::ZERO;
        let mut log = crate::RateLimit::default();
        let mut loss = false;
        let mut delay = 1;
        let mut retry = Duration::from_secs(delay);
        while !source.stopping() {
            let now = source.elapsed(start);
            if now.saturating_sub(last_sweep) >= Duration::from_secs(if loss { 5 } else { 30 }) {
                sessions.sweep_expired(start + now);
                last_sweep = source.elapsed(start);
                loss = false;
            }
            if let Some(listener) = socket.as_mut() {
                let mut batch = Retirements::default();
                match listener.poll_destroyed(|ct, proto| batch.record(ct, proto, sessions)) {
                    Ok(()) => {
                        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
                        state.total.add(batch);
                        state.window.add(batch);
                        continue;
                    }
                    Err(e) => {
                        if log.allow() {
                            eprintln!("[uarf-core] CT event error: {e}");
                        }
                        if stats.record_destroy_error(&e) {
                            loss = true;
                            continue;
                        }
                        drop(socket.take());
                        self.0.lock().unwrap_or_else(|p| p.into_inner()).grant = None;
                        stats.ct_unavailable.fetch_add(1, Relaxed);
                        delay = 1;
                        retry = source.elapsed(start) + Duration::from_secs(delay);
                    }
                }
            }
            let remaining = retry.saturating_sub(source.elapsed(start));
            if !remaining.is_zero() {
                source.sleep(remaining.min(Duration::from_millis(100)));
                continue;
            }
            match ConntrackDestroyListener::qualified(source) {
                Ok((listener, grant)) => {
                    self.connected(grant, Some(clock()?));
                    socket = Some(listener);
                }
                Err(e) if e.kind() == io::ErrorKind::InvalidData => return Err(e),
                Err(e) => {
                    if log.allow() {
                        eprintln!("[uarf-core] CT retry failed: {e}");
                    }
                    stats.ct_unavailable.fetch_add(1, Relaxed);
                    delay = (delay * 2).min(30);
                    retry = source.elapsed(start) + Duration::from_secs(delay);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    const GRANT: i32 = 2 * crate::budget::CT_REQUEST;
    struct Script {
        elapsed: Duration,
        cancel: Duration,
        attempts: Vec<Duration>,
        grants: &'static [(u64, i32)],
    }

    impl Script {
        fn new(cancel_ms: u64, grants: &'static [(u64, i32)]) -> Self {
            Self {
                elapsed: Duration::ZERO,
                cancel: Duration::from_millis(cancel_ms),
                attempts: vec![],
                grants,
            }
        }
    }

    impl ListenerIo for Script {
        fn open(&mut self) -> io::Result<(ConntrackDestroyListener, i32)> {
            self.attempts.push(self.elapsed);
            let Some(&(at, grant)) = self.grants.first() else {
                return Err(io::ErrorKind::ConnectionRefused.into());
            };
            if self.elapsed != Duration::from_secs(at) {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            self.grants = &self.grants[1..];
            // Finish the script after the final open, before its first poll.
            if self.grants.is_empty() {
                self.cancel = self.elapsed;
            }
            // recv on this descriptor fails with ENOTSOCK. Exercise the
            // production receive-error path on the first poll after open.
            let listener = ConntrackDestroyListener {
                fd: std::fs::File::open("/dev/null")?.into(),
                buf: Box::new([0; 4096]),
            };
            Ok((listener, grant))
        }
        fn elapsed(&self, _start: Instant) -> Duration {
            self.elapsed
        }
        fn sleep(&mut self, duration: Duration) {
            assert!(!duration.is_zero() && duration <= Duration::from_millis(100));
            self.elapsed += duration;
        }
        fn stopping(&self) -> bool {
            self.elapsed >= self.cancel
        }
    }

    #[test]
    fn listener_reopens_with_capped_backoff_and_resets_after_recovery() {
        let monitor = Monitor::default();
        let stats = RuntimeStats::new();
        let mut source = Script::new(93_000, &[(0, GRANT), (91, GRANT), (92, GRANT)]);
        let socket = monitor.start_with(&stats, &mut source).unwrap();
        assert_eq!(monitor.snapshot().grant, Some(GRANT));
        monitor
            .run(
                socket,
                &SessionTable::new(),
                &stats,
                || Ok(1234),
                &mut source,
            )
            .unwrap();
        assert_eq!(
            source.attempts,
            [0, 1, 3, 7, 15, 31, 61, 91, 92].map(Duration::from_secs)
        );
        let state = monitor.snapshot();
        assert_eq!(
            (state.grant, state.generation, state.last_recovery_ms),
            (Some(GRANT), 3, Some(1234))
        );
        assert_eq!(stats.ct_receive_errors.load(Relaxed), 2);
        assert_eq!(stats.ct_unavailable.load(Relaxed), 8);
    }

    #[test]
    fn cancellation_interrupts_thirty_second_backoff_without_another_open() {
        let monitor = Monitor::default();
        let stats = RuntimeStats::new();
        let mut source = Script::new(31_025, &[]);
        let socket = monitor.start_with(&stats, &mut source).unwrap();
        assert!(socket.is_none());
        monitor
            .run(
                socket,
                &SessionTable::new(),
                &stats,
                || panic!(),
                &mut source,
            )
            .unwrap();
        assert_eq!(
            source.attempts,
            [0, 1, 3, 7, 15, 31].map(Duration::from_secs)
        );
        assert!(source.elapsed >= source.cancel);
        assert!(source.elapsed - source.cancel <= Duration::from_millis(100));
        assert_eq!(monitor.snapshot().grant, None);
    }

    #[test]
    fn short_grant_is_fatal_at_start_and_after_listener_loss() {
        let monitor = Monitor::default();
        let stats = RuntimeStats::new();
        let mut source = Script::new(5000, &[(0, GRANT - 1), (0, GRANT), (1, GRANT - 1)]);
        assert_eq!(
            monitor
                .start_with(&stats, &mut source)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(monitor.snapshot().generation, 0);
        let socket = monitor.start_with(&stats, &mut source).unwrap();
        let err = monitor
            .run(
                socket,
                &SessionTable::new(),
                &stats,
                || panic!(),
                &mut source,
            )
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(source.attempts, [0, 0, 1].map(Duration::from_secs));
        let state = monitor.snapshot();
        assert_eq!(
            (state.grant, state.generation, state.last_recovery_ms),
            (None, 1, None)
        );
        assert_eq!(stats.ct_unavailable.load(Relaxed), 1);
    }

    #[test]
    fn disconnected_listener_keeps_sweeping_expired_sessions() {
        use crate::session_key::{Conntrack, Tuple};
        let sessions = SessionTable::new();
        let id = Conntrack::default().identity(Tuple {
            family: 4,
            proto: 6,
            src: [1; 16],
            dst: [2; 16],
            sport: 123,
            dport: 80,
        });
        sessions.with_session(id, 0, crate::cache::Start::Syn, || true, |_| Some(()));
        assert_eq!(sessions.len(), 1);
        let monitor = Monitor::default();
        let stats = RuntimeStats::new();
        // Run past the real one-hour cache TTL using only virtual sleep.
        let mut source = Script::new(3_600_100, &[]);
        monitor
            .run(None, &sessions, &stats, || panic!(), &mut source)
            .unwrap();
        assert_eq!(sessions.len(), 0);
        assert_eq!(monitor.snapshot().generation, 0);
        assert_eq!(source.attempts.last(), Some(&Duration::from_secs(3571)));
    }

    #[test]
    fn truncated_destroy_datagram_is_reported_and_never_parsed() {
        let (fd, peer) = UnixDatagram::pair().unwrap();
        let mut listener = ConntrackDestroyListener {
            fd: fd.into(),
            buf: Box::new([0; 4096]),
        };
        peer.send(&[0; 4097]).unwrap();
        let err = listener
            .poll_destroyed(|_, _| panic!("partial event"))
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
            let mut overrun = vec![0; 16];
            overrun[4..6].copy_from_slice(&4u16.to_ne_bytes());
            peer.send(&[msg.clone(), overrun].concat()).unwrap();
            assert_eq!(
                listener
                    .poll_destroyed(|_, _| panic!("partial commit"))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENOBUFS)
            );
            let mut bad = msg.clone();
            bad[24..26].copy_from_slice(&2u16.to_ne_bytes());
            for tail in [bad, vec![0, 0, 1]] {
                peer.send(&[msg.clone(), tail].concat()).unwrap();
                assert_eq!(
                    listener
                        .poll_destroyed(|_, _| panic!("partial commit"))
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            peer.send(&msg).unwrap();
            let mut calls = 0;
            listener
                .poll_destroyed(|ct, _| {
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

    #[test]
    fn retirement_buckets_are_disjoint_and_subscription_scoped() {
        use crate::session_key::{Conntrack, Tuple};
        let s = SessionTable::new();
        let mut ct = Conntrack {
            original: Some(Tuple {
                family: 4,
                proto: 6,
                src: [1; 16],
                dst: [2; 16],
                sport: 123,
                dport: 80,
            }),
            id: Some(123),
            birth: Some(4),
            ..Default::default()
        };
        let id = ct.destroy_identity().unwrap();
        s.with_session(id, 0, crate::cache::Start::Syn, || true, |_| Some(()));
        let mut counts = Retirements::default();
        counts.record(Conntrack::default(), Some(1), &s);
        for _ in 0..900 {
            counts.record(ct, Some(17), &s);
        }
        assert_eq!(s.len(), 1);
        counts.record(Conntrack::default(), None, &s);
        counts.record(Conntrack { id: None, ..ct }, Some(6), &s);
        for birth in [None, Some(0), Some(3)] {
            counts.record(Conntrack { birth, ..ct }, Some(6), &s);
        }
        ct.zone = Some(1);
        counts.record(ct, Some(6), &s);
        assert_eq!(s.len(), 1);
        ct.zone = None;
        counts.record(ct, Some(6), &s);
        counts.record(ct, Some(6), &s);
        assert_eq!(s.len(), 0);
        assert_eq!(
            (
                counts.unrelated,
                counts.missing_identity,
                counts.missing_birth,
                counts.missed,
                counts.removed
            ),
            (901, 2, 2, 3, 1)
        );
        let monitor = Monitor::default();
        monitor.connected(524288, None);
        {
            let mut state = monitor.0.lock().unwrap();
            state.total.add(counts);
            state.window.add(counts);
        }
        monitor.connected(524288, Some(110));
        let state = monitor.snapshot();
        assert_eq!(state.window.removed, 0);
        assert_eq!(state.total.removed, 1);
        assert_eq!(state.last_recovery_ms, Some(110));
        assert!(size_of::<Monitor>() + size_of::<Subscription>() <= 256);
    }
}
