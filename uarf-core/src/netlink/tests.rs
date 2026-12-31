use super::*;
use std::cell::Cell;

fn packet_message(len: usize, ipv6: bool, original_len: Option<u32>) -> Vec<u8> {
    let mut pkt = vec![0x5a; len];
    if ipv6 {
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
        pkt[6] = 17;
    } else {
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        pkt[9] = 17;
    }
    let mut msg = vec![0; RECEIVE_BUFFER_LEN];
    let mut b = NlMsgBuilder::new(&mut msg, 0, 0, 1, 0, 10010);
    assert!(b.put_u32_be(NFQA_PACKET_HDR, 123));
    if let Some(cap_len) = original_len {
        assert!(b.put_u32_be(NFQA_CAP_LEN, cap_len));
    }
    assert!(b.put_attr(NFQA_PAYLOAD, &pkt));
    let msg_len = b.finish().len();
    msg.truncate(msg_len);
    msg
}

#[test]
fn full_large_udp_copies_and_maximum_nla_payload_are_complete() {
    for len in [16000, 16001, 16384, 60000, MAX_PACKET_COPY as usize] {
        for ipv6 in [false, true] {
            let msg = packet_message(len, ipv6, Some(len as u32));
            let view = parse_nfq_packet(&msg[20..], 20).unwrap();
            assert!(view.complete_payload(&msg), "len={len}, ipv6={ipv6}");
            let (start, end) = view.payload_range.unwrap();
            assert_eq!(end - start, len);
            assert_eq!(msg[end - 1], 0x5a);
            assert_eq!(
                replacement_range(view.payload_range, len),
                Some((start, end))
            );
        }
    }
}

#[test]
fn cap_len_and_declared_ip_lengths_detect_truncated_copies() {
    for ipv6 in [false, true] {
        let msg = packet_message(16000, ipv6, Some(60000));
        let view = parse_nfq_packet(&msg[20..], 20).unwrap();
        assert_eq!(view.original_len, Some(60000));
        assert!(!view.complete_payload(&msg));

        // Also guard missing CAP_LEN (e.g. older kernels), before the IP
        // parser can clamp the declared length to the copied prefix.
        let mut msg = packet_message(16000, ipv6, None);
        let view = parse_nfq_packet(&msg[20..], 20).unwrap();
        let (start, _) = view.payload_range.unwrap();
        let field = if ipv6 { start + 4 } else { start + 2 };
        msg[field..field + 2].copy_from_slice(&60000u16.to_be_bytes());
        assert!(!view.complete_payload(&msg));

        // Maximum legal IP sizes can exceed the NLA payload ceiling.
        let msg = packet_message(
            MAX_PACKET_COPY as usize,
            ipv6,
            Some(if ipv6 { 65575 } else { 65535 }),
        );
        assert!(!parse_nfq_packet(&msg[20..], 20)
            .unwrap()
            .complete_payload(&msg));
    }
}

#[test]
fn replacement_bounds_allow_shrinking_but_not_expansion_or_nla_overflow() {
    assert_eq!(replacement_range(Some((100, 200)), 50), Some((100, 150)));
    assert_eq!(replacement_range(Some((100, 200)), 101), None);
    assert_eq!(replacement_range(None, 1), None);
    assert_eq!(replacement_range(Some((200, 100)), 1), None);
    assert_eq!(replacement_range(Some((0, 70000)), 65532), None);
    let mut buf = vec![0; 70000];
    let mut b = NlMsgBuilder::new(&mut buf, 0, 0, 1, 0, 0);
    assert!(!b.put_attr(NFQA_PAYLOAD, &vec![0; 65532]));
}

#[test]
fn retry_busy_succeeds_after_handover_and_is_bounded() {
    let calls = Cell::new(0);
    let pauses = Cell::new(0);
    let result = retry_queue_busy(
        || {
            calls.set(calls.get() + 1);
            if calls.get() < 4 {
                Err(io::Error::from_raw_os_error(libc::EBUSY))
            } else {
                Ok(42)
            }
        },
        || {
            pauses.set(pauses.get() + 1);
            true
        },
    )
    .unwrap();
    assert_eq!((result, calls.get(), pauses.get()), (42, 4, 3));
    calls.set(0);
    pauses.set(0);
    let err = retry_queue_busy::<()>(
        || {
            calls.set(calls.get() + 1);
            Err(io::Error::from_raw_os_error(libc::EBUSY))
        },
        || {
            pauses.set(pauses.get() + 1);
            true
        },
    )
    .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EBUSY));
    assert_eq!((calls.get(), pauses.get()), (41, 40));
}

#[test]
fn retry_busy_never_retries_other_errors_and_obeys_shutdown() {
    let err = retry_queue_busy::<()>(
        || Err(io::Error::from_raw_os_error(libc::EPERM)),
        || panic!("must not pause for EPERM"),
    )
    .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EPERM));
    let err = retry_queue_busy::<()>(|| Err(io::Error::from_raw_os_error(libc::EBUSY)), || false)
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Interrupted);
}

#[test]
fn bind_permission_error_is_busy_only_with_kernel_owner_evidence() {
    for listing in [None, Some(""), Some("10011 42 0 2 65531\n")] {
        let err = normalize_bind_error(io::Error::from_raw_os_error(libc::EPERM), 10010, listing);
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
    }
    let err = normalize_bind_error(
        io::Error::from_raw_os_error(libc::EPERM),
        10010,
        Some("10010 42 0 2 65531\n"),
    );
    assert_eq!(err.raw_os_error(), Some(libc::EBUSY));
    let err = normalize_bind_error(
        io::Error::from_raw_os_error(libc::EINVAL),
        10010,
        Some("10010 42 0 2 65531\n"),
    );
    assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
}

#[test]
fn configuration_requires_a_matching_ack() {
    let mut reply = [0; 20];
    reply[0..4].copy_from_slice(&20u32.to_ne_bytes());
    reply[8..12].copy_from_slice(&7u32.to_ne_bytes());
    assert!(parse_ack(&reply, 7).is_err());
    reply[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
    for end in 0..reply.len() {
        assert!(parse_ack(&reply[..end], 7).is_err());
    }
    reply[0..4].copy_from_slice(&19u32.to_ne_bytes());
    assert!(parse_ack(&reply, 7).is_err());
    reply[0..4].copy_from_slice(&20u32.to_ne_bytes());
    assert!(parse_ack(&reply, 6).is_err());
    assert!(parse_ack(&reply, 7).is_ok());
    reply[16..20].copy_from_slice(&(-libc::EBUSY).to_ne_bytes());
    assert_eq!(
        parse_ack(&reply, 7).unwrap_err().raw_os_error(),
        Some(libc::EBUSY)
    );
    reply[16..20].copy_from_slice(&i32::MIN.to_ne_bytes());
    assert_eq!(
        parse_ack(&reply, 7).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn netlink_header_overwrites_previous_contents_and_uses_network_queue_order() {
    let mut buf = [0xff; 32];
    let msg = NlMsgBuilder::new(&mut buf, 0x1234, 1, 42, 2, 0x0102).finish();
    assert_eq!(msg.len(), 20);
    assert_eq!(msg[..4], 20u32.to_ne_bytes());
    assert_eq!(msg[4..6], 0x1234u16.to_ne_bytes());
    assert_eq!(msg[6..8], 1u16.to_ne_bytes());
    assert_eq!(msg[8..12], 42u32.to_ne_bytes());
    assert_eq!(msg[12..], [0, 0, 0, 0, 2, 0, 1, 2]);
}

use std::os::unix::net::UnixDatagram;
use std::time::Duration;

fn startup_pair() -> (NfqSocket, UnixDatagram) {
    let (socket, peer) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    (
        NfqSocket {
            fd: socket.into(),
            queue_num: 10010,
            seq: 8,
            recv_buf: vec![0; RECEIVE_BUFFER_LEN].into_boxed_slice(),
            bound: false,
            startup_accepted: 0,
        },
        peer,
    )
}

fn ack(seq: u32, errno: i32) -> [u8; 20] {
    let mut msg = [0; 20];
    msg[..4].copy_from_slice(&20u32.to_ne_bytes());
    msg[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[16..].copy_from_slice(&(-errno).to_ne_bytes());
    msg
}

#[test]
fn startup_ack_first_and_stale_sequence() {
    for stale in [false, true] {
        let (mut socket, peer) = startup_pair();
        if stale {
            peer.send(&ack(6, libc::EPERM)).unwrap();
        }
        peer.send(&ack(7, 0)).unwrap();
        socket
            .recv_ack(7, startup::StartupDeadline::after(Duration::from_secs(1)))
            .unwrap();
        assert_eq!(socket.startup_accepted, 0);
    }
}

#[test]
fn startup_short_and_long_packets_get_unmodified_accept_before_ack() {
    for len in [40, MAX_PACKET_COPY as usize] {
        let (mut socket, peer) = startup_pair();
        let mut packet = packet_message(len, false, None);
        packet[4..6].copy_from_slice(&((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET).to_ne_bytes());
        peer.send(&packet).unwrap();
        peer.send(&ack(7, 0)).unwrap();
        socket
            .recv_ack(7, startup::StartupDeadline::after(Duration::from_secs(1)))
            .unwrap();
        let mut verdict = [0; 128];
        assert_eq!(peer.recv(&mut verdict).unwrap(), 32);
        assert_eq!(verdict[18..20], 10010u16.to_be_bytes());
        assert_eq!(verdict[22..24], NFQA_VERDICT_HDR.to_ne_bytes());
        assert_eq!(verdict[24..28], NF_ACCEPT.to_be_bytes());
        assert_eq!(verdict[28..32], 123u32.to_be_bytes());
        assert_eq!(socket.startup_accepted, 1);
    }
}

#[test]
fn startup_error_preserves_errno() {
    let (mut socket, peer) = startup_pair();
    peer.send(&ack(7, libc::EBUSY)).unwrap();
    let err = socket
        .recv_ack(7, startup::StartupDeadline::after(Duration::from_secs(1)))
        .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EBUSY));
}

#[test]
fn startup_missing_or_wrong_ack_times_out() {
    for stale in [false, true] {
        let (mut socket, peer) = startup_pair();
        if stale {
            peer.send(&ack(6, 0)).unwrap();
        }
        let err = socket
            .recv_ack(
                7,
                startup::StartupDeadline::after(Duration::from_millis(10)),
            )
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}

#[test]
fn receive_and_verdict_failures_are_distinct() {
    let (mut socket, peer) = startup_pair();
    let stats = crate::RuntimeStats::new();
    peer.send(&[1, 2, 3]).unwrap();
    assert!(matches!(
        socket.recv_batch(|_, _| unreachable!(), &stats),
        Err(QueueError::Receive(_))
    ));
    let mut packet = packet_message(40, false, None);
    packet[4..6].copy_from_slice(&((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET).to_ne_bytes());
    peer.send(&packet).unwrap();
    // A Unix socket cannot deliver a verdict to an AF_NETLINK destination.
    assert!(matches!(
        socket.recv_batch(|_, _| (false, None, None), &stats),
        Err(QueueError::Verdict(_))
    ));
    assert_eq!(crate::counter_value(&stats.verdicts_sent), 0);
}

#[test]
fn kernel_receive_buffer_readback_matches_linux_grant() {
    let socket = open_nf_netlink_socket(
        262144,
        libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        },
    )
    .unwrap();
    let granted = receive_grant(socket.as_raw_fd()).unwrap();
    assert_eq!(granted, 524288);
    println!("SO_RCVBUF requested=262144 granted={granted}");
}

#[test]
fn batch_continues_after_local_failure_and_reconciles() {
    let (mut socket, peer) = startup_pair();
    let stats = crate::RuntimeStats::new();
    let mut batch = Vec::new();
    for (cap, malformed) in [
        (Some(100), false),
        (None, true),
        (None, false),
        (None, false),
    ] {
        let mut packet = packet_message(40, false, cap);
        packet[4..6].copy_from_slice(&((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET).to_ne_bytes());
        if malformed {
            packet.extend_from_slice(&[2, 0, 0, 0]);
            let n = packet.len() as u32;
            packet[..4].copy_from_slice(&n.to_ne_bytes());
        }
        batch.extend(packet);
    }
    peer.send(&batch).unwrap();
    let mut calls = 0;
    assert!(matches!(
        socket.recv_batch(
            |_, _| {
                calls += 1;
                (false, None, None)
            },
            &stats
        ),
        Err(QueueError::Verdict(_))
    ));
    let data = stats.snapshot();
    assert_eq!(calls, 2);
    assert_eq!(data["packets_received"], 4);
    assert_eq!(data["incomplete_copy_drops"], 1);
    assert_eq!(data["malformed_drops"], 1);
    assert_eq!(data["handler_entries"], 2);
    assert_eq!(data["verdict_errors"], 4);
    assert_eq!(data["verdicts_sent"], 0);
    println!("ids=4 incomplete=1 malformed=1 handlers={calls} failed_sends=4");
}

#[test]
fn final_skb_needs_no_padding_but_partial_headers_are_rejected() {
    let (mut socket, _peer) = startup_pair();
    for size in [41, 42, 43] {
        let mut frame = packet_message(size, false, None);
        frame.truncate(frame.len() - (4 - size % 4));
        let n = frame.len();
        frame[..4].copy_from_slice(&(n as u32).to_ne_bytes());
        frame[4..6].copy_from_slice(&((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET).to_ne_bytes());
        socket.recv_buf[..n].copy_from_slice(&frame);
        let stats = crate::RuntimeStats::default();
        let mut hits = 0;
        assert!(matches!(
            socket.dispatch(
                n,
                &mut |_, _| {
                    hits += 1;
                    (false, None, None)
                },
                &stats,
                &mut false
            ),
            Err(QueueError::Verdict(_))
        ));
        assert_eq!(hits, 1);
        assert!(matches!(
            socket.dispatch(n - 1, &mut |_, _| unreachable!(), &stats, &mut false),
            Err(QueueError::Receive(_))
        ));
        assert_eq!(stats.snapshot()["unknown_tails"], 1);
    }
}
