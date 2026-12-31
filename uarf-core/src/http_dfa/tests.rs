use super::*;

fn apply_spans(buf: &mut [u8], spans: &[UaSpan], template: &[u8]) {
    for s in spans {
        fill_ua_replacement(
            &mut buf[s.offset..s.offset + s.len],
            template,
            s.repl_offset,
        );
    }
}

#[test]
fn chunk_extensions_and_trailers_preserve_following_request_at_every_split() {
    let request = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1;foo=bar;quoted=\"abcdef\"\r\nx\r\n0;end=face\r\nX-Trailer: done\r\n\r\nGET /next HTTP/1.1\r\nUser-Agent: SecretUA/1.0\r\n\r\n";
    for split in 0..=request.len() {
        let mut dfa = HttpStreamDfa::new();
        let mut result = Vec::new();
        for part in [&request[..split], &request[split..]] {
            let mut spans = SmallVec::<[UaSpan; 8]>::new();
            dfa.feed(part, &mut spans);
            let mut output = part.to_vec();
            apply_spans(&mut output, &spans, b"");
            result.extend_from_slice(&output);
        }
        assert!(
            result
                .windows(26)
                .any(|w| w == b"User-Agent: FFFFFFFFFFFF\r\n"),
            "split={split}"
        );
    }
}

#[test]
fn pipelined_and_http10_keepalive_requests_are_all_rewritten() {
    let mut dfa = HttpStreamDfa::new();
    let mut request = b"GET /one HTTP/1.0\r\nConnection: keep-alive\r\nUser-Agent: Secret\r\n\r\nPOST /two HTTP/1.1\r\nContent-Length: 0\r\nUser-Agent: AnotherSecret\r\n\r\n".to_vec();
    let mut spans = SmallVec::<[UaSpan; 8]>::new();
    assert_eq!(dfa.feed(&request, &mut spans), FlowVerdict::HttpKeepAlive);
    assert_eq!(spans.len(), 2);
    apply_spans(&mut request, &spans, b"");
    assert!(!request.windows(6).any(|w| w == b"Secret"));
}

#[test]
fn tc01_single_packet_http_keepalive() {
    let mut dfa = HttpStreamDfa::new();
    let mut spans = SmallVec::new();
    let mut pkt =
        b"GET / HTTP/1.1\r\nHost: 10.10.2.2\r\nUser-Agent: Mozilla/5.0 TestAgent\r\n\r\n".to_vec();
    let verdict = dfa.feed(&pkt, &mut spans);
    assert_eq!(verdict, FlowVerdict::HttpKeepAlive);
    assert_eq!(spans.len(), 1);
    apply_spans(&mut pkt, &spans, b"");
    assert!(pkt.windows(21).any(|w| w == b"FFFFFFFFFFFFFFFFFFFFF"));
    assert!(!pkt.windows(7).any(|w| w == b"Mozilla"));
}

#[test]
fn tc02_keepalive_multiple_requests() {
    let mut dfa = HttpStreamDfa::new();
    let mut spans = SmallVec::new();
    for i in 0..10 {
        let mut req = format!(
            "GET /req/{i} HTTP/1.1\r\nHost: 10.10.2.2\r\nUser-Agent: AgentNumber-{i:02}\r\n\r\n"
        )
        .into_bytes();
        let verdict = dfa.feed(&req, &mut spans);
        assert_eq!(verdict, FlowVerdict::HttpKeepAlive);
        assert_eq!(spans.len(), 1);
        apply_spans(&mut req, &spans, b"");
        assert!(String::from_utf8_lossy(&req).contains("User-Agent: FFFFFFFFFFFFFF\r\n"));
    }
}

#[test]
fn tc03_split_user_agent_across_segments() {
    let mut dfa = HttpStreamDfa::new();
    let mut spans = SmallVec::new();
    let p1 = b"GET / HTTP/1.1\r\nHost: 10.10.2.2\r\nUser-Ag".to_vec();
    let mut p2 = b"ent: SecretUA/1.0\r\n\r\n".to_vec();

    assert_eq!(dfa.feed(&p1, &mut spans), FlowVerdict::HttpKeepAlive);
    assert!(spans.is_empty());

    assert_eq!(dfa.feed(&p2, &mut spans), FlowVerdict::HttpKeepAlive);
    assert_eq!(spans.len(), 1);
    apply_spans(&mut p2, &spans, b"");
    assert_eq!(&p2, b"ent: FFFFFFFFFFFF\r\n\r\n");

    // Also verify 1-byte-at-a-time split across the UA value with a custom template.
    let mut dfa2 = HttpStreamDfa::new();
    let raw = b"POST /a HTTP/1.1\r\nContent-Length: 4\r\nuSeR-aGeNt: SecretUA/1.0\r\nConnection: close\r\n\r\nbody";
    let mut out = Vec::new();
    let mut last_verdict = FlowVerdict::NeedMore;
    for &b in raw {
        let mut chunk = [b];
        last_verdict = dfa2.feed(&chunk, &mut spans);
        apply_spans(&mut chunk, &spans, b"Custom");
        out.push(chunk[0]);
    }
    assert_eq!(last_verdict, FlowVerdict::HttpCloseOffload);
    assert_eq!(
        out,
        b"POST /a HTTP/1.1\r\nContent-Length: 4\r\nuSeR-aGeNt: Custom      \r\nConnection: close\r\n\r\nbody"
    );
}

#[test]
fn tc04_non_http_detected_immediately() {
    let mut dfa = HttpStreamDfa::new();
    let mut spans = SmallVec::new();
    let tls_client_hello = [0x16u8, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00];
    assert_eq!(
        dfa.feed(&tls_client_hello, &mut spans),
        FlowVerdict::NotHttp
    );
    assert!(spans.is_empty());
}

#[test]
fn tc05_connection_close_and_http_1_0_offload() {
    let mut dfa = HttpStreamDfa::new();
    let mut spans = SmallVec::new();
    let mut req = b"GET /100m.bin HTTP/1.1\r\nHost: 10.10.2.2\r\nUser-Agent: curl/8.5.0\r\nConnection: close\r\n\r\n".to_vec();
    assert_eq!(dfa.feed(&req, &mut spans), FlowVerdict::HttpCloseOffload);
    assert_eq!(spans.len(), 1);
    apply_spans(&mut req, &spans, b"");
    assert!(String::from_utf8_lossy(&req).contains("User-Agent: FFFFFFFFFF\r\n"));

    let mut dfa10 = HttpStreamDfa::new();
    let req10 = b"GET /old HTTP/1.0\r\nUser-Agent: OldClient\r\n\r\n";
    assert_eq!(dfa10.feed(req10, &mut spans), FlowVerdict::HttpCloseOffload);
}

#[test]
fn tc06_connect_and_upgrade_offload_subsequent_binary_without_corruption() {
    let mut dfa = HttpStreamDfa::new();
    let mut spans = SmallVec::new();
    let mut req =
        b"CONNECT example.com:443 HTTP/1.1\r\nUser-Agent: SecretProxy/1.0\r\n\r\n".to_vec();
    assert_eq!(dfa.feed(&req, &mut spans), FlowVerdict::HttpKeepAlive);
    assert_eq!(spans.len(), 1);
    apply_spans(&mut req, &spans, b"");
    assert!(!req.windows(6).any(|w| w == b"Secret"));

    // Subsequent TLS / binary tunnel payload containing fake header text must NEVER be modified
    // and transitions cleanly to NotHttp for fast-path bypass.
    let tunnel_payload = b"\x16\x03\x01\x00\x20\nUser-Agent: DoNotTouch\r\n";
    assert_eq!(dfa.feed(tunnel_payload, &mut spans), FlowVerdict::NotHttp);
    assert!(spans.is_empty());

    let mut dfa_ws = HttpStreamDfa::new();
    let mut ws_req = b"GET /ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUser-Agent: WsSecret\r\n\r\n".to_vec();
    assert_eq!(dfa_ws.feed(&ws_req, &mut spans), FlowVerdict::HttpKeepAlive);
    assert_eq!(spans.len(), 1);
    apply_spans(&mut ws_req, &spans, b"");
    assert!(!ws_req.windows(8).any(|w| w == b"WsSecret"));
    assert_eq!(
        dfa_ws.feed(b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", &mut spans),
        FlowVerdict::NotHttp
    );
    assert!(spans.is_empty());
}

#[test]
fn tc07_leading_crlf_and_obs_fold_ua_are_rewritten() {
    let mut dfa = HttpStreamDfa::new();
    let mut spans = SmallVec::new();
    let mut req =
        b"\r\nGET / HTTP/1.1\r\nUser-Agent: FirstLine\r\n SecondFolded\r\nHost: a.com\r\n\r\n"
            .to_vec();
    assert!(looks_like_http_start(&req));
    assert_eq!(dfa.feed(&req, &mut spans), FlowVerdict::HttpKeepAlive);
    assert_eq!(spans.len(), 2);
    apply_spans(&mut req, &spans, b"");
    assert!(!req.windows(9).any(|w| w == b"FirstLine"));
    assert!(!req.windows(12).any(|w| w == b"SecondFolded"));
}

#[test]
fn p1_03_ows_before_colon_tab_after_method_and_dup_content_length() {
    let mut dfa1 = HttpStreamDfa::new();
    let mut spans = SmallVec::new();
    let mut req1 = b"GET\t/ HTTP/1.1\r\nHost: a.com\r\nUser-Agent : Leak1/1.0\r\n\r\n".to_vec();
    assert!(looks_like_http_start(&req1));
    assert_eq!(dfa1.feed(&req1, &mut spans), FlowVerdict::HttpKeepAlive);
    assert_eq!(spans.len(), 1);
    apply_spans(&mut req1, &spans, b"");
    assert!(!req1.windows(5).any(|w| w == b"Leak1"));

    let mut dfa2 = HttpStreamDfa::new();
    spans.clear();
    let mut req2 = b"POST /a HTTP/1.1\r\nContent-Length: 5, 5\r\nUser-Agent: Leak2/1.0\r\n\r\nhelloGET /b HTTP/1.1\r\nUser-Agent: Leak3/1.0\r\n\r\n".to_vec();
    dfa2.feed(&req2, &mut spans);
    apply_spans(&mut req2, &spans, b"");
    assert!(!req2.windows(5).any(|w| w == b"Leak2"));
    assert!(!req2.windows(5).any(|w| w == b"Leak3"));
}

#[test]
fn method_trie_matches_scalar_at_every_prefix_byte_and_split() {
    use std::collections::BTreeSet;
    let mut visited = BTreeSet::new();
    for &m in HTTP_METHODS {
        let mut state = 0;
        for i in 0..m.len() {
            if visited.insert(state) {
                for b in 0..=255u8 {
                    let mut prefix = m[..i].to_vec();
                    prefix.push(if b == b'\t' { b' ' } else { b });
                    let expected = HTTP_METHODS.iter().find(|s| s.starts_with(&prefix));
                    let next = METHODS.step(state, b);
                    match expected {
                        Some(&s) if s == prefix => {
                            assert_eq!(next, if s == b"CONNECT " { CONNECT } else { REQUEST })
                        }
                        Some(_) => assert!(next < 70),
                        None => assert_eq!(next, REJECT),
                    }
                    if i > 0 || !matches!(b, b'\r' | b'\n') {
                        assert_eq!(looks_like_http_start(&prefix), expected.is_some());
                    }
                }
            }
            state = METHODS.step(state, m[i]);
        }
        assert_eq!(state, if m == b"CONNECT " { CONNECT } else { REQUEST });
        for leading in 0..=5 {
            for &space in b" \t" {
                let mut req = b"\r\n\r\n\r"[..leading].to_vec();
                req.extend(&m[..m.len() - 1]);
                req.push(space);
                req.extend(b"/ HTTP/1.1\r\nUser-Agent: Test\r\n\r\n");
                for split in 0..=req.len() {
                    assert_eq!(
                        looks_like_http_start(&req[..split]),
                        leading <= 4 || split < 5
                    );
                    let mut dfa = HttpStreamDfa::new();
                    let mut spans = SmallVec::new();
                    let mut result = req.clone();
                    let mut verdict = FlowVerdict::NeedMore;
                    let (left, right) = result.split_at_mut(split);
                    for part in [left, right] {
                        if !part.is_empty() {
                            verdict = dfa.feed(part, &mut spans);
                            apply_spans(part, &spans, b"");
                        }
                    }
                    if leading > 4 {
                        assert_eq!(verdict, FlowVerdict::NotHttp);
                    } else {
                        assert_eq!(verdict, FlowVerdict::HttpKeepAlive);
                        assert!(result.windows(4).any(|w| w == b"FFFF"));
                        assert_eq!(dfa.state == State::Tunneled, m == b"CONNECT ");
                        assert_eq!(
                            dfa.feed(b"!", &mut spans),
                            if m == b"CONNECT " {
                                FlowVerdict::NotHttp
                            } else {
                                FlowVerdict::HttpKeepAlive
                            }
                        );
                        assert_eq!(dfa.feed(b"!", &mut spans), FlowVerdict::NotHttp);
                    }
                }
            }
        }
    }
    assert_eq!(visited.len(), 70);
}
