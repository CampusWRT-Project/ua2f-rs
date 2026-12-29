//! Isolated-namespace wire inspector, HTTP/TCP/UDP server, and client probe
//! for full-feature physical router acceptance testing. Zero external crates.
//!
//! Build:
//!   rustc --edition 2021 --target aarch64-unknown-linux-musl \
//!     -C linker=<path-to-rust-lld> -O scripts/router_bench/wire_inspector.rs \
//!     -o /tmp/wire_inspector

use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::io::{Read, Write};
mod capture;
use capture::{capture_loop, capture_socket};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd};
use std::thread;
use std::time::Duration;

const AF_PACKET: i32 = 17;
const SOCK_RAW: i32 = 3;
const ETH_P_ALL_BE: i32 = 0x0300; // htons(0x0003) on little-endian
const PACKET_OUTGOING: u8 = 4;

const SOL_SOCKET: i32 = 1;
const SO_BINDTODEVICE: i32 = 25;
const IPPROTO_IP: i32 = 0;
const IP_TTL: i32 = 2;
const IP_MULTICAST_TTL: i32 = 33;
const IPPROTO_IPV6: i32 = 41;
const IPV6_UNICAST_HOPS: i32 = 16;
const IPV6_MULTICAST_HOPS: i32 = 18;

#[repr(C)]
struct SockAddrLl {
    sll_family: u16,
    sll_protocol: u16,
    sll_ifindex: i32,
    sll_hatype: u16,
    sll_pkttype: u8,
    sll_halen: u8,
    sll_addr: [u8; 8],
}

// SAFETY: Linux socket functions use C int, u32 socklen_t and a repr(C) sockaddr_ll.
unsafe extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const SockAddrLl, addrlen: u32) -> i32;
    fn recvfrom(
        fd: i32,
        buf: *mut u8,
        len: usize,
        flags: i32,
        src_addr: *mut SockAddrLl,
        addrlen: *mut u32,
    ) -> isize;
    fn setsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *const std::ffi::c_void,
        optlen: u32,
    ) -> i32;
    fn if_nametoindex(ifname: *const std::ffi::c_char) -> u32;
}

fn set_sockopt_i32(fd: i32, level: i32, optname: i32, val: i32) -> io::Result<()> {
    // SAFETY: The option is an i32 and optlen matches the live value passed by address.
    let rc = unsafe {
        setsockopt(
            fd,
            level,
            optname,
            &val as *const i32 as *const std::ffi::c_void,
            std::mem::size_of::<i32>() as u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn bind_to_device(fd: i32, iface: &str) -> io::Result<()> {
    let mut bytes = iface.as_bytes().to_vec();
    bytes.push(0);
    // SAFETY: The interface buffer includes a terminating NUL and lives through setsockopt.
    let rc = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_BINDTODEVICE,
            bytes.as_ptr() as *const std::ffi::c_void,
            bytes.len() as u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn read_more(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> bool {
    let mut tmp = [0u8; 4096];
    match stream.read(&mut tmp) {
        Ok(n) if n > 0 => {
            buffer.extend_from_slice(&tmp[..n]);
            true
        }
        _ => false,
    }
}

mod http_body;
use http_body::{body_end, Body};

fn looks_http(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    METHODS.iter().any(|m| buf.starts_with(m))
}

fn serve_tcp(mut stream: TcpStream) {
    let timeout = Some(Duration::from_secs(10));
    if stream
        .set_read_timeout(timeout)
        .and_then(|()| stream.set_write_timeout(timeout))
        .is_err()
    {
        return;
    }
    let mut buffer = Vec::new();
    if !read_more(&mut stream, &mut buffer) {
        return;
    }
    if !looks_http(&buffer) {
        // Non-HTTP echo loop (for SSH/22, non-HTTP binary classification, TUN echo, etc.)
        loop {
            if stream.write_all(&buffer).is_err() {
                return;
            }
            buffer.clear();
            if !read_more(&mut stream, &mut buffer) {
                return;
            }
        }
    }
    loop {
        let end = loop {
            if let Some(p) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
            if buffer.len() > 65536 || !read_more(&mut stream, &mut buffer) {
                return;
            }
        };
        let headers = String::from_utf8_lossy(&buffer[..end]);
        let mut ua = String::new();
        let mut close = headers.lines().next().unwrap_or("").ends_with("HTTP/1.0");
        let mut body = Body::Fixed(0);
        for header in headers.lines().skip(1) {
            if let Some((name, value)) = header.split_once(':') {
                let value = value.trim();
                match name.to_ascii_lowercase().as_str() {
                    "user-agent" => ua = value.to_string(),
                    "content-length" if !matches!(body, Body::Chunked) => {
                        let Ok(length) = value.parse() else { return };
                        body = Body::Fixed(length);
                    }
                    "transfer-encoding" if value.eq_ignore_ascii_case("chunked") => {
                        body = Body::Chunked
                    }
                    "transfer-encoding" => return,
                    "connection" => close = value.eq_ignore_ascii_case("close"),
                    _ => {}
                }
            }
        }
        let req_end = loop {
            if let Some(p) = body_end(&buffer, end, body) {
                break p;
            }
            if buffer.len() > 65536 || !read_more(&mut stream, &mut buffer) {
                return;
            }
        };
        let body = format!("UA={ua}");
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n{body}",
            body.len(),
            if close { "close" } else { "keep-alive" }
        );
        if stream.write_all(response.as_bytes()).is_err() || close {
            return;
        }
        buffer.drain(..req_end);
    }
}

fn spawn_tcp_port(port: u16) -> io::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port))?;
    let mut listeners = vec![listener];
    // A separate IPv6 wildcard listener is optional on IPv4-only namespaces.
    match TcpListener::bind(("::", port)) {
        Ok(listener) => listeners.push(listener),
        Err(err) => eprintln!("IPv6 TCP listener unavailable on {port}: {err}"),
    }
    for listener in listeners {
        thread::Builder::new().spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => {
                        thread::spawn(move || serve_tcp(stream));
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        eprintln!("TCP accept failed: {e}");
                        break;
                    }
                }
            }
        })?;
    }
    Ok(())
}

fn spawn_udp_port(
    port: u16,
    mcast_v4: Option<Ipv4Addr>,
    mcast_v6: Option<(Ipv6Addr, u32)>,
) -> io::Result<()> {
    let u4 = UdpSocket::bind(("0.0.0.0", port))?;
    if let Some(m) = mcast_v4 {
        u4.join_multicast_v4(&m, &Ipv4Addr::UNSPECIFIED)?;
    }
    let mut sockets = vec![u4];
    match UdpSocket::bind(("::", port)) {
        Ok(u6) => {
            if let Some((m, idx)) = mcast_v6 {
                u6.join_multicast_v6(&m, idx)?;
            }
            sockets.push(u6);
        }
        Err(err) if mcast_v6.is_some() => return Err(err),
        Err(err) => eprintln!("IPv6 UDP listener unavailable on {port}: {err}"),
    }
    for socket in sockets {
        thread::Builder::new().spawn(move || {
            let mut buf = vec![0u8; 65536];
            loop {
                match socket.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        if let Err(e) = socket.send_to(&buf[..n], peer) {
                            eprintln!("UDP echo failed: {e}");
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        eprintln!("UDP receive failed: {e}");
                        break;
                    }
                }
            }
        })?;
    }
    Ok(())
}

fn parse_flags(args: &[String]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        if args[i].starts_with("--") {
            let key = args[i].clone();
            let val = if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                i += 1;
                args[i].clone()
            } else {
                "1".to_string()
            };
            map.insert(key, val);
        }
        i += 1;
    }
    map
}

fn read_http_response(stream: &mut TcpStream, pending: &mut Vec<u8>) -> io::Result<String> {
    let mut tmp = [0u8; 8192];
    let hdr_end = loop {
        if let Some(p) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if pending.len() >= 65536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP headers too long",
            ));
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "eof before http headers",
            ));
        }
        pending.extend_from_slice(&tmp[..n]);
    };
    let hdrs = String::from_utf8_lossy(&pending[..hdr_end]);
    let cl: usize = hdrs
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())?
        })
        .filter(|&length| length <= 65536)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid echo content-length"))?;
    while pending.len() < hdr_end + cl {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "eof before http body",
            ));
        }
        pending.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&pending[hdr_end..hdr_end + cl]).to_string();
    pending.drain(..hdr_end + cl);
    Ok(body)
}

fn build_http_req(ua: &str, ver: &str, method: &str, conn: &str) -> Vec<u8> {
    format!(
        "{method} /echo HTTP/{ver}\r\nHost: suite.test\r\nUser-Agent: {ua}\r\nConnection: {conn}\r\n\r\n"
    )
    .into_bytes()
}

fn connect_with_ttl(
    dst: SocketAddr,
    timeout_ms: u64,
    ttl: Option<i32>,
) -> std::io::Result<TcpStream> {
    // Use standard connect; set TTL right after if needed, or via raw socket when SYN TTL matters.
    if let Some(t) = ttl {
        // Create socket before connect so SYN itself carries the requested TTL/Hop Limit!
        let (domain, level, opt) = match dst {
            SocketAddr::V4(_) => (2, IPPROTO_IP, IP_TTL), // AF_INET
            SocketAddr::V6(_) => (10, IPPROTO_IPV6, IPV6_UNICAST_HOPS), // AF_INET6
        };
        // SAFETY: The requested family and stream type are scalar arguments to Linux socket.
        let fd = unsafe { socket(domain, 1, 0) }; // SOCK_STREAM
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: The fresh stream socket has a valid fd. TcpStream owns it on every return path.
        let s = unsafe { TcpStream::from_raw_fd(fd) };
        set_sockopt_i32(fd, level, opt, t)?;
        s.set_write_timeout(Some(Duration::from_millis(timeout_ms)))?;
        // SAFETY: The Linux connect declaration uses a C int fd and 32-bit socklen_t.
        unsafe extern "C" {
            fn connect(fd: i32, addr: *const std::ffi::c_void, len: u32) -> i32;
        }
        let rc = match dst {
            SocketAddr::V4(v4) => {
                #[repr(C)]
                struct SockAddrIn {
                    sin_family: u16,
                    sin_port: u16,
                    sin_addr: [u8; 4],
                    sin_zero: [u8; 8],
                }
                let sa = SockAddrIn {
                    sin_family: 2,
                    sin_port: v4.port().to_be(),
                    sin_addr: v4.ip().octets(),
                    sin_zero: [0; 8],
                };
                // SAFETY: The live repr(C) IPv4 sockaddr has a network-order port and the stated size.
                unsafe {
                    connect(
                        fd,
                        &sa as *const SockAddrIn as *const std::ffi::c_void,
                        std::mem::size_of::<SockAddrIn>() as u32,
                    )
                }
            }
            SocketAddr::V6(v6) => {
                #[repr(C)]
                struct SockAddrIn6 {
                    sin6_family: u16,
                    sin6_port: u16,
                    sin6_flowinfo: u32,
                    sin6_addr: [u8; 16],
                    sin6_scope_id: u32,
                }
                let sa = SockAddrIn6 {
                    sin6_family: 10,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: v6.ip().octets(),
                    sin6_scope_id: v6.scope_id(),
                };
                // SAFETY: The live repr(C) IPv6 sockaddr includes its scope ID and matches the supplied length.
                unsafe {
                    connect(
                        fd,
                        &sa as *const SockAddrIn6 as *const std::ffi::c_void,
                        std::mem::size_of::<SockAddrIn6>() as u32,
                    )
                }
            }
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        s.set_nodelay(true)?;
        s.set_read_timeout(Some(Duration::from_millis(timeout_ms)))?;
        return Ok(s);
    }
    let s = TcpStream::connect_timeout(&dst, Duration::from_millis(timeout_ms))?;
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(Duration::from_millis(timeout_ms)))?;
    s.set_write_timeout(Some(Duration::from_millis(timeout_ms)))?;
    Ok(s)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    let cmd = args
        .get(1)
        .ok_or("usage: wire_inspector <server|http|tcp-echo|udp-echo|udp-send> ...")?
        .as_str();
    let flags = parse_flags(&args[2..]);

    match cmd {
        "server" => {
            let iface = flags.get("--iface").ok_or("--iface required")?;
            let log_path = flags.get("--log").ok_or("--log required")?;
            let tcp_ports: Vec<u16> = flags
                .get("--ports")
                .map(|s| {
                    s.split(',')
                        .map(str::parse)
                        .collect::<Result<Vec<u16>, _>>()
                })
                .transpose()?
                .unwrap_or_else(|| vec![80, 443, 8080, 8081, 22, 9000]);
            let udp_ports: Vec<u16> = flags
                .get("--udp-ports")
                .map(|s| {
                    s.split(',')
                        .map(str::parse)
                        .collect::<Result<Vec<u16>, _>>()
                })
                .transpose()?
                .unwrap_or_else(|| vec![443, 9001, 67, 547]);
            let mcast_v4 = flags.get("--mcast-v4").map(|s| s.parse()).transpose()?;
            let c_iface = std::ffi::CString::new(iface.as_bytes())?;
            // SAFETY: CString keeps the NUL-terminated interface name alive for the lookup.
            let ifidx = unsafe { if_nametoindex(c_iface.as_ptr()) };
            let mcast_v6 = flags
                .get("--mcast-v6")
                .map(|s| s.parse::<Ipv6Addr>())
                .transpose()?
                .map(|a| (a, ifidx));

            if ifidx == 0 {
                return Err(io::Error::last_os_error().into());
            }
            let socket = capture_socket(ifidx as i32)?;
            let file = File::create(log_path)?;
            for p in tcp_ports {
                spawn_tcp_port(p)?;
            }
            for p in udp_ports {
                spawn_udp_port(p, mcast_v4, mcast_v6)?;
            }
            if let Some(ready) = flags.get("--ready") {
                std::fs::write(ready, "ready\n")?;
            }
            capture_loop(socket, file)?;
        }
        "http" => {
            let dst: SocketAddr = flags.get("--dst").ok_or("--dst required")?.parse()?;
            let ua = flags
                .get("--ua")
                .cloned()
                .unwrap_or_else(|| "SecretUA/1.0".into());
            let mode = flags.get("--mode").map(|s| s.as_str()).unwrap_or("single");
            let ttl = flags.get("--ttl").map(|s| s.parse::<i32>()).transpose()?;
            let timeout_ms = flags
                .get("--timeout-ms")
                .map(|s| s.parse())
                .transpose()?
                .unwrap_or(5000);
            let mut s = connect_with_ttl(dst, timeout_ms, ttl)?;
            let mut pending = Vec::new();
            match mode {
                "single" => {
                    s.write_all(&build_http_req(&ua, "1.1", "GET", "close"))?;
                    println!("{}", read_http_response(&mut s, &mut pending)?);
                }
                "split" => {
                    let mid = ua.floor_char_boundary(ua.len() / 2);
                    let first = format!("ent: {}", &ua[..mid]);
                    let last = format!("{}\r\nConnection: close\r\n\r\n", &ua[mid..]);
                    let parts = [
                        b"GET /echo HTTP/1.1\r\nHost: suite.test\r\nUser-Ag".as_slice(),
                        first.as_bytes(),
                        last.as_bytes(),
                    ];
                    for p in parts {
                        s.write_all(p)?;
                        thread::sleep(Duration::from_millis(50));
                    }
                    println!("{}", read_http_response(&mut s, &mut pending)?);
                }
                "pipeline" => {
                    let mut req = build_http_req("FirstSecretUA/1", "1.1", "GET", "keep-alive");
                    req.extend_from_slice(&build_http_req(
                        "SecondSecretUA/2",
                        "1.1",
                        "POST",
                        "close",
                    ));
                    s.write_all(&req)?;
                    println!("{}", read_http_response(&mut s, &mut pending)?);
                    println!("{}", read_http_response(&mut s, &mut pending)?);
                }
                "partial" => {
                    let mut req = build_http_req("FirstPartUA/1", "1.1", "GET", "keep-alive");
                    req.extend_from_slice(b"GET /echo HTTP/1.1\r\nHost: suite.test\r\nUser-Ag");
                    s.write_all(&req)?;
                    println!("{}", read_http_response(&mut s, &mut pending)?);
                    s.write_all(b"ent: SecondPartUA/2\r\nConnection: close\r\n\r\n")?;
                    println!("{}", read_http_response(&mut s, &mut pending)?);
                }
                "http10" => {
                    s.write_all(&build_http_req("Legacy10UA/1", "1.0", "GET", "keep-alive"))?;
                    println!("{}", read_http_response(&mut s, &mut pending)?);
                    s.write_all(&build_http_req("Follow10UA/2", "1.0", "POST", "close"))?;
                    println!("{}", read_http_response(&mut s, &mut pending)?);
                }
                "chunked" => {
                    let req = format!(
                        "POST /echo HTTP/1.1\r\nHost: suite.test\r\nUser-Agent: ChunkSecretUA/1\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n1;ext=val\r\nx\r\n0\r\n\r\n"
                    );
                    let mut all = req.into_bytes();
                    all.extend_from_slice(&build_http_req("AfterChunkUA/2", "1.1", "GET", "close"));
                    s.write_all(&all)?;
                    println!("{}", read_http_response(&mut s, &mut pending)?);
                    println!("{}", read_http_response(&mut s, &mut pending)?);
                }
                "keepalive-n" => {
                    let count: usize = flags
                        .get("--count")
                        .map(|s| s.parse())
                        .transpose()?
                        .unwrap_or(50);
                    let pause_ms: u64 = flags
                        .get("--pause-ms")
                        .map(|s| s.parse())
                        .transpose()?
                        .unwrap_or(10);
                    for i in 0..count {
                        let conn = if i + 1 == count {
                            "close"
                        } else {
                            "keep-alive"
                        };
                        s.write_all(&build_http_req(&ua, "1.1", "GET", conn))?;
                        let resp = read_http_response(&mut s, &mut pending)?;
                        if i == 0
                            || i + 1 == count
                            || resp != format!("UA={}", "F".repeat(ua.len()))
                        {
                            println!("{i}:{resp}");
                        }
                        if pause_ms > 0 {
                            thread::sleep(Duration::from_millis(pause_ms));
                        }
                    }
                    println!("COUNT_OK={count}");
                }
                other => return Err(format!("unknown http mode: {other}").into()),
            }
        }
        "tcp-echo" => {
            let dst: SocketAddr = flags.get("--dst").ok_or("--dst required")?.parse()?;
            let data = flags
                .get("--data")
                .cloned()
                .unwrap_or_else(|| "BINPROTO-PING".into());
            let ttl = flags.get("--ttl").map(|s| s.parse::<i32>()).transpose()?;
            let timeout_ms = flags
                .get("--timeout-ms")
                .map(|s| s.parse())
                .transpose()?
                .unwrap_or(2000);
            let rounds: usize = flags
                .get("--rounds")
                .map(|s| s.parse())
                .transpose()?
                .unwrap_or(1);
            let expect = flags.get("--expect").map(|s| s.as_str()).unwrap_or("ok");
            match connect_with_ttl(dst, timeout_ms, ttl) {
                Ok(mut s) => {
                    for r in 0..rounds {
                        let msg = format!("{data}-{r}");
                        if let Err(err) = s.write_all(msg.as_bytes()) {
                            if expect == "drop" {
                                println!("DROP");
                                return Ok(());
                            }
                            return Err(err.into());
                        }
                        let mut buf = vec![0u8; msg.len()];
                        match s.read_exact(&mut buf) {
                            Ok(()) => {
                                if buf != msg.as_bytes() {
                                    return Err("TCP echo mismatch".into());
                                }
                            }
                            Err(_) if expect == "drop" => {
                                println!("DROP");
                                return Ok(());
                            }
                            Err(e) => return Err(e.into()),
                        }
                        if rounds > 1 {
                            thread::sleep(Duration::from_millis(30));
                        }
                    }
                    if expect != "ok" {
                        return Err("unexpected TCP echo".into());
                    }
                    println!("OK");
                }
                Err(_) if expect == "drop" => {
                    println!("DROP");
                }
                Err(e) => return Err(e.into()),
            }
        }
        "udp-echo" => {
            let dst: SocketAddr = flags.get("--dst").ok_or("--dst required")?.parse()?;
            let len: usize = flags
                .get("--len")
                .map(|s| s.parse())
                .transpose()?
                .unwrap_or(64);
            let ttl = flags.get("--ttl").map(|s| s.parse::<i32>()).transpose()?;
            let expect = flags.get("--expect").map(|s| s.as_str()).unwrap_or("ok");
            let timeout_ms = flags
                .get("--timeout-ms")
                .map(|s| s.parse())
                .transpose()?
                .unwrap_or(2000);
            let bind_addr = match dst.ip() {
                IpAddr::V4(_) => "0.0.0.0:0",
                IpAddr::V6(_) => "[::]:0",
            };
            let sock = UdpSocket::bind(bind_addr)?;
            if let Some(t) = ttl {
                match dst {
                    SocketAddr::V4(_) => set_sockopt_i32(sock.as_raw_fd(), IPPROTO_IP, IP_TTL, t)?,
                    SocketAddr::V6(_) => {
                        set_sockopt_i32(sock.as_raw_fd(), IPPROTO_IPV6, IPV6_UNICAST_HOPS, t)?
                    }
                }
            }
            sock.set_read_timeout(Some(Duration::from_millis(timeout_ms)))?;
            sock.connect(dst)?;
            if len > 65527 {
                return Err("UDP length out of range".into());
            }
            let payload: Vec<u8> = (0..len).map(|i| ((i * 131 + 17) % 251) as u8).collect();
            if sock.send(&payload)? != len {
                return Err("short UDP send".into());
            }
            let mut resp = vec![0u8; 65536];
            match sock.recv(&mut resp) {
                Ok(n) => {
                    if expect != "ok" || resp[..n] != payload {
                        return Err("unexpected UDP response or payload mismatch".into());
                    }
                    println!("OK len={n}");
                }
                Err(e)
                    if expect == "drop"
                        && matches!(
                            e.kind(),
                            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                        ) =>
                {
                    println!("DROP")
                }
                Err(e) => return Err(e.into()),
            }
        }
        "udp-send" => {
            let dst: SocketAddr = flags.get("--dst").ok_or("--dst required")?.parse()?;
            let data = flags
                .get("--data")
                .cloned()
                .unwrap_or_else(|| "MCAST-CTRL".into());
            let ttl = flags.get("--ttl").map(|s| s.parse::<i32>()).transpose()?;
            let iface = flags.get("--iface").cloned();
            let bind_addr = match dst.ip() {
                IpAddr::V4(_) => "0.0.0.0:0",
                IpAddr::V6(_) => "[::]:0",
            };
            let sock = UdpSocket::bind(bind_addr)?;
            if let Some(ref dev) = iface {
                bind_to_device(sock.as_raw_fd(), dev)?;
            }
            if dst.ip() == IpAddr::V4(Ipv4Addr::BROADCAST) {
                sock.set_broadcast(true)?;
            }
            if let Some(t) = ttl {
                match dst {
                    SocketAddr::V4(_) => {
                        set_sockopt_i32(sock.as_raw_fd(), IPPROTO_IP, IP_TTL, t)?;
                        set_sockopt_i32(sock.as_raw_fd(), IPPROTO_IP, IP_MULTICAST_TTL, t)?;
                    }
                    SocketAddr::V6(_) => {
                        set_sockopt_i32(sock.as_raw_fd(), IPPROTO_IPV6, IPV6_UNICAST_HOPS, t)?;
                        set_sockopt_i32(sock.as_raw_fd(), IPPROTO_IPV6, IPV6_MULTICAST_HOPS, t)?;
                    }
                }
            }
            let n = sock.send_to(data.as_bytes(), dst)?;
            println!("SENT len={n}");
        }
        other => return Err(format!("unknown command: {other}").into()),
    }
    Ok(())
}
