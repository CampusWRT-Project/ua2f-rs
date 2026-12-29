//! Small hardware-regression HTTP peer; supports pipelining and chunk extensions.
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};

fn read_more(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> bool {
    let mut tmp = [0; 4096];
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

fn serve(mut stream: TcpStream) {
    let timeout = Some(Duration::from_secs(15));
    if stream
        .set_read_timeout(timeout)
        .and_then(|()| stream.set_write_timeout(timeout))
        .is_err()
    {
        return;
    }
    let mut buffer = Vec::new();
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
// Optional raw trace is confined to the dedicated test namespace. It never
// captures the user's LAN/WAN traffic and needs no tcpdump package on OpenWrt.
fn trace_packets() {
    // SAFETY: These declarations use the Linux C socket ABI, including size_t and ssize_t for recv.
    unsafe extern "C" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        fn recv(fd: i32, data: *mut u8, len: usize, flags: i32) -> isize;
    }
    // SAFETY: socket takes scalar arguments only and returns a new descriptor or -1.
    let fd = unsafe { socket(17, 3, 0x0300) }; // AF_PACKET / ETH_P_ALL
    if fd < 0 {
        return;
    }
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: The nonnegative socket descriptor is fresh and has a single owner.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut buf = [0u8; 65536];
    loop {
        // SAFETY: The buffer is exclusively borrowed and recv is limited to its actual byte length.
        let n = unsafe { recv(socket.as_raw_fd(), buf.as_mut_ptr(), buf.len(), 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            eprintln!("trace receive failed: {err}");
            return;
        }
        if n < 54 {
            continue;
        }
        let n = n as usize;
        if buf[12..14] != [8, 0] || buf[23] != 6 {
            continue;
        }
        let t = 14 + (buf[14] as usize & 15) * 4;
        if t + 20 > n {
            continue;
        }
        let sp = u16::from_be_bytes([buf[t], buf[t + 1]]);
        let dp = u16::from_be_bytes([buf[t + 2], buf[t + 3]]);
        if sp != 8080 && dp != 8080 {
            continue;
        }
        let p = t + (buf[t + 12] as usize >> 4) * 4;
        if p > n {
            continue;
        }
        eprintln!(
            "TRACE {sp}>{dp} seq={} ack={} flags={:02x} len={} payload={:?}",
            u32::from_be_bytes([buf[t + 4], buf[t + 5], buf[t + 6], buf[t + 7]]),
            u32::from_be_bytes([buf[t + 8], buf[t + 9], buf[t + 10], buf[t + 11]]),
            buf[t + 13],
            n - p,
            String::from_utf8_lossy(&buf[p..n.min(p + 180)])
        );
    }
}
fn main() -> std::io::Result<()> {
    if std::env::args().any(|arg| arg == "--trace") {
        thread::spawn(trace_packets);
    }
    let listener = TcpListener::bind("0.0.0.0:8080")?;
    for stream in listener.incoming() {
        let stream = stream?;
        thread::spawn(move || serve(stream));
    }
    Ok(())
}
