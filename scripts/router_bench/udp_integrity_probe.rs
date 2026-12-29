//! Isolated-VM UDP/NFQUEUE and TCP-exemption probe. No external crates required.
//! Build: rustc --target x86_64-unknown-linux-musl -O udp_integrity_probe.rs -o /tmp/udp-probe
//! Run inside separate LAN/WAN namespaces, never against a production endpoint.
use std::env;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("tcp-client" | "tcp-server" | "server") if args.len() == 3 => {}
        Some("client") if args.len() == 5 && matches!(args[4].as_str(), "ok" | "drop") => {}
        _ => {
            return Err(
                "server BIND | client DEST LENGTH ok|drop | tcp-server BIND | tcp-client DEST"
                    .into(),
            )
        }
    }
    let addr: SocketAddr = args[2].parse()?;
    if args[1] == "tcp-server" {
        let listener = TcpListener::bind(addr)?;
        for stream in listener.incoming() {
            let mut stream = stream?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            stream.set_write_timeout(Some(Duration::from_secs(2)))?;
            let mut marker = [0; 8];
            stream.read_exact(&mut marker)?;
            stream.write_all(&marker)?;
        }
        return Ok(());
    }
    if args[1] == "tcp-client" {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        stream.write_all(b"uarf-tcp")?;
        let mut marker = [0; 8];
        stream.read_exact(&mut marker)?;
        if &marker != b"uarf-tcp" {
            return Err("TCP echo mismatch".into());
        }
        println!("PASS {addr} TCP handshake and exact echo without core");
        return Ok(());
    }
    if args[1] == "server" {
        let sock = UdpSocket::bind(addr)?;
        let mut buf = vec![0; 65536];
        loop {
            let (len, peer) = sock.recv_from(&mut buf)?;
            sock.send_to(&buf[..len], peer)?;
        }
    }
    let len: usize = args[3].parse()?;
    if !(1..=65527).contains(&len) {
        return Err("UDP length out of range".into());
    }
    let sock = UdpSocket::bind(if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))?;
    sock.connect(addr)?;
    let payload: Vec<u8> = (0..len).map(|i| ((i * 131 + 17) % 251) as u8).collect();
    if sock.send(&payload)? != len {
        return Err("short UDP send".into());
    }
    let mut response = vec![0; 65536];
    match sock.recv(&mut response) {
        Ok(n) => {
            if args[4] != "ok" {
                return Err(format!("expected drop, received {n} bytes").into());
            }
            if response[..n] != payload {
                return Err("UDP echo length or contents changed".into());
            }
            println!("PASS {addr} payload={len} exact echo");
        }
        Err(err)
            if args[4] == "drop"
                && matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
        {
            println!("PASS {addr} payload={len} fail-closed drop");
        }
        Err(err) => return Err(err.into()),
    }
    Ok(())
}
