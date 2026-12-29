use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

pub(super) struct ConnReader {
    pub(super) stream: TcpStream,
    buf: Vec<u8>,
    filled: usize,
}

impl ConnReader {
    pub(super) fn connect(addr: SocketAddr, timeout: Duration) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(&addr, timeout)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        Ok(Self {
            stream,
            buf: vec![0u8; 65536],
            filled: 0,
        })
    }

    pub(super) fn read_http_response(&mut self, path: &str) -> io::Result<(u16, u64, bool)> {
        let mut total_recv: u64 = 0;

        // Read until end of response headers (\r\n\r\n)
        let hdr_end = loop {
            if let Some(end) = find_header_end(&self.buf[..self.filled]) {
                break end;
            }
            if self.filled >= self.buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "response header too large",
                ));
            }
            match self.stream.read(&mut self.buf[self.filled..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "eof before headers",
                    ))
                }
                Ok(n) => self.filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        };

        total_recv += hdr_end as u64;

        let (status, content_length, server_close) = parse_response_headers(&self.buf[..hdr_end])?;

        let expected = match path.split('/').nth(1) {
            Some("1k") => Some(1024),
            Some("64k") => Some(65536),
            Some("4m") => Some(4194304),
            Some("cps") => Some(256),
            _ => None,
        };
        if expected.is_some() && expected != content_length {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "wrong response size",
            ));
        }
        if let Some(cl) = content_length {
            let already_have = self.filled - hdr_end;
            if already_have >= cl {
                total_recv += cl as u64;
                let consumed = hdr_end + cl;
                if consumed < self.filled {
                    self.buf.copy_within(consumed..self.filled, 0);
                    self.filled -= consumed;
                } else {
                    self.filled = 0;
                }
            } else {
                total_recv += already_have as u64;
                let mut remain = cl - already_have;
                self.filled = 0;
                while remain > 0 {
                    let to_read = remain.min(self.buf.len());
                    match self.stream.read(&mut self.buf[..to_read]) {
                        Ok(0) => {
                            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof in body"))
                        }
                        Ok(n) => {
                            remain -= n;
                            total_recv += n as u64;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
        } else {
            // No Content-Length: read until EOF
            total_recv += (self.filled - hdr_end) as u64;
            self.filled = 0;
            loop {
                match self.stream.read(&mut self.buf) {
                    Ok(0) => break,
                    Ok(n) => total_recv += n as u64,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            return Ok((status, total_recv, true));
        }

        Ok((status, total_recv, server_close))
    }
}

#[inline]
fn find_header_end(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    let mut i = 0;
    let limit = buf.len() - 3;
    while i < limit {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' && buf[i + 2] == b'\r' && buf[i + 3] == b'\n' {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

#[inline]
fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

#[inline]
fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first == b' ' || first == b'\t' || first == b'\r' || first == b'\n' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last == b' ' || last == b'\t' || last == b'\r' || last == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn parse_response_headers(hdr: &[u8]) -> io::Result<(u16, Option<usize>, bool)> {
    let first_crlf = hdr
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed status line"))?;
    let status_line = &hdr[..first_crlf];
    let sp1 = status_line
        .iter()
        .position(|&b| b == b' ')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing status space"))?;
    let rest = &status_line[sp1 + 1..];
    let sp2 = rest.iter().position(|&b| b == b' ').unwrap_or(rest.len());
    let status_str = std::str::from_utf8(&rest[..sp2])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf8 status"))?;
    let status: u16 = status_str
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid status code"))?;

    let mut content_length: Option<usize> = None;
    let mut server_close = status_line.starts_with(b"HTTP/1.0");

    let mut pos = first_crlf + 2;
    while pos < hdr.len() {
        let line_end = match hdr[pos..].windows(2).position(|w| w == b"\r\n") {
            Some(off) => pos + off,
            None => break,
        };
        if line_end == pos {
            break;
        }
        let line = &hdr[pos..line_end];
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = trim_ascii(&line[..colon]);
            let val = trim_ascii(&line[colon + 1..]);
            if eq_ignore_ascii_case(name, b"content-length") {
                let length = std::str::from_utf8(val)
                    .ok()
                    .filter(|text| text.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|text| text.parse::<usize>().ok())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length")
                    })?;
                if content_length.is_some_and(|previous| previous != length) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "conflicting Content-Length",
                    ));
                }
                content_length = Some(length);
            } else if eq_ignore_ascii_case(name, b"connection") {
                if eq_ignore_ascii_case(val, b"close") {
                    server_close = true;
                } else if eq_ignore_ascii_case(val, b"keep-alive") {
                    server_close = false;
                }
            }
        }
        pos = line_end + 2;
    }

    Ok((status, content_length, server_close))
}

pub(super) fn http_get_body(
    addr: SocketAddr,
    host_hdr: &str,
    path: &str,
    timeout: Duration,
) -> io::Result<String> {
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: bench-ctrl\r\nConnection: close\r\n\r\n",
        path, host_hdr
    );
    stream.write_all(req.as_bytes())?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp)?;
    let hdr_end = find_header_end(&resp)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid control response"))?;
    let (status, length, _) = parse_response_headers(&resp[..hdr_end])?;
    let body = &resp[hdr_end..];
    if status != 200 || length != Some(body.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid {path} response"),
        ));
    }
    String::from_utf8(body.to_vec()).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_response_lengths_are_errors() {
        for length in ["no", "-1", "2\r\nContent-Length: 3"] {
            let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");
            assert_eq!(
                parse_response_headers(response.as_bytes())
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
