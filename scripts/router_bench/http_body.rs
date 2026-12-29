//! HTTP/1 request framing shared by the two standalone test peers.

fn line(buffer: &[u8], start: usize) -> Option<usize> {
    buffer
        .get(start..)?
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|p| start + p)
}
#[derive(Clone, Copy)]
pub enum Body {
    Fixed(usize),
    Chunked,
}

pub fn body_end(buffer: &[u8], headers_end: usize, body: Body) -> Option<usize> {
    if let Body::Fixed(length) = body {
        let end = headers_end.checked_add(length)?;
        return (end <= buffer.len()).then_some(end);
    }
    let mut p = headers_end;
    loop {
        let end = line(buffer, p)?;
        let size = std::str::from_utf8(&buffer[p..end])
            .ok()?
            .split(';')
            .next()?
            .trim();
        let n = usize::from_str_radix(size, 16).ok()?;
        p = end + 2;
        if n == 0 {
            loop {
                let end = line(buffer, p)?;
                if end == p {
                    return Some(p + 2);
                }
                p = end + 2;
            }
        }
        let data_end = p.checked_add(n)?;
        p = data_end.checked_add(2)?;
        if buffer.get(data_end..p)? != b"\r\n" {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_cannot_wrap_or_swallow_pipelined_bytes() {
        assert_eq!(body_end(b"abc", 1, Body::Fixed(usize::MAX)), None);
        let huge = format!("{:x}\r\n", usize::MAX);
        assert_eq!(body_end(huge.as_bytes(), 0, Body::Chunked), None);
        assert_eq!(body_end(b"1\r\nx--0\r\n\r\n", 0, Body::Chunked), None);
        let body = b"1;ext=x\r\nx\r\n0\r\nK: v\r\n\r\n";
        let mut request = body.to_vec();
        request.extend_from_slice(b"GET /");
        assert_eq!(body_end(&request, 0, Body::Chunked), Some(body.len()));
    }
}
