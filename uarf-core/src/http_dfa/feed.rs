//! Byte transitions for a single HTTP stream.
use super::*;
use memchr::memchr;

impl HttpStreamDfa {
    /// Feeds one TCP payload chunk into the streaming DFA.
    /// Appends any `User-Agent` value spans within `data` into `spans` and returns the flow verdict.
    pub fn feed(&mut self, data: &[u8], spans: &mut SmallVec<[UaSpan; 8]>) -> FlowVerdict {
        spans.clear();
        if matches!(self.state, State::NotHttp) {
            return FlowVerdict::NotHttp;
        }
        if matches!(self.state, State::Tunneled) {
            // A subsequent segment arrived strictly after CONNECT / Upgrade headers:
            // the tunnel is now carrying opaque binary (TLS / WebSocket) traffic.
            self.state = State::NotHttp;
            return FlowVerdict::NotHttp;
        }
        if matches!(self.state, State::ClosedOffload) {
            return FlowVerdict::HttpCloseOffload;
        }

        let mut i = 0usize;
        let len = data.len();

        while i < len {
            match self.state {
                State::NotHttp => return FlowVerdict::NotHttp,
                State::ClosedOffload => return FlowVerdict::HttpCloseOffload,
                State::Tunneled => {
                    // Stay HttpKeepAlive on the request packet that ended the CONNECT/Upgrade
                    // headers so retransmissions of the handshake still get UA rewriting.
                    return FlowVerdict::HttpKeepAlive;
                }

                State::MethodPrefix => {
                    let b = data[i];
                    // RFC 7230 Section 3.5: ignore up to 2 leading empty lines before Request-Line.
                    if self.method_len == 0
                        && (b == b'\r' || b == b'\n')
                        && self.leading_crlf_bytes < 4
                    {
                        self.leading_crlf_bytes += 1;
                        i += 1;
                        continue;
                    }
                    i += 1;
                    if (self.method_len as usize) < self.method_buf.len() {
                        self.method_buf[self.method_len as usize] = b;
                        self.method_len += 1;
                    } else {
                        if !self.confirmed_http {
                            self.state = State::NotHttp;
                            return FlowVerdict::NotHttp;
                        }
                        // Unrecognized non-HTTP bytes after a confirmed HTTP request
                        // (e.g. protocol switch): never feed opaque binary into header parsing.
                        self.state = State::Tunneled;
                        return FlowVerdict::HttpKeepAlive;
                    }

                    let cur = &self.method_buf[..self.method_len as usize];
                    let mut exact = false;
                    let mut prefix = false;
                    for &m in HTTP_METHODS {
                        if cur == m
                            || (cur.len() == m.len()
                                && cur[..cur.len() - 1] == m[..m.len() - 1]
                                && cur[cur.len() - 1] == b'\t')
                        {
                            exact = true;
                            break;
                        }
                        if cur.len() < m.len() && &m[..cur.len()] == cur {
                            prefix = true;
                        }
                    }

                    if exact {
                        self.confirmed_http = true;
                        self.is_connect_method = cur == b"CONNECT " || cur == b"CONNECT\t";
                        self.req_tail_len = 0;
                        self.state = State::RequestLine;
                    } else if !prefix {
                        if !self.confirmed_http {
                            self.state = State::NotHttp;
                            return FlowVerdict::NotHttp;
                        }
                        // Non-HTTP payload after a confirmed HTTP request (e.g., WebSocket / raw upgrade):
                        // enter Tunneled so we never misparse binary bytes as HTTP headers.
                        self.state = State::Tunneled;
                        return FlowVerdict::HttpKeepAlive;
                    }
                }

                State::RequestLine => {
                    if let Some(pos) = memchr(b'\n', &data[i..]) {
                        let end = i + pos;
                        let line_end = if end > i && data[end - 1] == b'\r' {
                            end - 1
                        } else {
                            end
                        };
                        // Feed up to last 8 bytes before CR/LF into req_tail.
                        let start = line_end.saturating_sub(8).max(i);
                        for &b in &data[start..line_end] {
                            self.push_req_tail(b);
                        }
                        self.finish_request_line();
                        self.state = State::HeaderStart;
                        i = end + 1;
                    } else {
                        let b_end = if data[len - 1] == b'\r' { len - 1 } else { len };
                        let start = b_end.saturating_sub(8).max(i);
                        for &b in &data[start..b_end] {
                            self.push_req_tail(b);
                        }
                        if b_end < len {
                            self.finish_request_line();
                            self.state = State::RequestLineLf;
                        }
                        i = len;
                    }
                }

                State::RequestLineLf => {
                    if data[i] == b'\n' {
                        i += 1;
                    }
                    self.state = State::HeaderStart;
                }

                State::HeaderStart => {
                    let b = data[i];
                    if b == b'\r' {
                        i += 1;
                        self.state = State::HeadersEndLf;
                    } else if b == b'\n' {
                        i += 1;
                        self.finish_headers();
                    } else if self.last_hdr_was_ua && (b == b' ' || b == b'\t') {
                        // RFC 7230 obs-fold continuation of User-Agent header: scrub folded lines too.
                        self.state = State::UaSkipOws;
                    } else {
                        self.last_hdr_was_ua = false;
                        self.hdr_name_len = 0;
                        self.hdr_name_overflow = false;
                        self.state = State::HeaderName;
                    }
                }

                State::HeadersEndLf => {
                    if data[i] == b'\n' {
                        i += 1;
                    }
                    self.finish_headers();
                }

                State::HeaderName => {
                    let b = data[i];
                    i += 1;
                    if b == b':' {
                        match self.classify_header() {
                            HeaderKind::UserAgent => {
                                self.ua_repl_offset = 0;
                                self.last_hdr_was_ua = true;
                                self.state = State::UaSkipOws;
                            }
                            HeaderKind::Connection => {
                                self.last_hdr_was_ua = false;
                                self.tok_len = 0;
                                self.state = State::ConnValue;
                            }
                            HeaderKind::ContentLength => {
                                self.last_hdr_was_ua = false;
                                self.cl_cur_val = 0;
                                self.cl_cur_has_digit = false;
                                self.state = State::ContentLenValue;
                            }
                            HeaderKind::TransferEncoding => {
                                self.last_hdr_was_ua = false;
                                self.tok_len = 0;
                                self.state = State::TransferEncValue;
                            }
                            HeaderKind::Upgrade => {
                                self.last_hdr_was_ua = false;
                                self.saw_upgrade = true;
                                self.state = State::OtherValue;
                            }
                            HeaderKind::Other => {
                                self.last_hdr_was_ua = false;
                                self.state = State::OtherValue;
                            }
                        }
                    } else if b == b'\r' {
                        self.state = State::HeaderValueLf;
                    } else if b == b'\n' {
                        self.state = State::HeaderStart;
                    } else if !self.hdr_name_overflow {
                        if (self.hdr_name_len as usize) < self.hdr_name.len() {
                            self.hdr_name[self.hdr_name_len as usize] = b.to_ascii_lowercase();
                            self.hdr_name_len += 1;
                        } else {
                            self.hdr_name_overflow = true;
                        }
                    }
                }

                State::UaSkipOws => {
                    let b = data[i];
                    if b == b' ' || b == b'\t' {
                        i += 1;
                    } else if b == b'\r' {
                        i += 1;
                        self.state = State::HeaderValueLf;
                    } else if b == b'\n' {
                        i += 1;
                        self.state = State::HeaderStart;
                    } else {
                        self.state = State::UaValue;
                    }
                }

                State::UaValue => {
                    let span_start = i;
                    let mut end = i;
                    let mut ended_cr = false;
                    let mut ended_lf = false;
                    while end < len {
                        let b = data[end];
                        if b == b'\r' {
                            ended_cr = true;
                            break;
                        } else if b == b'\n' {
                            ended_lf = true;
                            break;
                        }
                        end += 1;
                    }
                    let span_len = end - span_start;
                    if span_len > 0 {
                        spans.push(UaSpan {
                            offset: span_start,
                            len: span_len,
                            repl_offset: self.ua_repl_offset,
                        });
                        self.ua_repl_offset += span_len;
                    }
                    if ended_cr {
                        i = end + 1;
                        self.state = State::HeaderValueLf;
                    } else if ended_lf {
                        i = end + 1;
                        self.state = State::HeaderStart;
                    } else {
                        i = len;
                    }
                }

                State::ConnValue => {
                    let b = data[i];
                    i += 1;
                    if b == b'\r' {
                        self.flush_conn_token();
                        self.state = State::HeaderValueLf;
                    } else if b == b'\n' {
                        self.flush_conn_token();
                        self.state = State::HeaderStart;
                    } else if b == b',' || b == b' ' || b == b'\t' {
                        self.flush_conn_token();
                    } else if (self.tok_len as usize) < self.tok_buf.len() {
                        self.tok_buf[self.tok_len as usize] = b.to_ascii_lowercase();
                        self.tok_len += 1;
                    }
                }

                State::ContentLenValue => {
                    let b = data[i];
                    i += 1;
                    if b == b'\r' {
                        self.flush_cl_value();
                        self.state = State::HeaderValueLf;
                    } else if b == b'\n' {
                        self.flush_cl_value();
                        self.state = State::HeaderStart;
                    } else if b == b',' {
                        self.flush_cl_value();
                    } else if b == b' ' || b == b'\t' {
                        // OWS around Content-Length value(s)
                    } else if b.is_ascii_digit() {
                        self.cl_cur_has_digit = true;
                        self.cl_cur_val = self
                            .cl_cur_val
                            .saturating_mul(10)
                            .saturating_add((b - b'0') as u64);
                    } else {
                        self.cl_invalid = true;
                    }
                }

                State::TransferEncValue => {
                    let b = data[i];
                    i += 1;
                    if b == b'\r' {
                        self.flush_te_token();
                        self.state = State::HeaderValueLf;
                    } else if b == b'\n' {
                        self.flush_te_token();
                        self.state = State::HeaderStart;
                    } else if b == b',' || b == b' ' || b == b'\t' {
                        self.flush_te_token();
                    } else if (self.tok_len as usize) < self.tok_buf.len() {
                        self.tok_buf[self.tok_len as usize] = b.to_ascii_lowercase();
                        self.tok_len += 1;
                    }
                }

                State::OtherValue => {
                    if let Some(pos) = memchr(b'\n', &data[i..]) {
                        i += pos + 1;
                        self.state = State::HeaderStart;
                    } else if data[len - 1] == b'\r' {
                        i = len;
                        self.state = State::HeaderValueLf;
                    } else {
                        i = len;
                    }
                }

                State::HeaderValueLf => {
                    if data[i] == b'\n' {
                        i += 1;
                    }
                    self.state = State::HeaderStart;
                }

                State::BodyFixed => {
                    let avail = (len - i) as u64;
                    if avail >= self.body_remaining {
                        i += self.body_remaining as usize;
                        self.body_remaining = 0;
                        self.finish_body();
                    } else {
                        self.body_remaining -= avail;
                        i = len;
                    }
                }

                State::ChunkSize => {
                    let b = data[i];
                    i += 1;
                    if b == b'\r' {
                        self.state = State::ChunkSizeLf;
                    } else if b == b'\n' {
                        self.enter_chunk_body();
                    } else if b == b';' {
                        self.state = State::ChunkExtension;
                    } else if let Some(d) = hex_val(b) {
                        self.chunk_size_has_digit = true;
                        self.chunk_size_acc = self
                            .chunk_size_acc
                            .saturating_mul(16)
                            .saturating_add(d as u64);
                    }
                }

                State::ChunkExtension => {
                    let b = data[i];
                    i += 1;
                    if b == b'\r' {
                        self.state = State::ChunkSizeLf;
                    } else if b == b'\n' {
                        self.enter_chunk_body();
                    }
                }

                State::ChunkSizeLf => {
                    if data[i] == b'\n' {
                        i += 1;
                    }
                    self.enter_chunk_body();
                }

                State::ChunkData => {
                    let avail = (len - i) as u64;
                    if avail >= self.chunk_rem {
                        i += self.chunk_rem as usize;
                        self.chunk_rem = 0;
                        self.state = State::ChunkDataCr;
                    } else {
                        self.chunk_rem -= avail;
                        i = len;
                    }
                }

                State::ChunkDataCr => {
                    let b = data[i];
                    i += 1;
                    if b == b'\r' {
                        self.state = State::ChunkDataLf;
                    } else {
                        self.chunk_size_acc = 0;
                        self.chunk_size_has_digit = false;
                        self.state = State::ChunkSize;
                    }
                }

                State::ChunkDataLf => {
                    if data[i] == b'\n' {
                        i += 1;
                    }
                    self.chunk_size_acc = 0;
                    self.chunk_size_has_digit = false;
                    self.state = State::ChunkSize;
                }

                State::ChunkTrailerStart => {
                    let b = data[i];
                    if b == b'\r' {
                        i += 1;
                        self.state = State::ChunkEndLf;
                    } else if b == b'\n' {
                        i += 1;
                        self.finish_body();
                    } else {
                        self.state = State::ChunkTrailerLine;
                    }
                }

                State::ChunkTrailerLine => {
                    if let Some(pos) = memchr(b'\n', &data[i..]) {
                        i += pos + 1;
                        self.state = State::ChunkTrailerStart;
                    } else if data[len - 1] == b'\r' {
                        i = len;
                        self.state = State::ChunkTrailerLf;
                    } else {
                        i = len;
                    }
                }

                State::ChunkTrailerLf => {
                    if data[i] == b'\n' {
                        i += 1;
                    }
                    self.state = State::ChunkTrailerStart;
                }

                State::ChunkEndLf => {
                    if data[i] == b'\n' {
                        i += 1;
                    }
                    self.finish_body();
                }
            }
        }

        match self.state {
            State::NotHttp => FlowVerdict::NotHttp,
            State::ClosedOffload => FlowVerdict::HttpCloseOffload,
            _ if self.confirmed_http => FlowVerdict::HttpKeepAlive,
            _ => FlowVerdict::NeedMore,
        }
    }

    fn enter_chunk_body(&mut self) {
        if !self.chunk_size_has_digit {
            self.reset_for_next_request();
        } else if self.chunk_size_acc == 0 {
            self.state = State::ChunkTrailerStart;
        } else {
            self.chunk_rem = self.chunk_size_acc;
            self.state = State::ChunkData;
        }
    }
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
