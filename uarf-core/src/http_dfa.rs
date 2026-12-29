mod feed;
use smallvec::SmallVec;

/// Known HTTP/1.x request method prefixes (including trailing space).
const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
    b"PROPFIND ",
    b"MKCOL ",
    b"COPY ",
    b"MOVE ",
    b"LOCK ",
    b"UNLOCK ",
];

const USER_AGENT_NAME: &[u8] = b"user-agent";
const CONNECTION_NAME: &[u8] = b"connection";
const CONTENT_LENGTH_NAME: &[u8] = b"content-length";
const TRANSFER_ENCODING_NAME: &[u8] = b"transfer-encoding";
const UPGRADE_NAME: &[u8] = b"upgrade";

/// A byte span inside the current TCP payload belonging to a `User-Agent` header value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UaSpan {
    /// Byte offset inside the current TCP payload slice.
    pub offset: usize,
    /// Number of bytes to overwrite in-place.
    pub len: usize,
    /// Starting byte offset into the replacement template (supports cross-segment UA values).
    pub repl_offset: usize,
}

/// Classification / offload verdict produced after feeding a TCP payload to `HttpStreamDfa`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowVerdict {
    /// Still buffering/parsing an incomplete HTTP method prefix.
    NeedMore,
    /// Confirmed non-HTTP traffic -> mark 43 (`NotHttp`) for immediate flowtable offload.
    NotHttp,
    /// HTTP stream that must remain on CPU path -> mark 44 (`HttpKeepAlive`).
    HttpKeepAlive,
    /// HTTP request finished (`\r\n\r\n` + any request body) with `Connection: close` (or HTTP/1.0)
    /// Retained legacy verdict name: the caller keeps mark 44 and rewrite history
    /// until conntrack destruction; completion does not prove TCP delivery.
    HttpCloseOffload,
}

/// Fast zero-allocation check: could `data` be the beginning of an HTTP request method?
/// Permits up to 2 leading empty CRLF/LF lines per RFC 7230 Section 3.5.
pub fn looks_like_http_start(data: &[u8]) -> bool {
    let mut skip = 0usize;
    while skip < data.len() && skip < 4 && (data[skip] == b'\r' || data[skip] == b'\n') {
        skip += 1;
    }
    let trimmed = &data[skip..];
    if trimmed.is_empty() {
        return true;
    }
    for &m in HTTP_METHODS {
        let cmp_len = trimmed.len().min(m.len());
        let mut matched = true;
        let mut idx = 0usize;
        while idx < cmp_len {
            let b = trimmed[idx];
            let exp = m[idx];
            if idx + 1 == m.len() {
                if b != b' ' && b != b'\t' {
                    matched = false;
                    break;
                }
            } else if b != exp {
                matched = false;
                break;
            }
            idx += 1;
        }
        if matched {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Matching initial HTTP method prefix across potentially split bytes.
    MethodPrefix,
    /// Inside request line after method space; tracking last bytes for `HTTP/1.0`.
    RequestLine,
    /// Expecting `\n` after `\r` on request line.
    RequestLineLf,
    /// Start of a header line (checking for `\r` / `\n` indicating end of headers, or header name).
    HeaderStart,
    /// Reading header name up to `:`.
    HeaderName,
    /// Inside `User-Agent:` skipping leading OWS (` ` or `\t`).
    UaSkipOws,
    /// Inside `User-Agent:` value bytes (recording `UaSpan`s for in-place overwrite).
    UaValue,
    /// Inside `Connection:` value, scanning for `close` / `keep-alive` tokens.
    ConnValue,
    /// Inside `Content-Length:` value, parsing decimal byte count.
    ContentLenValue,
    /// Inside `Transfer-Encoding:` value, scanning for `chunked`.
    TransferEncValue,
    /// Skipping value of any other header up to `\r` or `\n`.
    OtherValue,
    /// Expecting `\n` after `\r` at end of header line.
    HeaderValueLf,
    /// Expecting `\n` after blank-line `\r` (end of headers).
    HeadersEndLf,
    /// Skipping fixed-length HTTP request body (`Content-Length`) before next Keep-Alive request.
    BodyFixed,
    /// Skipping chunked request body: reading hex chunk size line.
    ChunkSize,
    /// Ignore extensions (including quoted strings) through the size-line CRLF.
    ChunkExtension,
    /// Expecting `\n` after `\r` on chunk size line.
    ChunkSizeLf,
    /// Skipping `chunk_rem` bytes of chunk data.
    ChunkData,
    /// Expecting `\r\n` after chunk data.
    ChunkDataCr,
    ChunkDataLf,
    /// Skipping optional trailers after final `0\r\n` chunk.
    ChunkTrailerStart,
    ChunkTrailerLine,
    ChunkTrailerLf,
    ChunkEndLf,
    /// Terminal non-HTTP state.
    NotHttp,
    /// Terminal close-offload state.
    ClosedOffload,
    /// Protocol-switched tunnel (`CONNECT` or `Upgrade:` / WebSocket):
    /// stops HTTP parsing immediately and lets subsequent binary tunnel payloads
    /// transition to `NotHttp` (`ct mark = 43`) without touching encrypted bytes.
    Tunneled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderKind {
    UserAgent,
    Connection,
    ContentLength,
    TransferEncoding,
    Upgrade,
    Other,
}

/// Pure-Rust streaming HTTP/1.x DFA that detects & locates `User-Agent` spans across arbitrary
/// TCP segment boundaries, handles Keep-Alive multi-request streams, and identifies `Connection: close`.
#[derive(Debug, Clone)]
pub struct HttpStreamDfa {
    state: State,
    /// Method prefix buffer (max HTTP method with space is 9 bytes: `PROPFIND `).
    method_buf: [u8; 10],
    method_len: u8,
    /// Sliding tail of request line (last 8 bytes) to detect `HTTP/1.0`.
    req_tail: [u8; 8],
    req_tail_len: u8,
    /// Header name accumulator (lowercase ASCII, up to 20 bytes; longer names -> Other).
    hdr_name: [u8; 20],
    hdr_name_len: u8,
    hdr_name_overflow: bool,
    /// Current token buffer for `Connection:` / `Transfer-Encoding:` value parsing.
    tok_buf: [u8; 16],
    tok_len: u8,
    /// Replacement offset within the current `User-Agent` value (supports cross-segment UA values).
    ua_repl_offset: usize,
    /// Per-request connection semantics.
    is_http_1_0: bool,
    is_connect_method: bool,
    saw_upgrade: bool,
    saw_conn_close: bool,
    saw_conn_keepalive: bool,
    is_chunked: bool,
    last_hdr_was_ua: bool,
    leading_crlf_bytes: u8,
    cl_seen: bool,
    cl_invalid: bool,
    cl_cur_val: u64,
    cl_cur_has_digit: bool,
    content_length: u64,
    body_remaining: u64,
    chunk_size_acc: u64,
    chunk_size_has_digit: bool,
    chunk_rem: u64,
    /// Confirmed HTTP at least once on this connection.
    confirmed_http: bool,
    pub reordered_seq_end: Option<u32>,
    pub desync_pkts: u8,
    pub desync_bytes: u32,
}

#[cfg(test)]
pub fn scan_stateless(payload: &[u8], spans: &mut SmallVec<[UaSpan; 8]>) {
    let mut dfa = HttpStreamDfa::new();
    let _ = dfa.feed(payload, spans);
}

impl Default for HttpStreamDfa {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpStreamDfa {
    pub fn new() -> Self {
        Self {
            state: State::MethodPrefix,
            method_buf: [0; 10],
            method_len: 0,
            req_tail: [0; 8],
            req_tail_len: 0,
            hdr_name: [0; 20],
            hdr_name_len: 0,
            hdr_name_overflow: false,
            tok_buf: [0; 16],
            tok_len: 0,
            ua_repl_offset: 0,
            is_http_1_0: false,
            is_connect_method: false,
            saw_upgrade: false,
            saw_conn_close: false,
            saw_conn_keepalive: false,
            is_chunked: false,
            last_hdr_was_ua: false,
            leading_crlf_bytes: 0,
            cl_seen: false,
            cl_invalid: false,
            cl_cur_val: 0,
            cl_cur_has_digit: false,
            content_length: 0,
            body_remaining: 0,
            chunk_size_acc: 0,
            chunk_size_has_digit: false,
            chunk_rem: 0,
            confirmed_http: false,
            reordered_seq_end: None,
            desync_pkts: 0,
            desync_bytes: 0,
        }
    }

    fn reset_for_next_request(&mut self) {
        self.state = State::MethodPrefix;
        self.method_len = 0;
        self.req_tail_len = 0;
        self.hdr_name_len = 0;
        self.hdr_name_overflow = false;
        self.tok_len = 0;
        self.ua_repl_offset = 0;
        self.is_http_1_0 = false;
        self.is_connect_method = false;
        self.saw_upgrade = false;
        self.saw_conn_close = false;
        self.saw_conn_keepalive = false;
        self.is_chunked = false;
        self.last_hdr_was_ua = false;
        self.leading_crlf_bytes = 0;
        self.cl_seen = false;
        self.cl_invalid = false;
        self.cl_cur_val = 0;
        self.cl_cur_has_digit = false;
        self.content_length = 0;
        self.body_remaining = 0;
        self.chunk_size_acc = 0;
        self.chunk_size_has_digit = false;
        self.chunk_rem = 0;
    }

    /// Returns `true` while the per-connection desync reorder budget has room.
    #[inline]
    pub fn desync_reorder_budget_remaining(&self, max_bytes: u32, max_packets: u32) -> bool {
        self.desync_bytes < max_bytes && (self.desync_pkts as u32) < max_packets
    }

    /// Returns `true` when `seq` starts before the end of the last reordered payload.
    #[inline]
    pub fn is_reordered_retransmit(&self, seq: u32) -> bool {
        self.reordered_seq_end
            .is_some_and(|end| (seq.wrapping_sub(end) as i32) < 0)
    }

    /// Commits one successfully sent/reordered packet and reports whether budget remains.
    ///
    /// Callers must only invoke this after both the raw second-half send and the local
    /// first-half truncation succeeded, so failed sends never consume reorder budget.
    pub fn commit_desync_reorder(
        &mut self,
        seq: u32,
        payload_len: usize,
        max_bytes: u32,
        max_packets: u32,
    ) -> bool {
        self.desync_pkts = self.desync_pkts.saturating_add(1);
        self.desync_bytes = self.desync_bytes.saturating_add(payload_len as u32);
        self.reordered_seq_end = Some(seq.wrapping_add(payload_len as u32));
        self.desync_reorder_budget_remaining(max_bytes, max_packets)
    }

    fn push_req_tail(&mut self, b: u8) {
        if (self.req_tail_len as usize) < self.req_tail.len() {
            self.req_tail[self.req_tail_len as usize] = b;
            self.req_tail_len += 1;
        } else {
            self.req_tail.copy_within(1.., 0);
            self.req_tail[7] = b;
        }
    }

    fn finish_request_line(&mut self) {
        if self.req_tail_len == 8 && &self.req_tail == b"HTTP/1.0" {
            self.is_http_1_0 = true;
        }
    }

    #[inline]
    pub fn is_closed_offload(&self) -> bool {
        matches!(self.state, State::ClosedOffload)
    }

    /// Returns true if an out-of-order segment `[diff, diff + seg_len)` lies strictly
    /// within the remaining `Content-Length` fixed body (guaranteed zero HTTP headers).
    #[inline]
    pub fn is_within_fixed_body(&self, diff: u64, seg_len: u64) -> bool {
        matches!(self.state, State::BodyFixed)
            && seg_len > 0
            && diff
                .checked_add(seg_len)
                .is_some_and(|end| end <= self.body_remaining)
    }

    /// Consumes already-passed out-of-order body bytes once the preceding gap closes.
    #[inline]
    pub fn advance_fixed_body(&mut self, bytes: u64) {
        if !matches!(self.state, State::BodyFixed) || bytes == 0 {
            return;
        }
        if bytes >= self.body_remaining {
            self.body_remaining = 0;
            self.finish_body();
        } else {
            self.body_remaining -= bytes;
        }
    }

    fn classify_header(&self) -> HeaderKind {
        if self.hdr_name_overflow {
            return HeaderKind::Other;
        }
        let mut end = self.hdr_name_len as usize;
        while end > 0 && (self.hdr_name[end - 1] == b' ' || self.hdr_name[end - 1] == b'\t') {
            end -= 1;
        }
        let name = &self.hdr_name[..end];
        if name == USER_AGENT_NAME {
            HeaderKind::UserAgent
        } else if name == CONNECTION_NAME {
            HeaderKind::Connection
        } else if name == CONTENT_LENGTH_NAME {
            HeaderKind::ContentLength
        } else if name == TRANSFER_ENCODING_NAME {
            HeaderKind::TransferEncoding
        } else if name == UPGRADE_NAME {
            HeaderKind::Upgrade
        } else {
            HeaderKind::Other
        }
    }

    fn flush_conn_token(&mut self) {
        let tok = &self.tok_buf[..self.tok_len as usize];
        if tok == b"close" {
            self.saw_conn_close = true;
        } else if tok == b"keep-alive" {
            self.saw_conn_keepalive = true;
        } else if tok == b"upgrade" {
            self.saw_upgrade = true;
        }
        self.tok_len = 0;
    }

    fn flush_te_token(&mut self) {
        let tok = &self.tok_buf[..self.tok_len as usize];
        if tok == b"chunked" {
            self.is_chunked = true;
        }
        self.tok_len = 0;
    }

    fn should_close_offload(&self) -> bool {
        self.saw_conn_close || (self.is_http_1_0 && !self.saw_conn_keepalive)
    }

    fn flush_cl_value(&mut self) {
        if !self.cl_cur_has_digit {
            self.cl_invalid = true;
            return;
        }
        if self.cl_seen && self.cl_cur_val != self.content_length {
            self.cl_invalid = true;
        } else {
            self.cl_seen = true;
            self.content_length = self.cl_cur_val;
        }
        self.cl_cur_val = 0;
        self.cl_cur_has_digit = false;
    }

    fn finish_headers(&mut self) {
        self.last_hdr_was_ua = false;
        if self.is_connect_method || self.saw_upgrade {
            self.state = State::Tunneled;
        } else if self.is_chunked {
            self.chunk_size_acc = 0;
            self.chunk_size_has_digit = false;
            self.state = State::ChunkSize;
        } else if self.cl_invalid {
            // Ambiguous/duplicate conflicting Content-Length: stay conservative and
            // re-arm request parsing rather than skipping potential pipelined headers.
            self.reset_for_next_request();
        } else if self.content_length > 0 {
            self.body_remaining = self.content_length;
            self.state = State::BodyFixed;
        } else if self.should_close_offload() {
            self.state = State::ClosedOffload;
        } else {
            self.reset_for_next_request();
        }
    }

    fn finish_body(&mut self) {
        if self.should_close_offload() {
            self.state = State::ClosedOffload;
        } else {
            self.reset_for_next_request();
        }
    }
}

/// Fills `dst` with replacement bytes from `template` starting at `repl_offset`.
/// If `template` is empty, fills with `'F'` (classic UA2F behavior).
/// If `template` is non-empty, copies from `template` and right-pads with ASCII space `' '`.
pub fn fill_ua_replacement(dst: &mut [u8], template: &[u8], repl_offset: usize) {
    if template.is_empty() {
        dst.fill(b'F');
        return;
    }
    for (idx, slot) in dst.iter_mut().enumerate() {
        let pos = repl_offset + idx;
        *slot = if pos < template.len() {
            template[pos]
        } else {
            b' '
        };
    }
}

#[cfg(test)]
mod tests;
