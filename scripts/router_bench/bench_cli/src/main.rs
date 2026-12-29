use std::env;
mod http;
use http::{http_get_body, ConnReader};
use std::io::{self, Write};
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    KeepAlive,
    Cps,
    Split,
    Close,
}

impl Mode {
    fn from_str(s: &str) -> Option<Self> {
        match s {
            "keepalive" => Some(Self::KeepAlive),
            "cps" => Some(Self::Cps),
            "split" => Some(Self::Split),
            "close" => Some(Self::Close),
            _ => None,
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::KeepAlive => "keepalive",
            Self::Cps => "cps",
            Self::Split => "split",
            Self::Close => "close",
        }
    }

    fn default_path(&self) -> &'static str {
        match self {
            Self::KeepAlive => "/1k",
            Self::Cps => "/cps",
            Self::Split => "/1k",
            Self::Close => "/4m",
        }
    }

    fn default_concurrency(&self) -> usize {
        match self {
            Self::KeepAlive => 128,
            Self::Cps => 64,
            Self::Split => 32,
            Self::Close => 16,
        }
    }

    fn default_ua_prefix(&self) -> &'static str {
        match self {
            Self::KeepAlive => "UA-BENCH",
            Self::Cps => "UA-CPS",
            Self::Split => "UA-SPLIT",
            Self::Close => "UA-CLOSE",
        }
    }
}

struct Config {
    host: String,
    port: u16,
    mode: Mode,
    path: String,
    concurrency: usize,
    warmup: usize,
    requests: usize,
    ua_prefix: String,
    split_delay_us: u64,
    timeout: Duration,
    stats_enabled: bool,
    sync_window: bool,
    json: bool,
}

struct WorkerResult {
    ok: u64,
    errors: u64,
    bytes_sent: u64,
    bytes_recv: u64,
    latencies_us: Vec<u64>,
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{}\":", key);
    let idx = json.find(&pat)? + pat.len();
    let rest = json[idx..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\":\"", key);
    let idx = json.find(&pat)? + pat.len();
    let bytes = &json.as_bytes()[idx..];
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'"' => out.push(b'"'),
                b'\\' => out.push(b'\\'),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                other => out.push(other),
            }
            i += 2;
        } else if bytes[i] == b'"' {
            return String::from_utf8(out).ok();
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    None
}

// The paired server emits one fixed schema. Reject truncated, duplicate or
// inconsistent fields instead of treating a failed control request as zeros.
fn parse_stats(body: &str, requests: u64, received: u64) -> io::Result<(u64, u64, u64, String)> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid or incomplete /__stats");
    let number = |key| extract_json_u64(body, key).ok_or_else(invalid);
    let total = number("total")?;
    let rewritten = number("rewritten_f")?;
    let leaked = number("leaked")?;
    let bytes = number("bytes_out")?;
    let ua = extract_json_string(body, "last_ua").ok_or_else(invalid)?;
    let expected = format!(
        r#"{{"total":{total},"rewritten_f":{rewritten},"leaked":{leaked},"bytes_out":{bytes},"last_ua":"{}"}}"#,
        json_escape(&ua)
    );
    if body.trim() != expected
        || total != requests
        || rewritten.checked_add(leaked) != Some(total)
        || bytes != received
    {
        return Err(invalid());
    }
    Ok((total, rewritten, leaked, ua))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn do_one_request(
    cfg: &Config,
    addr: SocketAddr,
    host_hdr: &str,
    split_delay: Duration,
    req_id: usize,
    conn_slot: &mut Option<ConnReader>,
) -> io::Result<(u64, u64)> {
    let (path_base, ua_prefix, timeout) = (&cfg.path, &cfg.ua_prefix, cfg.timeout);
    match cfg.mode {
        Mode::KeepAlive => {
            let req = format!(
                "GET {}/{} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\n\r\n",
                path_base, req_id, host_hdr, ua_prefix, req_id
            );
            let sent = req.len() as u64;
            let conn = match conn_slot {
                Some(conn) => conn,
                None => conn_slot.insert(ConnReader::connect(addr, timeout)?),
            };
            if let Err(e) = conn.stream.write_all(req.as_bytes()) {
                *conn_slot = None;
                return Err(e);
            }
            match conn.read_http_response(path_base) {
                Ok((status, recv, server_close)) => {
                    if server_close {
                        *conn_slot = None;
                    }
                    if status != 200 {
                        return Err(io::Error::other(format!("http status {status}")));
                    }
                    Ok((sent, recv))
                }
                Err(e) => {
                    *conn_slot = None;
                    Err(e)
                }
            }
        }
        Mode::Split => {
            let part1 = format!(
                "GET {}/{} HTTP/1.1\r\nHost: {}\r\nUser-A",
                path_base, req_id, host_hdr
            );
            let part2 = format!(
                "gent: {}/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\n\r\n",
                ua_prefix, req_id
            );
            let sent = (part1.len() + part2.len()) as u64;
            let conn = match conn_slot {
                Some(conn) => conn,
                None => conn_slot.insert(ConnReader::connect(addr, timeout)?),
            };
            if let Err(e) = conn.stream.write_all(part1.as_bytes()) {
                *conn_slot = None;
                return Err(e);
            }
            if !split_delay.is_zero() {
                thread::sleep(split_delay);
            }
            if let Err(e) = conn.stream.write_all(part2.as_bytes()) {
                *conn_slot = None;
                return Err(e);
            }
            match conn.read_http_response(path_base) {
                Ok((status, recv, server_close)) => {
                    if server_close {
                        *conn_slot = None;
                    }
                    if status != 200 {
                        return Err(io::Error::other(format!("http status {status}")));
                    }
                    Ok((sent, recv))
                }
                Err(e) => {
                    *conn_slot = None;
                    Err(e)
                }
            }
        }
        Mode::Cps | Mode::Close => {
            let mut conn = ConnReader::connect(addr, timeout)?;
            let req = format!(
                "GET {}/{} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
                path_base, req_id, host_hdr, ua_prefix, req_id
            );
            let sent = req.len() as u64;
            conn.stream.write_all(req.as_bytes())?;
            let (status, recv, _) = conn.read_http_response(path_base)?;
            if status != 200 {
                return Err(io::Error::other(format!("http status {status}")));
            }
            Ok((sent, recv))
        }
    }
}

fn percentile_us(sorted: &[u64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((pct / 100.0) * ((sorted.len() - 1) as f64)).round() as usize;
    sorted[idx.min(sorted.len() - 1)] as f64 / 1000.0
}

fn print_usage() {
    eprintln!("Usage: bench_cli --mode <keepalive|cps|split|close> [options]");
    eprintln!("Options:");
    eprintln!("  --host <IP/HOST>         Target host (default: 127.0.0.1)");
    eprintln!("  --port <PORT>            Target port (default: 18080)");
    eprintln!("  --path <PATH>            Base URL path (mode-specific default)");
    eprintln!("  --concurrency <N>        Worker concurrency (mode-specific default)");
    eprintln!("  --warmup <N>             Total warmup requests (default: 0)");
    eprintln!("  --requests <N>           Total timed requests (default: 1000)");
    eprintln!("  --ua-prefix <STR>        User-Agent prefix (mode-specific default)");
    eprintln!("  --split-delay-us <N>     Optional delay between split writes (default: 0)");
    eprintln!("  --timeout-ms <N>         Socket timeout in ms (default: 15000)");
    eprintln!("  --sync-window            Pause at timed boundaries for router snapshots");
    eprintln!("  --no-stats               Skip /__reset and /__stats calls");
    eprintln!("  --json                   Output machine-readable JSON");
}

fn parse_args() -> Config {
    let args: Vec<String> = env::args().collect();
    let mut host = "127.0.0.1".to_string();
    let mut port: u16 = 18080;
    let mut mode: Option<Mode> = None;
    let mut path: Option<String> = None;
    let mut concurrency: Option<usize> = None;
    let mut warmup: usize = 0;
    let mut requests: usize = 1000;
    let mut ua_prefix: Option<String> = None;
    let mut split_delay_us: u64 = 0;
    let mut timeout_ms: u64 = 15000;
    let mut stats_enabled = true;
    let mut sync_window = false;
    let mut json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => {
                i += 1;
                host = args
                    .get(i)
                    .cloned()
                    .unwrap_or_else(|| std::process::exit(2));
            }
            "--port" => {
                i += 1;
                port = args
                    .get(i)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| std::process::exit(2));
            }
            "--mode" => {
                i += 1;
                mode = args.get(i).and_then(|v| Mode::from_str(v));
                if mode.is_none() {
                    eprintln!("error: invalid --mode (expected keepalive|cps|split|close)");
                    std::process::exit(2);
                }
            }
            "--path" => {
                i += 1;
                path = args.get(i).cloned();
            }
            "--concurrency" | "-c" => {
                i += 1;
                concurrency = args.get(i).and_then(|v| v.parse().ok());
            }
            "--warmup" => {
                i += 1;
                warmup = args
                    .get(i)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| std::process::exit(2));
            }
            "--requests" | "-n" => {
                i += 1;
                requests = args
                    .get(i)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| std::process::exit(2));
            }
            "--ua-prefix" => {
                i += 1;
                ua_prefix = args.get(i).cloned();
            }
            "--split-delay-us" => {
                i += 1;
                split_delay_us = args
                    .get(i)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| std::process::exit(2));
            }
            "--timeout-ms" => {
                i += 1;
                timeout_ms = args
                    .get(i)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| std::process::exit(2));
            }
            "--sync-window" => sync_window = true,
            "--no-stats" => stats_enabled = false,
            "--json" => json = true,
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => {
                eprintln!("error: unknown argument: {}", other);
                print_usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let mode = mode.unwrap_or_else(|| {
        eprintln!("error: --mode is required");
        print_usage();
        std::process::exit(2);
    });
    let mut path_str = path.unwrap_or_else(|| mode.default_path().to_string());
    if path_str.ends_with('/') && path_str.len() > 1 {
        path_str.pop();
    }
    let conc = concurrency
        .unwrap_or_else(|| mode.default_concurrency())
        .max(1);
    let ua_pref = ua_prefix.unwrap_or_else(|| mode.default_ua_prefix().to_string());

    Config {
        host,
        port,
        mode,
        path: path_str,
        concurrency: conc,
        warmup,
        requests: requests.max(1),
        ua_prefix: ua_pref,
        split_delay_us,
        timeout: Duration::from_millis(timeout_ms.max(100)),
        stats_enabled,
        sync_window,
        json,
    }
}

/// Keep workers parked while the parent samples the router. The second
/// handshake also excludes the client's final stats request from the window.
fn snapshot_boundary(phase: &str) -> io::Result<()> {
    println!("{phase}");
    io::stdout().flush()?;
    let mut response = String::new();
    io::stdin().read_line(&mut response)?;
    if response.trim() != "continue" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "router snapshot failed",
        ));
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let cfg = Arc::new(parse_args());
    let addr_spec = format!("{}:{}", cfg.host, cfg.port);
    let addr = addr_spec
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next())
        .unwrap_or_else(|| {
            eprintln!("error: failed to resolve {}", addr_spec);
            std::process::exit(1);
        });
    let host_hdr = Arc::new(addr_spec);

    let warmup_counter = Arc::new(AtomicUsize::new(0));
    let timed_counter = Arc::new(AtomicUsize::new(0));
    let bar_post_warmup = Arc::new(Barrier::new(cfg.concurrency + 1));
    let bar_start_timed = Arc::new(Barrier::new(cfg.concurrency + 1));
    let bar_end_timed = Arc::new(Barrier::new(cfg.concurrency + 1));

    let mut handles = Vec::with_capacity(cfg.concurrency);
    for _ in 0..cfg.concurrency {
        let cfg = Arc::clone(&cfg);
        let host_hdr = Arc::clone(&host_hdr);
        let warmup_counter = Arc::clone(&warmup_counter);
        let timed_counter = Arc::clone(&timed_counter);
        let b1 = Arc::clone(&bar_post_warmup);
        let b2 = Arc::clone(&bar_start_timed);
        let b3 = Arc::clone(&bar_end_timed);

        handles.push(thread::spawn(move || {
            let mut conn_slot: Option<ConnReader> = None;
            let split_delay = Duration::from_micros(cfg.split_delay_us);

            let mut errors = 0;
            // Warmup phase
            loop {
                let id = warmup_counter.fetch_add(1, Ordering::Relaxed);
                if id >= cfg.warmup {
                    break;
                }
                if let Err(err) =
                    do_one_request(&cfg, addr, &host_hdr, split_delay, id, &mut conn_slot)
                {
                    errors += 1;
                    eprintln!("warmup request failed: {err}");
                }
            }

            b1.wait();
            b2.wait();

            // Timed phase
            let est = (cfg.requests / cfg.concurrency) + 16;
            let mut lats = Vec::with_capacity(est);
            let mut ok: u64 = 0;
            let mut bytes_sent: u64 = 0;
            let mut bytes_recv: u64 = 0;

            loop {
                let id = timed_counter.fetch_add(1, Ordering::Relaxed);
                if id >= cfg.requests {
                    break;
                }
                let t0 = Instant::now();
                match do_one_request(
                    &cfg,
                    addr,
                    &host_hdr,
                    split_delay,
                    cfg.warmup + id,
                    &mut conn_slot,
                ) {
                    Ok((s, r)) => {
                        let dt_us = t0.elapsed().as_micros() as u64;
                        lats.push(dt_us);
                        ok += 1;
                        bytes_sent += s;
                        bytes_recv += r;
                    }
                    Err(_) => {
                        errors += 1;
                    }
                }
            }

            b3.wait();
            drop(conn_slot);

            WorkerResult {
                ok,
                errors,
                bytes_sent,
                bytes_recv,
                latencies_us: lats,
            }
        }));
    }

    // Wait for all workers to finish warmup
    bar_post_warmup.wait();

    // Reset server stats between warmup and timed phase
    if cfg.stats_enabled {
        let reset = http_get_body(addr, &host_hdr, "/__reset", cfg.timeout)?;
        if reset.trim() != r#"{"ok":true}"# {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "server reset failed",
            ));
        }
    }

    if cfg.sync_window {
        snapshot_boundary("ready")?;
    }
    // Release all workers into timed phase
    let t0 = Instant::now();
    bar_start_timed.wait();
    bar_end_timed.wait();
    let duration_sec = t0.elapsed().as_secs_f64().max(1e-9);
    if cfg.sync_window {
        snapshot_boundary("done")?;
    }

    let mut total_ok: u64 = 0;
    let mut total_errors: u64 = 0;
    let mut total_sent: u64 = 0;
    let mut total_recv: u64 = 0;
    let mut all_lats: Vec<u64> = Vec::with_capacity(cfg.requests);

    for h in handles {
        let wr = h
            .join()
            .map_err(|_| io::Error::other("benchmark worker panicked"))?;
        total_ok += wr.ok;
        total_errors += wr.errors;
        total_sent += wr.bytes_sent;
        total_recv += wr.bytes_recv;
        all_lats.extend_from_slice(&wr.latencies_us);
    }

    all_lats.sort_unstable();
    let (min_ms, avg_ms, p50_ms, p95_ms, p99_ms, max_ms) =
        if let (Some(&first), Some(&last)) = (all_lats.first(), all_lats.last()) {
            let sum_us: u128 = all_lats.iter().map(|&v| v as u128).sum();
            let avg = (sum_us as f64 / all_lats.len() as f64) / 1000.0;
            let min = first as f64 / 1000.0;
            let max = last as f64 / 1000.0;
            (
                min,
                avg,
                percentile_us(&all_lats, 50.0),
                percentile_us(&all_lats, 95.0),
                percentile_us(&all_lats, 99.0),
                max,
            )
        } else {
            (0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
        };

    let req_per_sec = total_ok as f64 / duration_sec;
    let mbps = ((total_sent + total_recv) as f64 * 8.0) / duration_sec / 1_000_000.0;

    let (srv_total, srv_rewritten_f, srv_leaked, srv_last_ua) = if cfg.stats_enabled {
        let body = http_get_body(addr, &host_hdr, "/__stats", cfg.timeout)?;
        parse_stats(&body, cfg.requests as u64, total_recv)?
    } else {
        (0, 0, 0, String::new())
    };

    let ua_rewrite_pct = if srv_total > 0 {
        (srv_rewritten_f as f64 / srv_total as f64) * 100.0
    } else {
        0.0
    };

    if cfg.json {
        println!(
            "{{\"mode\":\"{}\",\"path\":\"{}\",\"concurrency\":{},\"warmup\":{},\"requests\":{},\"ok\":{},\"errors\":{},\"duration_sec\":{:.6},\"req_per_sec\":{:.2},\"bytes_sent\":{},\"bytes_recv\":{},\"mbps\":{:.3},\"latency_ms\":{{\"min\":{:.3},\"avg\":{:.3},\"p50\":{:.3},\"p95\":{:.3},\"p99\":{:.3},\"max\":{:.3}}},\"server_stats\":{{\"enabled\":{},\"total\":{},\"rewritten_f\":{},\"leaked\":{},\"ua_rewrite_pct\":{:.2},\"last_ua\":\"{}\"}}}}",
            cfg.mode.as_str(),
            json_escape(&cfg.path),
            cfg.concurrency,
            cfg.warmup,
            cfg.requests,
            total_ok,
            total_errors,
            duration_sec,
            req_per_sec,
            total_sent,
            total_recv,
            mbps,
            min_ms,
            avg_ms,
            p50_ms,
            p95_ms,
            p99_ms,
            max_ms,
            cfg.stats_enabled,
            srv_total,
            srv_rewritten_f,
            srv_leaked,
            ua_rewrite_pct,
            json_escape(&srv_last_ua)
        );
    } else {
        println!(
            "mode={} path={} conc={} warmup={} reqs={}/{} err={} dur={:.3}s | {:.1} req/s | {:.2} Mbps | lat(ms) min={:.2} avg={:.2} p50={:.2} p95={:.2} p99={:.2} max={:.2} | srv_ua={}/{} ({:.2}% F, leaked={})",
            cfg.mode.as_str(),
            cfg.path,
            cfg.concurrency,
            cfg.warmup,
            total_ok,
            cfg.requests,
            total_errors,
            duration_sec,
            req_per_sec,
            mbps,
            min_ms,
            avg_ms,
            p50_ms,
            p95_ms,
            p99_ms,
            max_ms,
            srv_rewritten_f,
            srv_total,
            ua_rewrite_pct,
            srv_leaked
        );
    }

    if total_ok != cfg.requests as u64 || total_errors != 0 {
        return Err(io::Error::other(format!(
            "incomplete run: {total_ok} successes, {total_errors} errors"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_must_account_for_all_completed_requests_and_bytes() {
        let body = r#"{"total":2,"rewritten_f":1,"leaked":1,"bytes_out":123,"last_ua":"A\"B"}"#;
        assert_eq!(parse_stats(body, 2, 123).unwrap().3, "A\"B");
        assert!(parse_stats(body, 3, 123).is_err());
        assert!(parse_stats(body, 2, 124).is_err());
        for invalid in [
            String::new(),
            "{}".into(),
            body[..body.len() - 1].into(),
            body.replace("leaked", "other"),
            body.replace(":1,", ":2,"),
            body.replace(":2,", ":2.5,"),
        ] {
            assert!(parse_stats(&invalid, 2, 123).is_err());
        }
    }
}
