//! Zero-dependency local HTTP server for the `parallel-rattle-evm` demo page.
//!
//! Usage:
//!   cargo run --release --bin web -- [--port 8792] [--antt-dir /path/to/rattle/antt]
//!
//! This is a local demo server, not a production web server. It listens on
//! 127.0.0.1 only and defends against the ways another website open in the same
//! browser could reach it:
//!
//! - no CORS headers, so other origins cannot read responses;
//! - the `Host` header must name this loopback server (blocks DNS rebinding);
//! - a `POST` carrying an `Origin` header must come from this server's own origin
//!   (blocks cross-site form posts that would start work without reading the result);
//! - bounded request lines, headers, bodies, connections and concurrent heavy jobs;
//! - a panic in a request handler becomes a `500` response instead of a dead thread.

use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use parallel_rattle_evm::web_api::{
    handle_benchmark, handle_run_block, handle_source_file, handle_verify_proofs,
};

const INDEX_HTML: &str = include_str!("../../web/index.html");
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_HEADER_LINES: usize = 64;
const MAX_LINE_BYTES: usize = 8 * 1024;
const MAX_CONNECTIONS: usize = 32;
/// `run-block` and `benchmark` burn CPU on every thread they are given; allow only a few at once.
const MAX_HEAVY_JOBS: usize = 2;

const SECURITY_HEADERS: &str = "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\n";
/// The page uses inline script and styles, Google Fonts, and same-origin `fetch` only.
const HTML_CSP: &str = "Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n";

struct ServerConfig {
    repo_root: String,
    antt_dir: String,
    port: u16,
}

static ACTIVE_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static HEAVY_JOBS: AtomicUsize = AtomicUsize::new(0);
static PROOF_CHECK: Mutex<()> = Mutex::new(());

/// Decrements a counter when dropped, so early returns and panics release the slot.
struct SlotGuard(&'static AtomicUsize);

impl SlotGuard {
    fn try_acquire(counter: &'static AtomicUsize, limit: usize) -> Option<Self> {
        let prev = counter.fetch_add(1, Ordering::SeqCst);
        if prev >= limit {
            counter.fetch_sub(1, Ordering::SeqCst);
            None
        } else {
            Some(SlotGuard(counter))
        }
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn send_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let csp = if content_type.starts_with("text/html") {
        HTML_CSP
    } else {
        ""
    };
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}{}Connection: close\r\n\r\n",
        status,
        content_type,
        body.len(),
        SECURITY_HEADERS,
        csp
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn send_json_error(stream: &mut TcpStream, status: &str, msg: &str) {
    let body = format!(
        "{{\"error\":{}}}",
        parallel_rattle_evm::web_api::json_escape(msg)
    );
    send_response(stream, status, "application/json", body.as_bytes());
}

/// Read one line (up to and including `\n`), refusing lines longer than `MAX_LINE_BYTES`.
/// Returns `Ok(None)` on a clean end of stream.
fn read_line_limited<R: BufRead>(reader: &mut R) -> Result<Option<String>, &'static str> {
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take(MAX_LINE_BYTES as u64 + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|_| "read error or timeout")?;
    if n == 0 {
        return Ok(None);
    }
    if n > MAX_LINE_BYTES || !buf.ends_with(b"\n") {
        return Err("request line or header too long");
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| "request headers must be valid UTF-8")
}

/// The `Host` values a browser sends for this loopback server.
fn host_allowed(host: &str, port: u16) -> bool {
    let host = host.trim().to_ascii_lowercase();
    ["127.0.0.1", "localhost", "[::1]"]
        .iter()
        .any(|h| host == format!("{h}:{port}") || (port == 80 && host == *h))
}

fn origin_allowed(origin: &str, port: u16) -> bool {
    let origin = origin.trim().to_ascii_lowercase();
    ["127.0.0.1", "localhost", "[::1]"].iter().any(|h| {
        origin == format!("http://{h}:{port}") || (port == 80 && origin == format!("http://{h}"))
    })
}

fn handle_client(mut stream: TcpStream, cfg: Arc<ServerConfig>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    let request_line = match read_line_limited(&mut reader) {
        Ok(Some(line)) => line,
        Ok(None) => return,
        Err(e) => return send_json_error(&mut stream, "400 Bad Request", e),
    };

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
        return send_json_error(
            &mut stream,
            "400 Bad Request",
            "malformed HTTP request line",
        );
    }
    let method = parts[0];
    let target = parts[1];

    let mut content_length: usize = 0;
    let mut host: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut header_count = 0usize;
    loop {
        let line = match read_line_limited(&mut reader) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(e) => return send_json_error(&mut stream, "400 Bad Request", e),
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADER_LINES {
            return send_json_error(
                &mut stream,
                "431 Request Header Fields Too Large",
                "too many headers",
            );
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            if k.eq_ignore_ascii_case("content-length") {
                match v.trim().parse::<usize>() {
                    Ok(n) if n <= MAX_BODY_BYTES => content_length = n,
                    Ok(_) => {
                        return send_json_error(
                            &mut stream,
                            "413 Payload Too Large",
                            "request body exceeds 64 KiB limit",
                        )
                    }
                    Err(_) => {
                        return send_json_error(
                            &mut stream,
                            "400 Bad Request",
                            "invalid Content-Length header",
                        )
                    }
                }
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                return send_json_error(
                    &mut stream,
                    "501 Not Implemented",
                    "chunked request bodies are not supported",
                );
            } else if k.eq_ignore_ascii_case("host") {
                host = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("origin") {
                origin = Some(v.trim().to_string());
            }
        }
    }

    if !host.as_deref().is_some_and(|h| host_allowed(h, cfg.port)) {
        return send_json_error(
            &mut stream,
            "421 Misdirected Request",
            "this demo server only answers requests addressed to 127.0.0.1 or localhost",
        );
    }
    if method == "POST"
        && origin
            .as_deref()
            .is_some_and(|o| !origin_allowed(o, cfg.port))
    {
        return send_json_error(
            &mut stream,
            "403 Forbidden",
            "cross-origin requests are not allowed",
        );
    }

    let mut body_buf = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body_buf).is_err() {
        return send_json_error(&mut stream, "400 Bad Request", "incomplete request body");
    }
    let body = match std::str::from_utf8(&body_buf) {
        Ok(s) => s,
        Err(_) => {
            return send_json_error(
                &mut stream,
                "400 Bad Request",
                "request body must be valid UTF-8",
            )
        }
    };

    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            send_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                INDEX_HTML.as_bytes(),
            );
        }
        ("GET", "/api/health") => {
            send_response(
                &mut stream,
                "200 OK",
                "application/json",
                br#"{"status":"ok","engine":"parallel-rattle-evm"}"#,
            );
        }
        ("POST", "/api/run-block") | ("POST", "/api/benchmark") => {
            let Some(slot) = SlotGuard::try_acquire(&HEAVY_JOBS, MAX_HEAVY_JOBS) else {
                return send_json_error(
                    &mut stream,
                    "429 Too Many Requests",
                    "another run is in progress; try again shortly",
                );
            };
            let result = if path == "/api/run-block" {
                handle_run_block(body)
            } else {
                handle_benchmark(body)
            };
            drop(slot);
            match result {
                Ok(json) => {
                    send_response(&mut stream, "200 OK", "application/json", json.as_bytes())
                }
                Err((status, err)) => {
                    send_response(&mut stream, status, "application/json", err.as_bytes())
                }
            }
        }
        ("POST", "/api/verify-proofs") => {
            // One proof check at a time: each one starts an external process.
            let Ok(_lock) = PROOF_CHECK.try_lock() else {
                return send_json_error(
                    &mut stream,
                    "429 Too Many Requests",
                    "a proof check is already running",
                );
            };
            let json = handle_verify_proofs(&cfg.repo_root, &cfg.antt_dir);
            send_response(&mut stream, "200 OK", "application/json", json.as_bytes());
        }
        ("GET", "/api/source") => {
            let file = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("file="))
                .unwrap_or("Together.antt");
            match handle_source_file(&cfg.repo_root, file) {
                Some(json) => {
                    send_response(&mut stream, "200 OK", "application/json", json.as_bytes())
                }
                None => send_json_error(&mut stream, "404 Not Found", "unknown source file"),
            }
        }
        (_, "/" | "/index.html" | "/api/health" | "/api/source") => {
            send_json_error(
                &mut stream,
                "405 Method Not Allowed",
                "use GET for this endpoint",
            );
        }
        (_, "/api/run-block" | "/api/benchmark" | "/api/verify-proofs") => {
            send_json_error(
                &mut stream,
                "405 Method Not Allowed",
                "use POST for this endpoint",
            );
        }
        _ => send_json_error(&mut stream, "404 Not Found", "not found"),
    }
}

fn usage_exit(msg: &str) -> ! {
    eprintln!("error: {msg}");
    eprintln!("usage: web [--port PORT] [--antt-dir /path/to/rattle/antt]");
    std::process::exit(2);
}

fn main() {
    let mut port: u16 = 8792;
    let mut antt_dir = env::var("ANTT_DIR").unwrap_or_else(|_| "../rattle/antt".to_string());
    let repo_root = match env::var("REPO_ROOT") {
        Ok(r) => r,
        Err(_) => match env::current_dir() {
            Ok(d) => d.to_string_lossy().to_string(),
            Err(e) => usage_exit(&format!("cannot read the current directory: {e}")),
        },
    };

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                port = args[i + 1]
                    .parse()
                    .unwrap_or_else(|_| usage_exit(&format!("invalid port '{}'", args[i + 1])));
                i += 2;
            }
            "--antt-dir" if i + 1 < args.len() => {
                antt_dir = args[i + 1].clone();
                i += 2;
            }
            other => usage_exit(&format!("unknown argument '{other}'")),
        }
    }

    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr)
        .unwrap_or_else(|e| usage_exit(&format!("cannot listen on {addr}: {e}")));
    let cfg = Arc::new(ServerConfig {
        repo_root,
        antt_dir,
        port,
    });

    println!(
        "parallel-rattle-evm demo running at http://{}/ (local only)",
        addr
    );

    for mut stream in listener.incoming().flatten() {
        let Some(slot) = SlotGuard::try_acquire(&ACTIVE_CONNECTIONS, MAX_CONNECTIONS) else {
            send_json_error(
                &mut stream,
                "503 Service Unavailable",
                "too many open connections",
            );
            continue;
        };
        let cfg_clone = Arc::clone(&cfg);
        // Handlers run the EVM, which needs more stack than the default in debug builds.
        let spawned = thread::Builder::new()
            .stack_size(parallel_rattle_evm::evm::EVM_THREAD_STACK_BYTES)
            .spawn(move || {
                let _slot = slot;
                let mut panic_stream = stream.try_clone().ok();
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_client(stream, cfg_clone)
                }));
                if result.is_err() {
                    if let Some(s) = panic_stream.as_mut() {
                        send_json_error(s, "500 Internal Server Error", "internal error");
                    }
                }
            });
        if let Err(e) = spawned {
            eprintln!("warning: could not spawn a connection thread: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_header_must_name_this_loopback_server() {
        assert!(host_allowed("127.0.0.1:8792", 8792));
        assert!(host_allowed("localhost:8792", 8792));
        assert!(host_allowed("LOCALHOST:8792", 8792));
        assert!(host_allowed("[::1]:8792", 8792));
        assert!(!host_allowed("127.0.0.1:9999", 8792));
        assert!(!host_allowed("evil.example:8792", 8792));
        assert!(!host_allowed("localhost.evil.example:8792", 8792));
        assert!(!host_allowed("", 8792));
    }

    #[test]
    fn post_origin_must_be_this_server() {
        assert!(origin_allowed("http://127.0.0.1:8792", 8792));
        assert!(origin_allowed("http://localhost:8792", 8792));
        assert!(!origin_allowed("https://evil.example", 8792));
        assert!(!origin_allowed("null", 8792));
        assert!(!origin_allowed("http://127.0.0.1:8793", 8792));
    }

    #[test]
    fn overlong_lines_are_refused() {
        let mut ok = std::io::Cursor::new(b"GET / HTTP/1.1\r\n".to_vec());
        assert_eq!(
            read_line_limited(&mut ok).unwrap().as_deref(),
            Some("GET / HTTP/1.1\r\n")
        );
        let mut long = std::io::Cursor::new(vec![b'a'; MAX_LINE_BYTES * 2]);
        assert!(read_line_limited(&mut long).is_err());
        let mut eof = std::io::Cursor::new(Vec::<u8>::new());
        assert_eq!(read_line_limited(&mut eof), Ok(None));
    }
}
