//! Zero-dependency HTTP server for the `parallel-rattle-evm` interactive frontend.
//!
//! Usage:
//!   cargo run --release --bin web -- [--port 8792] [--antt-dir /path/to/rattle/antt]

use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use parallel_rattle_evm::web_api::{
    handle_benchmark, handle_run_block, handle_source_file, handle_verify_proofs,
};

const INDEX_HTML: &str = include_str!("../../web/index.html");

struct ServerConfig {
    repo_root: String,
    antt_dir: String,
}

fn send_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn handle_client(mut stream: TcpStream, cfg: Arc<ServerConfig>) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let target = parts[1];

    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0).min(1024 * 64);
            }
        }
    }

    let mut body_buf = vec![0u8; content_length];
    if content_length > 0 {
        let _ = reader.read_exact(&mut body_buf);
    }
    let body = String::from_utf8_lossy(&body_buf);

    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    match (method, path) {
        ("OPTIONS", _) => {
            let header = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(header.as_bytes());
        }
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
        ("POST", "/api/run-block") => {
            let json = handle_run_block(&body);
            send_response(&mut stream, "200 OK", "application/json", json.as_bytes());
        }
        ("POST", "/api/benchmark") => {
            let json = handle_benchmark(&body);
            send_response(&mut stream, "200 OK", "application/json", json.as_bytes());
        }
        ("POST", "/api/verify-proofs") => {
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
                None => send_response(
                    &mut stream,
                    "404 Not Found",
                    "application/json",
                    br#"{"error":"unknown source file"}"#,
                ),
            }
        }
        _ => {
            send_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                br#"{"error":"not found"}"#,
            );
        }
    }
}

fn main() {
    let mut port: u16 = 8792;
    let mut antt_dir = env::var("ANTT_DIR").unwrap_or_else(|_| "../rattle/antt".to_string());
    let repo_root = env::var("REPO_ROOT")
        .unwrap_or_else(|_| env::current_dir().unwrap().to_string_lossy().to_string());

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse().unwrap_or(8792);
                i += 2;
            }
            "--antt-dir" if i + 1 < args.len() => {
                antt_dir = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }

    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr).expect("failed to bind TCP listener");
    let cfg = Arc::new(ServerConfig {
        repo_root,
        antt_dir,
    });

    println!("parallel-rattle-evm web UI running at http://{}/", addr);

    for stream in listener.incoming().flatten() {
        let cfg_clone = Arc::clone(&cfg);
        thread::spawn(move || handle_client(stream, cfg_clone));
    }
}
