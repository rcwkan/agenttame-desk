//! Minimal HTTP/1.1 for the development AgentTame Hub and the local workstation UI: a bounded request head,
//! Content-Length bodies, Connection: close.
//! ponytail: production serves the device API and console from axum behind Envoy (design A.7).

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;

use serde_json::Value;

/// Locks the browser down to this origin's own files: no inline script, no third-party anything, no framing.
pub const SECURITY_HEADERS: &[(&str, &str)] = &[
    (
        "content-security-policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    ),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("cache-control", "no-store"),
];

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    /// "HTTP/1.1" or "HTTP/1.0", as the client sent it.
    pub version: String,
    /// Lowercase names, trimmed values, in the order sent.
    pub headers: Vec<(String, String)>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// Raw (undecoded) query value; only numeric parameters are used.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.query.split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == name).map(|(_, v)| v))
    }

    /// The Host header names this server by a loopback address: defeats DNS rebinding against local servers.
    pub fn host_is_loopback(&self, port: u16) -> bool {
        let host = self.header("host").unwrap_or_default();
        [format!("127.0.0.1:{port}"), format!("localhost:{port}"), format!("[::1]:{port}")].iter().any(|h| h == host)
    }
}

pub fn read_request(reader: &mut BufReader<&TcpStream>) -> io::Result<Request> {
    let mut head = reader.by_ref().take(16 * 1024); // request line + headers, bounded
    let mut line = String::new();
    head.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        if head.read_line(&mut h)? == 0 || h.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Ok(Request { method, path: path.to_string(), query: query.to_string(), version, headers })
}

/// The request body (Content-Length), refused when it is larger than `max`.
pub fn read_body(reader: &mut BufReader<&TcpStream>, req: &Request, max: u64) -> io::Result<Vec<u8>> {
    let len = req.header("content-length").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    if len > max {
        return Err(io::Error::other("request body too large"));
    }
    let mut body = Vec::new();
    reader.by_ref().take(len).read_to_end(&mut body)?;
    Ok(body)
}

pub fn respond(mut conn: &TcpStream, status: &str, headers: &[(&str, &str)], body: &[u8]) -> io::Result<()> {
    let mut head = format!("HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n", body.len());
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    conn.write_all(head.as_bytes())?;
    conn.write_all(body)
}

pub fn json(conn: &TcpStream, status: &str, value: &Value) -> io::Result<()> {
    json_with_headers(conn, status, &[], value)
}

pub fn json_with_headers(conn: &TcpStream, status: &str, extra: &[(&str, &str)], value: &Value) -> io::Result<()> {
    let mut headers = SECURITY_HEADERS.to_vec();
    headers.push(("content-type", "application/json"));
    headers.extend_from_slice(extra);
    respond(conn, status, &headers, value.to_string().as_bytes())
}

/// Serve one embedded UI file (HTML, CSS or JS) with the security headers.
pub fn asset(conn: &TcpStream, name: &str, body: &str) -> io::Result<()> {
    let kind = match name.rsplit('.').next() {
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        _ => "text/html; charset=utf-8",
    };
    let mut headers = SECURITY_HEADERS.to_vec();
    headers.push(("content-type", kind));
    respond(conn, "200 OK", &headers, body.as_bytes())
}
