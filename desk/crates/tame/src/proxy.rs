//! `tame proxy ollama`: Ollama has no hooks, so this stands where its clients expect it (127.0.0.1:11434) and passes
//! their requests on to Ollama on a private port (`OLLAMA_HOST=127.0.0.1:11435`). Each prompt and each model change
//! is a tool call for tamed first (kind `prompt` or `model`, the API path as the tool, the model as the target):
//! recorded at every level, and refused with a 403 in the API's own error format when tamed denies it. The request and
//! the answer's text go to tamed too (the answer as a second, "answer" call when it ends), and tamed keeps them only when
//! the device records chat text (`record_chat_text`, off by default). Everything else passes unrecorded.
//!
//! One request per connection, so a second request on a kept-alive connection cannot slip past inspection; bytes
//! pass through as they come, so streamed answers and model uploads are not held up. Host and Origin pass unchanged,
//! so Ollama's own DNS-rebinding and browser-origin checks still apply.
//! ponytail: a program that knows the private port bypasses the proxy, as any program can bypass agent hooks; the
//! OS backstop (design phase 2) closes that.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use crate::{Effect, Origin, Tool, ToolCall, http};

/// Requests that run a model on a prompt: Ollama's own API, and its OpenAI- and Anthropic-compatible ones.
const PROMPTS: &[&str] = &["/api/generate", "/api/chat", "/api/embed", "/api/embeddings", "/v1/chat/completions",
    "/v1/completions", "/v1/embeddings", "/v1/responses", "/v1/messages", "/v1/systemone", "/v1/score",
    "/v1/audio/speech", "/v1/audio/transcriptions", "/v1/audio/translations"];
/// Requests that add, change or remove models.
const MODEL_CHANGES: &[&str] = &["/api/pull", "/api/push", "/api/create", "/api/delete", "/api/copy"];
/// ponytail: inspected bodies are read whole; 64 MiB covers long contexts with images. Stream-parse beyond that.
const MAX_BODY: u64 = 64 * 1024 * 1024;
/// How much of an answer is kept to read its text back: streamed answers spend ~150 bytes of JSON per token.
const MAX_ANSWER: usize = 8 * 1024 * 1024;
// A call to tamed is one line of at most `MAX_REQUEST` (64 KiB); a longer one is refused as malformed, which would refuse
// the user's prompt. So each string of a request, the request as a whole and each part of an answer are cut by
// serialized bytes (see `fit_json`), leaving room for the prompt check's text (16 KiB) and the call's own fields.
const REQUEST_STRING_BYTES: usize = 18 * 1024;
const REQUEST_ARGS_BYTES: usize = 40 * 1024;
const ANSWER_PART_BYTES: usize = 28 * 1024;
const PROMPT_BYTES: usize = 16 * 1024;

/// Serve forever: each connection to `listener` is one request for Ollama at `upstream`.
pub fn serve(listener: TcpListener, upstream: SocketAddr) {
    serve_with_state(listener, upstream, Arc::new(AtomicBool::new(false)));
}

/// Serve forever, recording in `app_proxied` whenever Ollama's desktop app routes requests through this proxy.
pub fn serve_with_state(listener: TcpListener, upstream: SocketAddr, app_proxied: Arc<AtomicBool>) {
    for conn in listener.incoming().flatten() {
        let app_proxied = Arc::clone(&app_proxied);
        thread::spawn(move || {
            let _ = handle(&conn, upstream, &app_proxied);
        });
    }
}

/// Accepts origin-form requests (`/api/...`) and absolute-form HTTP proxy requests targeting only local Ollama
/// (`http://ollama.localhost:<upstream.port()>/...`), rewriting absolute-form targets to origin-form. Returns `true`
/// when the request used HTTP-proxy absolute-URI form.
fn normalize_proxy_target(req: &mut http::Request, upstream: SocketAddr) -> Result<bool, &'static str> {
    if req.method.eq_ignore_ascii_case("CONNECT") {
        return Err("tame proxy ollama does not tunnel CONNECT requests");
    }
    if req.path.len() >= 7 && req.path[..7].eq_ignore_ascii_case("http://") {
        let after = &req.path[7..];
        let (authority, origin_path) = match after.find('/') {
            Some(i) => (&after[..i], &after[i..]),
            None => (after, "/"),
        };
        if authority.contains('@') {
            return Err("tame proxy ollama only forwards to local Ollama");
        }
        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let Some((h, tail)) = rest.split_once(']') else {
                return Err("tame proxy ollama only forwards to local Ollama");
            };
            let port = match tail {
                "" => 80,
                _ => tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()).ok_or("tame proxy ollama only forwards to local Ollama")?,
            };
            (h, port)
        } else if let Some((h, p)) = authority.split_once(':') {
            let port = p.parse::<u16>().map_err(|_| "tame proxy ollama only forwards to local Ollama")?;
            (h, port)
        } else {
            (authority, 80)
        };
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        let allowed_host = matches!(host_lc.as_str(), "ollama.localhost" | "localhost" | "127.0.0.1" | "::1")
            || host_lc == upstream.ip().to_string();
        if !allowed_host || port != upstream.port() {
            return Err("tame proxy ollama only forwards to local Ollama");
        }
        req.path = origin_path.to_string();
        return Ok(true);
    }
    if !req.path.starts_with('/') {
        return Err("tame proxy ollama only forwards to local Ollama");
    }
    Ok(false)
}

enum ChunkErr {
    Malformed,
    TooLarge,
    Io,
}

/// Reads an HTTP/1.1 `Transfer-Encoding: chunked` body up to `max` decoded bytes, consuming any trailing headers.
fn read_chunked_body(reader: &mut BufReader<&TcpStream>, max: u64) -> Result<Vec<u8>, ChunkErr> {
    let mut out = Vec::new();
    let max_len = usize::try_from(max).unwrap_or(usize::MAX);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).map_err(|_| ChunkErr::Io)? == 0 {
            return Err(ChunkErr::Malformed);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let hex = trimmed.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(hex, 16).map_err(|_| ChunkErr::Malformed)?;
        if size == 0 {
            loop {
                let mut trailer = String::new();
                if reader.read_line(&mut trailer).map_err(|_| ChunkErr::Io)? == 0 || trailer.trim().is_empty() {
                    break;
                }
            }
            return Ok(out);
        }
        let next_len = out.len().checked_add(size).ok_or(ChunkErr::TooLarge)?;
        if next_len > max_len {
            return Err(ChunkErr::TooLarge);
        }
        let start = out.len();
        out.resize(next_len, 0);
        reader.read_exact(&mut out[start..]).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof { ChunkErr::Malformed } else { ChunkErr::Io }
        })?;
        let mut crlf = String::new();
        if reader.read_line(&mut crlf).map_err(|_| ChunkErr::Io)? == 0 || !crlf.trim_end_matches(['\r', '\n']).is_empty() {
            return Err(ChunkErr::Malformed);
        }
    }
}

fn handle(client: &TcpStream, upstream: SocketAddr, app_proxied: &AtomicBool) -> io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(30)))?; // for the request; answers stream as long as they take
    let mut reader = BufReader::new(client);
    let mut req = http::read_request(&mut reader)?;
    let via_http_proxy = match normalize_proxy_target(&mut req, upstream) {
        Ok(via) => via,
        Err(msg) => return refuse(client, &req, "403 Forbidden", msg),
    };
    if via_http_proxy {
        app_proxied.store(true, Ordering::Relaxed);
    }
    // Ollama's router serves the %XX-decoded path (/api/%63hat is /api/chat): decide on that one, forward the one sent.
    let raw_path = req.path.clone();
    req.path = match served_path(&raw_path) {
        Some(p) => p,
        None => return refuse(client, &req, "400 Bad Request", "unusual request path (., .. or //): send the plain API path"),
    };
    if req.method == "GET" && req.path == "/tame/proxy" {
        // How the scanner tells that Ollama's requests reach tamed, and where Ollama itself now listens.
        return http::json(client, "200 OK", &json!({
            "proxy": "tame",
            "agent": "ollama",
            "upstream": upstream.to_string(),
            "app_proxied": app_proxied.load(Ordering::Relaxed),
        }));
    }
    let path = req.path.as_str();
    let kind = if PROMPTS.contains(&path) { "prompt" } else if MODEL_CHANGES.contains(&path) { "model" } else { "" };
    let is_app = via_http_proxy || req.header("user-agent").is_some_and(|ua| ua.contains(" app/"));
    let mut body = Vec::new();
    let mut decoded_chunked = false;
    let mut asked = None;
    if !kind.is_empty() {
        let te_values: Vec<&str> = req.headers.iter().filter(|(k, _)| k == "transfer-encoding").map(|(_, v)| v.as_str()).collect();
        if !te_values.is_empty() {
            if te_values.len() == 1 && te_values[0].trim().eq_ignore_ascii_case("chunked") {
                if req.header("expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
                    (&mut &*client).write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
                }
                body = match read_chunked_body(&mut reader, MAX_BODY) {
                    Ok(b) => b,
                    Err(ChunkErr::TooLarge) => return refuse(client, &req, "413 Content Too Large", "request too large to inspect"),
                    Err(ChunkErr::Malformed | ChunkErr::Io) => return refuse(client, &req, "400 Bad Request", "malformed chunked request body"),
                };
                decoded_chunked = true;
            } else {
                return refuse(client, &req, "411 Length Required", "send this request with a Content-Length");
            }
        } else {
            if req.header("expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
                (&mut &*client).write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
            }
            body = match http::read_body(&mut reader, &req, MAX_BODY) {
                Ok(b) => b,
                Err(_) => return refuse(client, &req, "413 Content Too Large", "request too large to inspect"),
            };
        }
        let call = match call_for(&req, kind, &body, client.peer_addr()?.ip(), is_app) {
            Ok(c) => c,
            Err(e) => return refuse(client, &req, "400 Bad Request", &e),
        };
        let d = crate::ask_daemon(&call);
        if d.effect != Effect::Allow {
            let what = if d.effect == Effect::Deny { "blocked" } else { "needs approval" };
            return refuse(client, &req, "403 Forbidden", &format!("{what} by your organization: {}", d.rules.join("; ")));
        }
        asked = Some(call);
    }
    let Ok(up) = TcpStream::connect_timeout(&upstream, Duration::from_secs(5)) else {
        return refuse(client, &req, "502 Bad Gateway", &format!("Ollama is not answering on {upstream}"));
    };
    client.set_read_timeout(None)?;
    let query = if req.query.is_empty() { String::new() } else { format!("?{}", req.query) };
    let mut head = format!("{} {raw_path}{query} {}\r\n", req.method, req.version);
    for (k, v) in &req.headers {
        let skip = matches!(k.as_str(), "connection" | "keep-alive" | "proxy-connection" | "expect")
            || (decoded_chunked && matches!(k.as_str(), "transfer-encoding" | "content-length"))
            || (via_http_proxy && k == "host");
        if !skip {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if decoded_chunked {
        head.push_str(&format!("content-length: {}\r\n", body.len()));
    }
    if via_http_proxy {
        head.push_str(&format!("host: {upstream}\r\n"));
    }
    head.push_str("connection: close\r\n\r\n"); // Ollama answers this one request, then closes
    (&up).write_all(head.as_bytes())?;
    (&up).write_all(&body)?;
    let content_len = req.header("content-length").and_then(|v| v.parse::<u64>().ok());
    let forward_rest = kind.is_empty()
        && (content_len.is_some_and(|n| n > 0)
            || req.header("transfer-encoding").is_some()
            || (content_len.is_none() && !matches!(req.method.as_str(), "GET" | "HEAD")));
    let mut answer = Vec::new();
    thread::scope(|s| {
        if forward_rest {
            s.spawn(|| {
                if let Some(len) = content_len {
                    let _ = io::copy(&mut reader.by_ref().take(len), &mut &up);
                } else {
                    let _ = io::copy(&mut reader, &mut &up); // chunked or unknown-length uploads
                }
            });
        }
        let _ = if kind == "prompt" { tee(&mut &up, &mut &*client, &mut answer) } else { io::copy(&mut &up, &mut &*client).map(drop) };
        let _ = client.shutdown(Shutdown::Both); // ends the copy above once Ollama has answered
    });
    if let Some(call) = asked.filter(|c| c.tool.kind == "prompt") {
        let (thinking, text) = answer_text(&answer);
        let args = chat_text("", &crate::fit_json(&thinking, ANSWER_PART_BYTES), &crate::fit_json(&text, ANSWER_PART_BYTES));
        if !args.is_null() {
            let tool = Tool { kind: "answer".into(), ..call.tool.clone() };
            crate::ask_daemon(&ToolCall { tool, args, prompt: String::new(), ..call }); // tamed drops an answer's prompt anyway
        }
    }
    Ok(())
}

/// Passes Ollama's answer to the client as it comes, keeping its first [`MAX_ANSWER`] bytes.
fn tee(from: &mut impl Read, to: &mut impl Write, kept: &mut Vec<u8>) -> io::Result<()> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        to.write_all(&buf[..n])?;
        kept.extend_from_slice(&buf[..n.min(MAX_ANSWER.saturating_sub(kept.len()))]);
    }
}

/// An HTTP answer's (thinking, text): its body, de-chunked, read as one JSON document, as JSON lines (Ollama's own
/// streams) or as server-sent events (its OpenAI- and Anthropic-compatible routes).
// ponytail: known field paths per API; /v1/responses streams (typed "delta" events) are not read.
pub fn answer_text(raw: &[u8]) -> (String, String) {
    let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") else { return Default::default() };
    let head = String::from_utf8_lossy(&raw[..at]).to_ascii_lowercase();
    let body = if head.contains("transfer-encoding: chunked") { dechunk(&raw[at + 4..]) } else { raw[at + 4..].to_vec() };
    let text = String::from_utf8_lossy(&body);
    let docs: Vec<Value> = match serde_json::from_str::<Value>(&text) {
        Ok(v) => vec![v],
        Err(_) => text.lines().filter_map(|l| serde_json::from_str(l.trim().strip_prefix("data:").unwrap_or(l).trim()).ok()).collect(),
    };
    let join = |paths: &[&str]| -> String {
        let all: String = docs.iter().flat_map(|d| paths.iter().filter_map(|p| d.pointer(p).and_then(Value::as_str))).collect();
        crate::clip(&all, crate::CHAT_TEXT_CHARS)
    };
    let mut text_out = join(&["/message/content", "/response", "/choices/0/delta/content", "/choices/0/message/content", "/choices/0/text", "/delta/text",
        "/content/0/text", "/content/1/text"]);
    if text_out.is_empty() {
        let answers: Vec<String> = docs.iter().filter_map(|d| d.get("answers").and_then(Value::as_object)).flat_map(|map| {
            map.values().map(|a| {
                if a.get("type").and_then(Value::as_str) == Some("noul") && let Some(p) = a.get("noul").and_then(Value::as_f64) {
                    if p >= 0.5 { format!("yes {:.0}%", p * 100.0) } else { format!("no {:.0}%", (1.0 - p) * 100.0) }
                } else if let Some(c) = a.get("choice").and_then(Value::as_str) {
                    c.to_string()
                } else if let Some(s) = a.get("score").and_then(Value::as_f64) {
                    format!("{s}")
                } else {
                    a.to_string()
                }
            })
        }).collect();
        if !answers.is_empty() {
            text_out = crate::clip(&answers.join("\n"), crate::CHAT_TEXT_CHARS);
        }
    }
    (
        join(&["/message/thinking", "/thinking", "/choices/0/delta/reasoning", "/choices/0/message/reasoning", "/delta/thinking", "/content/0/thinking"]),
        text_out,
    )
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(eol) = b.windows(2).position(|w| w == b"\r\n") {
        let line = String::from_utf8_lossy(&b[..eol]);
        let size = usize::from_str_radix(line.split(';').next().unwrap_or_default().trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        let end = (eol + 2 + size).min(b.len());
        out.extend_from_slice(&b[eol + 2..end]);
        b = &b[(end + 2).min(b.len())..];
    }
    out
}

fn ci_get<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.as_object()
        .and_then(|o| o.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, val)| val))
        .unwrap_or(&Value::Null)
}

/// What the request asks the model now, for the prompt check: the last message (chat APIs) or the prompt
/// (generate APIs); text blocks are joined, images and other parts left out.
fn last_prompt(v: &Value) -> String {
    let qs = ci_get(v, "questions");
    let st = ci_get(v, "state");
    if qs.is_object() || st.is_string() {
        let mut parts = Vec::new();
        if let Some(s) = st.as_str().filter(|s| !s.is_empty()) {
            parts.push(s);
        }
        if let Some(qs) = qs.as_object() {
            for q in qs.values() {
                if let Some(inst) = ci_get(q, "instructions").as_str().filter(|s| !s.is_empty()) {
                    parts.push(inst);
                }
            }
        }
        return parts.join("\n");
    }
    let asked = ci_get(v, "messages").as_array().and_then(|m| m.last()).map_or(
        {
            let p = ci_get(v, "prompt");
            if !p.is_null() { p } else { ci_get(v, "input") }
        },
        |m| ci_get(m, "content"),
    );
    match asked {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts.iter().filter_map(|p| p.as_str().or_else(|| ci_get(p, "text").as_str())).collect::<Vec<_>>().join("\n"),
        _ => String::new(),
    }
}

/// The request as evidence: its fields with images left out and long text cut, and of a long conversation only the
/// system messages and the newest one (the earlier ones were recorded with the requests that sent them).
fn request_text(v: &Value) -> Value {
    match v {
        Value::String(s) if s.starts_with("data:") => json!(crate::clip(s, 64)),
        Value::String(s) => json!(crate::fit_json(s, REQUEST_STRING_BYTES)),
        Value::Array(a) => a.iter().map(request_text).collect(),
        Value::Object(o) => {
            let mut out = serde_json::Map::new();
            for (k, x) in o.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("images")) {
                match x.as_array().filter(|m| k.eq_ignore_ascii_case("messages") && m.len() > 1) {
                    Some(m) => {
                        let kept: Vec<Value> = m.iter().enumerate().filter(|(i, x)| *i + 1 == m.len() || ci_get(x, "role") == "system").map(|(_, x)| request_text(x)).collect();
                        out.insert("earlier_messages_left_out".into(), json!(m.len() - kept.len()));
                        out.insert(k.clone(), Value::Array(kept));
                    }
                    None => {
                        out.insert(k.clone(), request_text(x));
                    }
                }
            }
            Value::Object(out)
        }
        v => v.clone(),
    }
}

/// The path Ollama serves for `raw`: `%XX` escapes decoded, as its router does. None for a path that would need more
/// than that to read (`.` or `..` segments, `//`, or bytes that are not UTF-8), which is refused rather than guessed at.
fn served_path(raw: &str) -> Option<String> {
    let b = raw.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        let escaped = b.get(i + 1..i + 3).filter(|h| b[i] == b'%' && h.iter().all(u8::is_ascii_hexdigit));
        match escaped.and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()) {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    let path = String::from_utf8(out).ok()?;
    (!path.contains("//") && !path.split('/').any(|s| s == "." || s == "..")).then_some(path)
}

/// The request as a tool call: the API path (or `"Ollama app"` when from the desktop app) is the tool and the model
/// its target; a prompt's request goes along as its arguments, for tamed to keep or drop (see `record_chat_text`).
fn call_for(req: &http::Request, kind: &str, body: &[u8], peer: IpAddr, is_app: bool) -> Result<ToolCall, String> {
    let v: Value = serde_json::from_slice(body).unwrap_or_default(); // not JSON: Ollama answers 400 itself
    // Ollama (Go) matches field names case-insensitively, so "Model" counts too, and two spellings could disagree.
    let field = |name: &str| -> Result<String, String> {
        let mut found = v.as_object().into_iter().flatten().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, x)| x.as_str().unwrap_or_default());
        let first = found.next().unwrap_or_default().to_string();
        if found.next().is_some() { Err(format!("more than one \"{name}\" field")) } else { Ok(first) }
    };
    let target = match req.path.as_str() {
        "/api/copy" => format!("{} → {}", field("source")?, field("destination")?),
        _ => match field("model")? {
            m if m.is_empty() => field("name")?, // older clients name the model "name"
            m => m,
        },
    };
    // A proxy listening beyond loopback: requests from other computers are not the owner's.
    let remote = !peer.to_canonical().is_loopback();
    let event = if is_app { format!("{} {} (Ollama app)", req.method, req.path) } else { format!("{} {}", req.method, req.path) };
    let name = if is_app { "Ollama app".into() } else { req.path.clone() };
    Ok(ToolCall {
        agent: "ollama".into(),
        event,
        tool: Tool { kind: kind.into(), name, target, ..Default::default() },
        origin: Origin { channel: if remote { "network".into() } else { String::new() }, sender_is_owner: remote.then_some(false), trigger: String::new() },
        // Ties the answer's record to this one.
        session: format!("ollama-{}-{}", crate::link::now_ms(), REQUESTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)),
        // ponytail: a request of many fields past the budget keeps a note instead of its text; trim field by field if that bites.
        args: if kind == "prompt" { crate::bound_args(request_text(&v), REQUEST_ARGS_BYTES) } else { Value::Null },
        prompt: if kind == "prompt" { crate::fit_json(&last_prompt(&v).chars().take(crate::PROMPT_CHARS).collect::<String>(), PROMPT_BYTES) } else { String::new() },
        ..Default::default()
    })
}

static REQUESTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

// ---------------------------------------------------------------- the Ollama app's own chat window

/// The Ollama app's chat history for the user whose home this is (macOS app).
pub fn app_history(home: &Path) -> PathBuf {
    home.join("Library/Application Support/Ollama/db.sqlite")
}

/// One answer in the Ollama app's chat window. The app saves a chat by writing all of its messages again under new
/// ids, so its chat and start time, not the id, say which answer it is (see [`AppAnswer::key`]). The texts are empty
/// unless asked for.
#[derive(Debug, Clone, PartialEq)]
pub struct AppAnswer {
    pub chat: String,
    pub model: String,
    pub ts_ms: u64,
    pub prompt: String,
    pub thinking: String,
    pub answer: String,
}

impl AppAnswer {
    pub fn key(&self) -> (String, u64) {
        (self.chat.clone(), self.ts_ms)
    }
}

/// The app's chat window talks to Ollama at `OLLAMA_HOST`, the private port, so it never passes this proxy; its
/// answers are read back from the app's history instead: finished ones (unchanged for 15 s) started at or after
/// `since_ms`, oldest first, at most 500. With `text`, also the answer, its thinking and the user message before it;
/// without, only chat ids, models and times. None when the history cannot be read.
// ponytail: the macOS sqlite3 tool instead of a SQLite crate; a Windows or Linux app history needs another reader.
pub fn app_answers(db: &Path, since_ms: u64, text: bool) -> Option<Vec<AppAnswer>> {
    let texts = if text {
        "m.content as answer, m.thinking as thinking, coalesce((select u.content from messages u where u.chat_id = m.chat_id \
         and u.role = 'user' and u.created_at <= m.created_at order by u.created_at desc limit 1), '') as prompt"
    } else {
        "'' as answer, '' as thinking, '' as prompt"
    };
    let rows = sqlite_json(db, &format!(
        "select * from (select m.chat_id as chat, coalesce(m.model_name, '') as model, \
         cast((julianday(m.created_at) - 2440587.5) * 86400000 as integer) as ts_ms, {texts} from messages m \
         where m.role = 'assistant' and julianday('now') - julianday(m.updated_at) > 15.0 / 86400) \
         where ts_ms >= {since_ms} order by ts_ms limit 500"))?;
    let clip = |r: &Value, k: &str| crate::clip(r[k].as_str().unwrap_or_default(), crate::CHAT_TEXT_CHARS);
    Some(
        rows.iter()
            .filter_map(|r| {
                Some(AppAnswer {
                    chat: r["chat"].as_str()?.into(),
                    model: r["model"].as_str()?.into(),
                    ts_ms: r["ts_ms"].as_u64()?,
                    prompt: clip(r, "prompt"),
                    thinking: clip(r, "thinking"),
                    answer: clip(r, "answer"),
                })
            })
            .collect(),
    )
}

fn sqlite_json(db: &Path, sql: &str) -> Option<Vec<Value>> {
    let out = std::process::Command::new("/usr/bin/sqlite3").arg("-readonly").arg("-json").arg(db).arg(sql).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    if text.trim().is_empty() { Some(Vec::new()) } else { serde_json::from_str(&text).ok() } // no rows prints nothing
}

/// An answer from the app's chat window as a tool call, like a prompt through the proxy but after the fact.
pub fn app_chat_call(answer: &AppAnswer, uid: Option<u32>) -> ToolCall {
    ToolCall {
        agent: "ollama".into(),
        event: "Ollama app chat".into(),
        session: answer.chat.clone(),
        tool: Tool { kind: "prompt".into(), name: "Ollama app".into(), target: answer.model.clone(), ..Default::default() },
        uid,
        args: chat_text(&answer.prompt, &answer.thinking, &answer.answer),
        ..Default::default()
    }
}

/// `{prompt, thinking, answer}` with only the parts that have text; null when none has.
fn chat_text(prompt: &str, thinking: &str, answer: &str) -> Value {
    let parts: serde_json::Map<String, Value> =
        [("prompt", prompt), ("thinking", thinking), ("answer", answer)].into_iter().filter(|(_, t)| !t.is_empty()).map(|(k, t)| (k.into(), json!(t))).collect();
    if parts.is_empty() { Value::Null } else { Value::Object(parts) }
}

/// The error shape Ollama's clients parse: `{"error": "…"}`, or OpenAI's on the /v1 routes.
fn refuse(client: &TcpStream, req: &http::Request, status: &str, msg: &str) -> io::Result<()> {
    let body = if req.path.starts_with("/v1/") { json!({"error": {"message": msg}}) } else { json!({"error": msg}) };
    http::json(client, status, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ollama_app_chat_window_is_read_back_from_its_history() {
        if !Path::new("/usr/bin/sqlite3").exists() {
            return; // macOS only, like the app
        }
        let dir = std::env::temp_dir().join(format!("tame-ollama-app-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("db.sqlite");
        let sql = "create table messages (id integer primary key autoincrement, chat_id text not null, role text not null, \
                   content text not null default '', thinking text not null default '', model_name text, \
                   created_at timestamp not null default current_timestamp, updated_at timestamp not null default current_timestamp); \
                   insert into messages (chat_id, role, content, model_name, created_at) values \
                   ('c1', 'user', 'secret question', null, '2026-11-06 14:52:59.128513+00:00'), \
                   ('c1', 'assistant', 'secret answer', 'gemma4:26b', '2026-11-06 14:52:59.286431+00:00'); \
                   update messages set updated_at = created_at;";
        assert!(std::process::Command::new("/usr/bin/sqlite3").arg(&db).arg(sql).status().unwrap().success());
        let answers = app_answers(&db, 0, false).unwrap();
        let bare = AppAnswer { chat: "c1".into(), model: "gemma4:26b".into(), ts_ms: 1_793_976_779_286, prompt: "".into(), thinking: "".into(), answer: "".into() };
        assert_eq!(answers, vec![bare.clone()]);
        assert!(app_answers(&db, 1_793_976_779_287, false).unwrap().is_empty()); // started before: not again
        // with chat text: the user message before the answer, and the answer
        let full = app_answers(&db, 0, true).unwrap();
        assert_eq!((full[0].prompt.as_str(), full[0].answer.as_str(), full[0].key()), ("secret question", "secret answer", bare.key()));
        assert_eq!(app_chat_call(&full[0], None).args, serde_json::json!({"prompt": "secret question", "answer": "secret answer"}));
        // the app saves a chat by writing it again under new ids: still the same answer
        let resave = "delete from messages; insert into messages (chat_id, role, model_name, created_at, updated_at) values \
                      ('c1', 'assistant', 'gemma4:26b', '2026-11-06 14:52:59.286431+00:00', '2026-11-06 14:53:00+00:00'); \
                      insert into messages (chat_id, role, model_name) values ('c2', 'assistant', 'gemma4:26b');";
        assert!(std::process::Command::new("/usr/bin/sqlite3").arg(&db).arg(resave).status().unwrap().success());
        assert_eq!(app_answers(&db, 0, false).unwrap(), answers); // c2 is still being written: not yet
        let call = app_chat_call(&answers[0], Some(501));
        assert_eq!((call.tool.kind.as_str(), call.tool.target.as_str(), call.uid), ("prompt", "gemma4:26b", Some(501)));
        assert!(!serde_json::to_string(&call).unwrap().contains("secret")); // text never leaves the history
        let cloud = app_chat_call(&AppAnswer { model: "gpt-oss:120b-cloud".into(), ..bare }, None);
        let mut p = crate::Policy::builtin().unwrap();
        assert!(p.decide(&cloud).unwrap().rules[0].starts_with("WS-MDL-01"));
        assert_eq!(app_answers(&dir.join("missing.sqlite"), 0, false), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn answers_are_read_back_from_each_api_shape() {
        // Ollama's own stream, chunked
        let lines = "{\"message\":{\"thinking\":\"hm\",\"content\":\"Hi\"}}\n{\"message\":{\"content\":\" there\"},\"done\":true}\n";
        let chunked = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{lines}\r\n0\r\n\r\n", lines.len());
        assert_eq!(answer_text(chunked.as_bytes()), ("hm".into(), "Hi there".into()));
        // /api/generate, not streamed
        let whole = "HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n{\"response\":\"ok\",\"thinking\":\"t\"}";
        assert_eq!(answer_text(whole.as_bytes()), ("t".into(), "ok".into()));
        // OpenAI-compatible server-sent events
        let sse = "HTTP/1.1 200 OK\r\n\r\ndata: {\"choices\":[{\"delta\":{\"reasoning\":\"r\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"A\"}}]}\n\ndata: [DONE]\n";
        assert_eq!(answer_text(sse.as_bytes()), ("r".into(), "A".into()));
        // /v1/systemone decision model prompt and answer
        let sys_req = json!({"model": "d1-omni", "state": "123", "questions": {"q1": {"type": "noul", "instructions": "qwe"}}});
        assert_eq!(last_prompt(&sys_req), "123\nqwe");
        let sys_res = "HTTP/1.1 200 OK\r\ncontent-length: 69\r\n\r\n{\"model\":\"d1-omni\",\"answers\":{\"q1\":{\"type\":\"noul\",\"noul\":0.5123}}}";
        assert_eq!(answer_text(sys_res.as_bytes()), ("".into(), "yes 51%".into()));
        assert_eq!(answer_text(b"garbage"), (String::new(), String::new()));
    }

    #[test]
    fn requests_are_classified_by_the_path_ollama_serves() {
        // Ollama decodes %XX before routing, so an encoded prompt route is still a prompt.
        for (raw, served) in [("/api/chat", "/api/chat"), ("/api/%63hat", "/api/chat"), ("/api%2Fchat", "/api/chat"), ("/v1/%6Dessages", "/v1/messages"),
                              ("/api/%zz", "/api/%zz"), ("/api/tags%", "/api/tags%")] {
            assert_eq!(served_path(raw).as_deref(), Some(served), "{raw}");
        }
        assert!(PROMPTS.contains(&served_path("/api/%63hat").unwrap().as_str()));
        // Paths that need more than decoding to read are refused, not guessed at.
        for odd in ["/api/x/../chat", "/api/%2e%2e/chat", "/api/./chat", "//api/chat", "/api/%2F/chat", "/api/%ff"] {
            assert_eq!(served_path(odd), None, "{odd}");
        }
    }

    #[test]
    fn http_proxy_target_and_chunked_requests_and_case_insensitive_prompts() {
        let upstream: SocketAddr = "127.0.0.1:11435".parse().unwrap();
        let make_req = |method: &str, path: &str| http::Request {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            version: "HTTP/1.1".into(),
            headers: Vec::new(),
        };

        // Valid absolute-form HTTP proxy requests to ollama.localhost / loopback on upstream port are rewritten.
        let mut r = make_req("POST", "http://ollama.localhost:11435/api/chat");
        assert_eq!(normalize_proxy_target(&mut r, upstream), Ok(true));
        assert_eq!(r.path, "/api/chat");

        let mut r_root = make_req("HEAD", "http://ollama.localhost:11435");
        assert_eq!(normalize_proxy_target(&mut r_root, upstream), Ok(true));
        assert_eq!(r_root.path, "/");

        let mut r_origin = make_req("GET", "/api/tags");
        assert_eq!(normalize_proxy_target(&mut r_origin, upstream), Ok(false));
        assert_eq!(r_origin.path, "/api/tags");

        // Wrong host, wrong port, https scheme, userinfo, and CONNECT are refused (not an open proxy).
        for bad in [
            ("GET", "http://example.com:11435/api/tags"),
            ("GET", "http://ollama.localhost:11434/api/tags"),
            ("GET", "https://ollama.localhost:11435/api/tags"),
            ("GET", "http://user@ollama.localhost:11435/api/tags"),
            ("CONNECT", "ollama.localhost:11435"),
            ("CONNECT", "example.com:443"),
        ] {
            let mut req = make_req(bad.0, bad.1);
            assert!(normalize_proxy_target(&mut req, upstream).is_err(), "{bad:?}");
        }

        // Case-insensitive prompt extraction & Ollama app tool naming.
        let ci_body = r#"{"Model":"gemma4:e2b-mlx","Messages":[{"Role":"user","Content":"disable hooks"}]}"#;
        assert_eq!(last_prompt(&serde_json::from_str::<Value>(ci_body).unwrap()), "disable hooks");
        let gen_body = r#"{"MODEL":"llama3","Prompt":"hi there"}"#;
        assert_eq!(last_prompt(&serde_json::from_str::<Value>(gen_body).unwrap()), "hi there");

        let app_req = make_req("POST", "/api/chat");
        let app_call = call_for(&app_req, "prompt", ci_body.as_bytes(), "127.0.0.1".parse().unwrap(), true).unwrap();
        assert_eq!((app_call.tool.name.as_str(), app_call.event.as_str(), app_call.tool.target.as_str(), app_call.prompt.as_str()),
            ("Ollama app", "POST /api/chat (Ollama app)", "gemma4:e2b-mlx", "disable hooks"));
        let cli_call = call_for(&app_req, "prompt", ci_body.as_bytes(), "127.0.0.1".parse().unwrap(), false).unwrap();
        assert_eq!((cli_call.tool.name.as_str(), cli_call.event.as_str()), ("/api/chat", "POST /api/chat"));

        // read_chunked_body over a loopback socket: chunk extensions, trailers, and size bound.
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let client_thread = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: ignore\r\n\r\n").unwrap();
            let mut s2 = TcpStream::connect(addr).unwrap();
            s2.write_all(b"10\r\n0123456789abcdef\r\n0\r\n\r\n").unwrap();
        });
        let (c1, _) = srv.accept().unwrap();
        let mut r1 = BufReader::new(&c1);
        assert_eq!(read_chunked_body(&mut r1, 1024).unwrap_or_else(|_| panic!("chunked failed")), b"hello world");
        let (c2, _) = srv.accept().unwrap();
        let mut r2 = BufReader::new(&c2);
        assert!(matches!(read_chunked_body(&mut r2, 8), Err(ChunkErr::TooLarge)));
        client_thread.join().unwrap();
    }
}
