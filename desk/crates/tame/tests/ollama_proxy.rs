//! `tame proxy ollama` between a client and a stand-in Ollama, with a real tamed: prompts are decided and recorded with
//! their model (their text only when the device records chat text), cloud models are refused before they reach
//! Ollama, and answers stream through.
#![cfg(unix)]

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::{thread, time::Duration};

use serde_json::Value;

// Relative socket name + fixed working directory keeps us under the 104-byte sun_path limit on any checkout path.
const DIR: &str = env!("CARGO_TARGET_TMPDIR");

const FIRST: &str = "{\"message\":{\"role\":\"assistant\",\"thinking\":\"hmm\",\"content\":\"Hel\"},\"done\":false}\n";
const LAST: &str = "{\"message\":{\"role\":\"assistant\",\"content\":\"lo\"},\"done\":true}\n";

/// A stand-in Ollama. /api/chat streams one NDJSON line, waits for `go`, then sends the last one; everything else
/// gets a small JSON answer. Every request head it receives goes to `seen`.
fn fake_ollama(seen: mpsc::Sender<String>, go: mpsc::Receiver<()>) -> u16 {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    thread::spawn(move || {
        for conn in server.incoming().flatten() {
            let mut reader = BufReader::new(&conn);
            let head: Vec<String> = reader.by_ref().lines().map_while(Result::ok).take_while(|l| !l.is_empty()).collect();
            let len = head.iter().find_map(|h| h.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse().ok()));
            reader.read_exact(&mut vec![0; len.unwrap_or(0)]).unwrap();
            let chat = head.first().is_some_and(|l| l.starts_with("POST /api/chat "));
            seen.send(head.join("\n")).unwrap();
            let mut out = &conn;
            if chat {
                write!(out, "HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\nconnection: close\r\n\r\n{FIRST}").unwrap();
                let _ = go.recv();
                write!(out, "{LAST}").unwrap();
            } else {
                let body = r#"{"models":[]}"#;
                write!(out, "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        }
    });
    port
}

/// Sends raw HTTP bytes through `port`, returning the status line and the buffered reader at the start of the body.
fn send_raw(port: u16, raw: &[u8]) -> (String, BufReader<TcpStream>) {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    conn.write_all(raw).unwrap();
    let mut reader = BufReader::new(conn);
    let mut status = String::new();
    reader.read_line(&mut status).unwrap();
    for line in reader.by_ref().lines().map_while(Result::ok) {
        if line.is_empty() {
            break;
        }
    }
    (status.trim().to_string(), reader)
}

/// One request through the proxy on a kept-alive connection: the status line, and the reader at the start of the body.
fn send(port: u16, method: &str, path: &str, body: &str) -> (String, BufReader<TcpStream>) {
    let req = format!(
        "{method} {path} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nconnection: keep-alive\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    );
    send_raw(port, req.as_bytes())
}

fn rest(mut reader: BufReader<TcpStream>) -> String {
    let mut s = String::new();
    reader.read_to_string(&mut s).unwrap();
    s
}

#[test]
fn ollama_requests_go_through_wgd() {
    let socket = format!("tamed-ollama-{}.sock", std::process::id());
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy");
    let root = Path::new(DIR).join(format!("ollama-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    // No settings file: every AI, Ollama included, is governed.
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_tamed"))
        .args(["--policy", policy.to_str().unwrap(), "--settings", root.join("settings.json").to_str().unwrap()])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .env("TAME_SCAN_HOMES", "/nonexistent-tame-scan")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let path = Path::new(DIR).join(&socket);
    for _ in 0..250 {
        if path.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let ((seen_tx, seen), (go, go_rx)) = (mpsc::channel(), mpsc::channel());
    let upstream = fake_ollama(seen_tx, go_rx);
    let mut proxy = Command::new(env!("CARGO_BIN_EXE_tame"))
        .args(["proxy", "ollama", "--listen", "127.0.0.1:0", "--upstream", &format!("127.0.0.1:{upstream}")])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(proxy.stdout.take().unwrap());
    let mut printed = String::new();
    out.read_line(&mut printed).unwrap();
    thread::spawn(move || io::copy(&mut out, &mut io::sink()));
    let port: u16 = printed.split("on 127.0.0.1:").nth(1).and_then(|r| r.split(',').next()).and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("no port in {printed:?}"));

    // The scanner's way to tell the proxy is in front, and where Ollama itself is.
    let (status, reader) = send(port, "GET", "/tame/proxy", "");
    assert!(status.contains("200") && rest(reader).contains(&format!("127.0.0.1:{upstream}")), "{status}");

    // A local model: allowed, and the answer streams (its first line arrives while Ollama is still writing).
    let (status, mut reader) = send(port, "POST", "/api/chat", r#"{"model":"llama3.2:3b","messages":[{"role":"user","content":"secret plan"}]}"#);
    assert!(status.contains("200"), "{status}");
    let mut first = String::new();
    reader.read_line(&mut first).unwrap();
    assert_eq!(first, FIRST);
    go.send(()).unwrap();
    assert_eq!(rest(reader), LAST);
    let head = seen.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(head.contains("connection: close") && !head.contains("keep-alive"), "{head}"); // one request per connection

    // Cloud models are refused before Ollama sees them, in each API's own error shape. "Model" counts as "model".
    let (status, reader) = send(port, "POST", "/api/chat", r#"{"Model":"gpt-oss:120b-cloud","messages":[]}"#);
    let (status, body) = (status, rest(reader));
    assert!(status.contains("403") && body.contains(r#""error":"blocked by your organization: WS-MDL-01"#), "{status} {body}");
    let (status, reader) = send(port, "POST", "/v1/chat/completions", r#"{"model":"glm-4.6:cloud","messages":[]}"#);
    assert!(status.contains("403") && rest(reader).contains(r#""error":{"message":"blocked by your organization: WS-MDL-01"#));
    let (status, reader) = send(port, "POST", "/api/chat", r#"{"model":"a","MODEL":"gpt-oss:120b-cloud"}"#);
    assert!(status.contains("400") && rest(reader).contains("more than one"), "{status}");
    // Ollama routes the decoded path, so an escaped one (/api/%63hat is /api/chat) is inspected like the plain one, and a
    // path that would need cleaning first is refused.
    let (status, reader) = send(port, "POST", "/api/%63hat", r#"{"model":"gpt-oss:120b-cloud","messages":[]}"#);
    assert!(status.contains("403") && rest(reader).contains("WS-MDL-01"), "{status}");
    let (status, reader) = send(port, "POST", "/api/x/../chat", r#"{"model":"gpt-oss:120b-cloud","messages":[]}"#);
    assert!(status.contains("400") && rest(reader).contains("unusual request path"), "{status}");

    // Reading the model list passes through unrecorded.
    let (status, reader) = send(port, "GET", "/api/tags", "");
    assert!(status.contains("200") && rest(reader).contains("models"));
    assert!(seen.recv_timeout(Duration::from_secs(5)).unwrap().starts_with("GET /api/tags "));
    assert!(seen.try_recv().is_err(), "a refused request reached Ollama");

    // tamed recorded each prompt with its model and decision, newest first, and never the prompt's text.
    let status = Command::new(env!("CARGO_BIN_EXE_tame")).arg("status").current_dir(DIR).env("TAME_SOCKET", &socket).output().unwrap();
    let text = String::from_utf8_lossy(&status.stdout);
    assert!(!text.contains("secret plan") && !text.contains("hmm"), "chat text kept although record_chat_text is off");
    let status: Value = serde_json::from_str(&text).unwrap();
    let calls: Vec<(String, String, String)> = status["decisions"].as_array().unwrap().iter()
        .filter(|d| d["call"]["agent"] == "ollama")
        .map(|d| [&d["call"]["tool"]["name"], &d["call"]["tool"]["target"], &d["decision"]["effect"]].map(|v| v.as_str().unwrap_or_default().to_string()))
        .map(|[name, target, effect]| (name, target, effect))
        .collect();
    let expected = [("/api/chat", "gpt-oss:120b-cloud", "deny"), ("/v1/chat/completions", "glm-4.6:cloud", "deny"), ("/api/chat", "gpt-oss:120b-cloud", "deny"),
                    ("/api/chat", "llama3.2:3b", "allow")];
    assert_eq!(calls, expected.map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string())));

    // With record_chat_text on, the request and the answer (thinking and text, as a second record) are kept.
    std::fs::write(root.join("settings.json"), r#"{"record_chat_text": true}"#).unwrap();
    let (status, mut reader) = send(port, "POST", "/api/chat",
        r#"{"model":"llama3.2:3b","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"old"},{"role":"user","content":"tell me more"}],"images":["AAAA"]}"#);
    assert!(status.contains("200"), "{status}");
    reader.read_line(&mut String::new()).unwrap();
    go.send(()).unwrap();
    rest(reader);
    let mut kept = Vec::new();
    for _ in 0..100 {
        let out = Command::new(env!("CARGO_BIN_EXE_tame")).arg("status").current_dir(DIR).env("TAME_SOCKET", &socket).output().unwrap();
        let status: Value = serde_json::from_slice(&out.stdout).unwrap();
        kept = status["decisions"].as_array().unwrap().iter().filter(|d| d["call"]["args"].is_object()).cloned().collect();
        if kept.len() == 2 {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let [answer, prompt] = &kept[..] else { panic!("expected a prompt and an answer with text: {kept:?}") };
    assert_eq!((prompt["call"]["tool"]["kind"].as_str(), answer["call"]["tool"]["kind"].as_str()), (Some("prompt"), Some("answer")));
    let messages = &prompt["call"]["args"]["messages"];
    assert_eq!((messages[0]["content"].as_str(), messages[1]["content"].as_str()), (Some("be brief"), Some("tell me more")));
    assert_eq!(prompt["call"]["args"]["earlier_messages_left_out"], 1);
    assert!(prompt["call"]["args"].get("images").is_none());
    assert_eq!(answer["call"]["args"], serde_json::json!({"thinking": "hmm", "answer": "Hello"}));
    assert_eq!(answer["call"]["session"], prompt["call"]["session"]);

    proxy.kill().unwrap();
    proxy.wait().unwrap();
    daemon.kill().unwrap();
    daemon.wait().unwrap();
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn ollama_app_http_proxy_and_chunked_requests_are_enforced() {
    let socket = format!("tamed-ollama-app-{}.sock", std::process::id());
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy");
    let root = Path::new(DIR).join(format!("ollama-app-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_tamed"))
        .args(["--policy", policy.to_str().unwrap(), "--settings", root.join("settings.json").to_str().unwrap()])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .env("TAME_SCAN_HOMES", "/nonexistent-tame-scan")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let path = Path::new(DIR).join(&socket);
    for _ in 0..250 {
        if path.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let ((seen_tx, seen), (go, go_rx)) = (mpsc::channel(), mpsc::channel());
    let upstream = fake_ollama(seen_tx, go_rx);
    let mut proxy = Command::new(env!("CARGO_BIN_EXE_tame"))
        .args(["proxy", "ollama", "--listen", "127.0.0.1:0", "--upstream", &format!("127.0.0.1:{upstream}")])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(proxy.stdout.take().unwrap());
    let mut printed = String::new();
    out.read_line(&mut printed).unwrap();
    thread::spawn(move || io::copy(&mut out, &mut io::sink()));
    let port: u16 = printed.split("on 127.0.0.1:").nth(1).and_then(|r| r.split(',').next()).and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("no port in {printed:?}"));

    // 1. Absolute-URI HTTP proxy request from the Ollama desktop app for an allowed local model streams through,
    //    sets app_proxied=true on /tame/proxy, rewrites to origin-form + upstream host, and records "Ollama app".
    let allow_body = r#"{"model":"gemma4:e2b-mlx","messages":[{"role":"user","content":"hello"}]}"#;
    let allow_raw = format!(
        "POST http://ollama.localhost:{upstream}/api/chat HTTP/1.1\r\nhost: ollama.localhost:{upstream}\r\n\
         user-agent: ollama/0.40.16 (arm64 darwin) app/0.40.16 Go/go1.26.10\r\n\
         content-type: application/json\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n{allow_body}",
        allow_body.len()
    );
    let (status, mut reader) = send_raw(port, allow_raw.as_bytes());
    assert!(status.contains("200"), "{status}");
    let mut first = String::new();
    reader.read_line(&mut first).unwrap();
    assert_eq!(first, FIRST);
    go.send(()).unwrap();
    assert_eq!(rest(reader), LAST);
    let head = seen.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(head.starts_with("POST /api/chat HTTP/1.1\n"), "{head}");
    assert!(head.to_ascii_lowercase().contains(&format!("host: 127.0.0.1:{upstream}")), "{head}");

    let (status, reader) = send(port, "GET", "/tame/proxy", "");
    assert!(status.contains("200") && rest(reader).contains("\"app_proxied\":true"));

    // 2. Cloud model requested via Ollama desktop app HTTP proxy is refused with 403 and never reaches upstream.
    let deny_body = r#"{"model":"gpt-oss:120b-cloud","messages":[{"role":"user","content":"hi"}]}"#;
    let deny_raw = format!(
        "POST http://ollama.localhost:{upstream}/api/chat HTTP/1.1\r\nhost: ollama.localhost:{upstream}\r\n\
         user-agent: ollama/0.40.16 (arm64 darwin) app/0.40.16 Go/go1.26.10\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{deny_body}",
        deny_body.len()
    );
    let (status, reader) = send_raw(port, deny_raw.as_bytes());
    let body = rest(reader);
    assert!(status.contains("403") && body.contains(r#""error":"blocked by your organization: WS-MDL-01"#), "{status} {body}");
    assert!(seen.try_recv().is_err(), "refused app request reached Ollama");

    // 3. Arbitrary proxy targets and CONNECT tunnels are refused with 403.
    let (status, _) = send_raw(port, b"GET http://example.com/api/tags HTTP/1.1\r\nhost: example.com\r\n\r\n");
    assert!(status.contains("403"), "{status}");
    let (status, _) = send_raw(port, b"CONNECT example.com:443 HTTP/1.1\r\nhost: example.com:443\r\n\r\n");
    assert!(status.contains("403"), "{status}");
    assert!(seen.try_recv().is_err(), "disallowed proxy request reached Ollama");

    // 4. Chunked requests are decoded, enforced, and rewritten with Content-Length upstream.
    let chunk_ok_raw = format!(
        "POST /api/chat HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\ncontent-type: application/json\r\n\
         transfer-encoding: chunked\r\n\r\n{:x}\r\n{allow_body}\r\n0\r\n\r\n",
        allow_body.len()
    );
    let (status, mut reader) = send_raw(port, chunk_ok_raw.as_bytes());
    assert!(status.contains("200"), "{status}");
    reader.read_line(&mut String::new()).unwrap();
    go.send(()).unwrap();
    rest(reader);
    let head = seen.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(!head.to_ascii_lowercase().contains("transfer-encoding:"), "{head}");
    assert!(head.to_ascii_lowercase().contains(&format!("content-length: {}", allow_body.len())), "{head}");

    let chunk_deny_raw = format!(
        "POST /api/chat HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\ncontent-type: application/json\r\n\
         transfer-encoding: chunked\r\n\r\n{:x}\r\n{deny_body}\r\n0\r\n\r\n",
        deny_body.len()
    );
    let (status, reader) = send_raw(port, chunk_deny_raw.as_bytes());
    assert!(status.contains("403") && rest(reader).contains("WS-MDL-01"), "{status}");
    assert!(seen.try_recv().is_err(), "refused chunked request reached Ollama");

    // Verify enforced decisions recorded in tamed for Ollama app vs CLI/API.
    let out = Command::new(env!("CARGO_BIN_EXE_tame")).arg("status").current_dir(DIR).env("TAME_SOCKET", &socket).output().unwrap();
    let status_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let app_deny = status_json["decisions"].as_array().unwrap().iter().find(|d| {
        d["call"]["agent"] == "ollama"
            && d["call"]["event"] == "POST /api/chat (Ollama app)"
            && d["call"]["tool"]["name"] == "Ollama app"
            && d["call"]["tool"]["target"] == "gpt-oss:120b-cloud"
            && d["decision"]["effect"] == "deny"
            && d["mode"] == "enforce"
    });
    assert!(app_deny.is_some(), "missing enforced Ollama app deny record: {}", status_json["decisions"]);

    proxy.kill().unwrap();
    proxy.wait().unwrap();
    daemon.kill().unwrap();
    daemon.wait().unwrap();
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(&root);
}

/// A stand-in Ollama answering every request with one long thinking-model answer (non-ASCII, so it is wide in bytes).
fn long_answer_ollama() -> u16 {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    thread::spawn(move || {
        for conn in server.incoming().flatten() {
            let mut reader = BufReader::new(&conn);
            let head: Vec<String> = reader.by_ref().lines().map_while(Result::ok).take_while(|l| !l.is_empty()).collect();
            let len = head.iter().find_map(|h| h.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse().ok()));
            reader.read_exact(&mut vec![0; len.unwrap_or(0)]).unwrap();
            let body = serde_json::json!({"message": {"role": "assistant", "thinking": "é".repeat(30_000), "content": "ü".repeat(30_000)}, "done": true}).to_string();
            write!(&conn, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    port
}

/// A prompt or answer longer than one request to tamed (64 KiB) still goes through and is kept, cut and said so: it is
/// neither refused nor lost as a malformed request.
#[test]
fn long_chats_are_kept_cut_not_refused() {
    let socket = format!("tamed-ollama-long-{}.sock", std::process::id());
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy");
    let root = Path::new(DIR).join(format!("ollama-long-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("settings.json"), r#"{"record_chat_text": true}"#).unwrap();
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_tamed"))
        .args(["--policy", policy.to_str().unwrap(), "--settings", root.join("settings.json").to_str().unwrap()])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .env("TAME_SCAN_HOMES", "/nonexistent-tame-scan")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let path = Path::new(DIR).join(&socket);
    for _ in 0..250 {
        if path.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let upstream = long_answer_ollama();
    let mut proxy = Command::new(env!("CARGO_BIN_EXE_tame"))
        .args(["proxy", "ollama", "--listen", "127.0.0.1:0", "--upstream", &format!("127.0.0.1:{upstream}")])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(proxy.stdout.take().unwrap());
    let mut printed = String::new();
    out.read_line(&mut printed).unwrap();
    thread::spawn(move || io::copy(&mut out, &mut io::sink()));
    let port: u16 = printed.split("on 127.0.0.1:").nth(1).and_then(|r| r.split(',').next()).and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("no port in {printed:?}"));

    let big = "a".repeat(33_000);
    let request = serde_json::json!({"model": "llama3.2:3b", "messages": [{"role": "system", "content": big}, {"role": "user", "content": big}]}).to_string();
    let (status, reader) = send(port, "POST", "/api/chat", &request);
    assert!(status.contains("200"), "a long request was refused: {status}");
    rest(reader);

    let log = root.join("decisions.jsonl");
    let mut answer = Value::Null;
    for _ in 0..100 {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(!text.contains("WS-FAIL-02"), "a record was refused as malformed: {text:.300}");
        answer = text.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).find(|r| r["call"]["tool"]["kind"] == "answer").unwrap_or(Value::Null);
        if !answer.is_null() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let args = &answer["call"]["args"];
    assert!(args["thinking"].as_str().is_some_and(|t| t.starts_with('é') && t.ends_with("more characters)")), "{args:.300}");
    assert!(args["answer"].as_str().is_some_and(|t| t.starts_with('ü')));
    let prompt = std::fs::read_to_string(&log).unwrap().lines().filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|r| r["call"]["tool"]["kind"] == "prompt").expect("the prompt was recorded");
    assert!(prompt["call"]["args"].is_object() || prompt["call"]["args"].as_str().is_some_and(|s| s.contains("too large")), "{:.300}", prompt["call"]["args"]);

    proxy.kill().unwrap();
    proxy.wait().unwrap();
    daemon.kill().unwrap();
    daemon.wait().unwrap();
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(&root);
}
