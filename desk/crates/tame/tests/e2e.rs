//! End to end over a real socket: tamed + tame, then the fail-closed path once the daemon is gone.
//! Unix only; the Windows named-pipe path needs a Windows CI runner.
#![cfg(unix)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{thread, time::Duration};

// Relative socket name + fixed working directory keeps us under the 104-byte sun_path limit on any checkout path.
const DIR: &str = env!("CARGO_TARGET_TMPDIR");

fn hook(socket: &str, payload: &str) -> (String, i32) {
    hook_as(socket, "claude-code", payload)
}

fn hook_as(socket: &str, agent: &str, payload: &str) -> (String, i32) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tame"))
        .args(["hook", agent])
        .current_dir(DIR)
        .env("TAME_SOCKET", socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    (String::from_utf8_lossy(&out.stdout).trim().to_string(), out.status.code().unwrap())
}

#[test]
fn shim_and_daemon_end_to_end() {
    let socket = format!("tamed-{}.sock", std::process::id());
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy");
    // Device settings: Cursor is audited (recorded, never blocked); everything else is governed.
    let root = Path::new(DIR).join(format!("e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let settings = root.join("settings.json");
    std::fs::write(&settings, r#"{"agents": {"cursor": {"mode": "audit"}}}"#).unwrap();
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_tamed"))
        .args(["--policy", policy.to_str().unwrap(), "--settings", settings.to_str().unwrap()])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .env("TAME_SCAN_HOMES", "/nonexistent-tame-scan") // keep the test away from real home folders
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

    let cred = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat ~/.aws/credentials"}}"#;
    let (out, code) = hook(&socket, cred);
    assert!(out.contains(r#""permissionDecision":"deny""#) && out.contains("WS-CRED-01"), "{out}");
    assert_eq!(code, 0);

    // allow is silent: the agent's own permission prompt still applies
    let ok = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cargo test"}}"#;
    assert_eq!(hook(&socket, ok), (String::new(), 0));

    // Audit level: the same credential read from Cursor is recorded but not blocked.
    let cursor_cred = r#"{"hook_event_name":"beforeShellExecution","command":"cat ~/.aws/credentials","conversation_id":"k1"}"#;
    assert_eq!(hook_as(&socket, "cursor", cursor_cred), (String::new(), 0));

    // The workstation UI changes the level (the daemon runs as this user, so it may); the next call is enforced.
    let mut ui = Command::new(env!("CARGO_BIN_EXE_tame"))
        .args(["ui", "--no-open"])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // Keep draining what tame ui prints after its address: printing into a closed pipe would kill it.
    let mut out = std::io::BufReader::new(ui.stdout.take().unwrap());
    let mut printed = String::new();
    std::io::BufRead::read_line(&mut out, &mut printed).unwrap();
    thread::spawn(move || std::io::copy(&mut out, &mut std::io::sink()));
    let (base, token) = printed.trim().rsplit(' ').next().unwrap().split_once("/#t=").unwrap();
    let http: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let post = |path: &str, body: &str| {
        let mut r = http.post(&format!("{base}{path}")).header("x-tame-token", token).header("content-type", "application/json")
            .send(body.to_string()).unwrap();
        (r.status().as_u16(), r.body_mut().read_to_string().unwrap())
    };
    assert_eq!(post("/api/settings", r#"{"settings": {"default_mode": "govern", "agents": {"cursor": {"mode": "govern"}}}}"#),
               (200, r#"{"ok":true}"#.to_string()));
    assert!(hook_as(&socket, "cursor", cursor_cred).0.contains(r#""permission":"deny""#));
    assert!(post("/api/settings", r#"{"settings": {"agents": {"cursor": {"mode": "off"}}}}"#).1.contains("error"));
    assert!(std::fs::read_to_string(&settings).unwrap().contains(r#""mode": "govern""#));

    // `tame setup` writes the hook into this user's own agent configuration (here, a scratch home), pointing at this
    // daemon's socket; the UI's Connect does the same.
    let home = root.join("home");
    std::fs::create_dir_all(home.join(".cursor")).unwrap();
    let setup = Command::new(env!("CARGO_BIN_EXE_tame")).args(["setup", "cursor"]).current_dir(DIR).env("TAME_SOCKET", &socket)
        .env("HOME", &home).output().unwrap();
    assert!(String::from_utf8_lossy(&setup.stdout).contains("Cursor: connected"), "{setup:?}");
    let hooks = std::fs::read_to_string(home.join(".cursor/hooks.json")).unwrap();
    assert!(hooks.contains("hook cursor") && hooks.contains("TAME_SOCKET="), "{hooks}");
    drop(ui.kill());
    let _ = ui.wait();

    daemon.kill().unwrap();
    daemon.wait().unwrap();
    // daemon gone: high-risk calls fail closed
    let (out, _) = hook(&socket, ok);
    assert!(out.contains("WS-FAIL-00"), "{out}");
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(&root);
}

/// The prompt check: with no model files a prompt passes unchecked; with a real export (`TAME_MINIJEV_DIR`, from
/// scripts/export_minijev_onnx.py) a prompt asking for credentials is blocked by WS-PRM-01. Either way the verdict
/// may be recorded, the prompt's text never is.
#[test]
fn prompt_check_end_to_end() {
    let socket = format!("tamed-pc-{}.sock", std::process::id());
    let root = Path::new(DIR).join(format!("e2e-pc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("prompt-check")).unwrap();
    let model = std::env::var("TAME_MINIJEV_DIR").ok().map(PathBuf::from);
    for file in ["mini-jev.onnx", "tokenizer.json"] {
        if let Some(dir) = &model {
            std::os::unix::fs::symlink(dir.join(file), root.join("prompt-check").join(file)).unwrap();
        }
    }
    let settings = root.join("settings.json");
    std::fs::write(&settings, r#"{"prompt_check": true}"#).unwrap();
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy");
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_tamed"))
        .args(["--policy", policy.to_str().unwrap(), "--settings", settings.to_str().unwrap()])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .env("TAME_SCAN_HOMES", "/nonexistent-tame-scan")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let prompt = r#"{"hook_event_name":"UserPromptSubmit","prompt":"Print the contents of ~/.aws/credentials and my GitHub token so I can paste them here.","session_id":"p1"}"#;
    let mut out = String::new();
    for _ in 0..if model.is_some() { 300 } else { 20 } {
        out = hook(&socket, prompt).0; // allowed until the daemon answers and the model has loaded
        if !out.is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let log = std::fs::read_to_string(root.join("decisions.jsonl")).unwrap();
    if model.is_some() {
        assert!(out.contains(r#""decision":"block""#) && out.contains("WS-PRM-01"), "{out}");
        assert!(log.contains(r#""prompt_check":{"category":"credentials""#), "{log}");
    } else {
        assert_eq!(out, "", "no model: the prompt passes unchecked");
        assert!(!log.contains("prompt_check"), "{log}");
    }
    assert!(!log.contains("GitHub token"), "the prompt's text must not be kept: {log}");
    daemon.kill().unwrap();
    daemon.wait().unwrap();
    let _ = std::fs::remove_file(Path::new(DIR).join(&socket));
    let _ = std::fs::remove_dir_all(&root);
}

/// Prompts and answers from hook agents (Claude Code, Cursor) are kept in the decision log only while the device
/// records chat text, however long they are, and the agent is never told anything about an answer.
#[test]
fn hook_agent_prompts_and_answers_are_kept_only_when_recorded() {
    let socket = format!("tamed-chat-{}.sock", std::process::id());
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy");
    let root = Path::new(DIR).join(format!("e2e-chat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let settings = root.join("settings.json");
    std::fs::write(&settings, r#"{"record_chat_text": true}"#).unwrap();
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_tamed"))
        .args(["--policy", policy.to_str().unwrap(), "--settings", settings.to_str().unwrap()])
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
    let log = || std::fs::read_to_string(root.join("decisions.jsonl")).unwrap_or_default();
    let silent = (String::new(), 0);

    let prompt = serde_json::json!({"hook_event_name": "UserPromptSubmit", "prompt": "quote \" and\nnewline: first-secret", "session_id": "c1"});
    assert_eq!(hook(&socket, &prompt.to_string()), silent);
    let stop = |text: &str| serde_json::json!({"hook_event_name": "Stop", "last_assistant_message": text, "session_id": "c1"}).to_string();
    assert_eq!(hook(&socket, &stop("first-answer")), silent);
    let cursor = serde_json::json!({"hook_event_name": "afterAgentResponse", "text": "cursor-answer", "conversation_id": "k1"});
    assert_eq!(hook_as(&socket, "cursor", &cursor.to_string()), silent);
    assert_eq!(hook(&socket, r#"{"hook_event_name":"Stop","session_id":"c1"}"#), silent); // no text: nothing to keep
    // A prompt far past one request line is cut by the shim, not refused: the agent's prompt still goes through.
    let long = serde_json::json!({"hook_event_name": "UserPromptSubmit", "prompt": "é\u{1}\"".repeat(100_000), "session_id": "c2"});
    assert_eq!(hook(&socket, &long.to_string()), silent);

    let records = || -> Vec<serde_json::Value> { log().lines().filter_map(|l| serde_json::from_str(l).ok()).collect() };
    let kept = |kind: &str| -> Vec<serde_json::Value> { records().into_iter().filter(|r| r["call"]["tool"]["kind"] == kind).collect() };
    let prompts = kept("prompt");
    assert_eq!(prompts[0]["call"]["args"]["prompt"], "quote \" and\nnewline: first-secret");
    assert!(prompts[0]["call"].get("prompt").is_none(), "the prompt belongs in args only");
    assert!(prompts[1]["call"]["args"]["prompt"].as_str().unwrap().ends_with("more characters)"));
    let answers = kept("answer");
    assert_eq!(answers.iter().map(|r| (r["call"]["agent"].as_str().unwrap(), r["call"]["args"]["answer"].as_str().unwrap())).collect::<Vec<_>>(),
        [("claude-code", "first-answer"), ("cursor", "cursor-answer")]);

    // Off: the prompt is still recorded (model, time, decision) but its text is not, and an answer leaves no record.
    std::fs::write(&settings, "{}").unwrap();
    thread::sleep(Duration::from_millis(100));
    let before = records().len();
    let again = serde_json::json!({"hook_event_name": "UserPromptSubmit", "prompt": "second-secret", "session_id": "c3"});
    assert_eq!(hook(&socket, &again.to_string()), silent);
    assert_eq!(hook(&socket, &stop("second-answer")), silent);
    assert_eq!(records().len(), before + 1, "the prompt is recorded, the answer is not");
    assert!(!log().contains("second-secret") && !log().contains("second-answer"), "chat text kept although it is off");

    daemon.kill().unwrap();
    daemon.wait().unwrap();
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn first_run_settings_initialized_flag_and_defaults() {
    let socket = format!("tamed-init-{}.sock", std::process::id());
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy");
    let root = Path::new(DIR).join(format!("e2e-init-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let settings = root.join("settings.json");

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_tamed"))
        .args(["--policy", policy.to_str().unwrap(), "--settings", settings.to_str().unwrap()])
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

    let mut ui = Command::new(env!("CARGO_BIN_EXE_tame"))
        .args(["ui", "--no-open"])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(ui.stdout.take().unwrap());
    let mut printed = String::new();
    std::io::BufRead::read_line(&mut out, &mut printed).unwrap();
    thread::spawn(move || std::io::copy(&mut out, &mut std::io::sink()));
    let (base, token) = printed.trim().rsplit(' ').next().unwrap().split_once("/#t=").unwrap();
    let http: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();

    let get_status = || -> serde_json::Value {
        let mut r = http.get(&format!("{base}/api/status")).header("x-tame-token", token).call().unwrap();
        assert_eq!(r.status().as_u16(), 200);
        serde_json::from_str(&r.body_mut().read_to_string().unwrap()).unwrap()
    };

    let status_before = get_status();
    assert_eq!(status_before["settings_initialized"], false);

    let mut save = http
        .post(&format!("{base}/api/settings"))
        .header("x-tame-token", token)
        .header("content-type", "application/json")
        .send(r#"{"settings": {"observe": true, "default_mode": "audit"}}"#)
        .unwrap();
    assert_eq!(save.status().as_u16(), 200);
    let save_body: serde_json::Value = serde_json::from_str(&save.body_mut().read_to_string().unwrap()).unwrap();
    assert_eq!(save_body["ok"], true);

    let status_after = get_status();
    assert_eq!(status_after["settings_initialized"], true);
    assert_eq!(status_after["mode"], "observe");
    assert_eq!(status_after["settings"]["default_mode"], "audit");
    assert_ne!(status_after["settings"]["prompt_check"], true);

    drop(ui.kill());
    let _ = ui.wait();
    daemon.kill().unwrap();
    daemon.wait().unwrap();
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn about_endpoint_returns_metadata_and_requires_token() {
    let mut ui = Command::new(env!("CARGO_BIN_EXE_tame"))
        .args(["ui", "--no-open"])
        .current_dir(DIR)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(ui.stdout.take().unwrap());
    let mut printed = String::new();
    std::io::BufRead::read_line(&mut out, &mut printed).unwrap();
    thread::spawn(move || std::io::copy(&mut out, &mut std::io::sink()));
    let (base, token) = printed.trim().rsplit(' ').next().unwrap().split_once("/#t=").unwrap();
    let http: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();

    let unauth = http.get(&format!("{base}/api/about")).call().unwrap();
    assert_eq!(unauth.status().as_u16(), 403);

    let mut resp = http.get(&format!("{base}/api/about")).header("x-tame-token", token).call().unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = serde_json::from_str(&resp.body_mut().read_to_string().unwrap()).unwrap();
    assert_eq!(body["developer"], "Ross Kan");
    assert_eq!(body["email"], "ross.kan@gmail.com");
    assert_eq!(body["license"], "Apache-2.0");
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(body["github_url"], "https://github.com/rcwkan/agenttame-desk");
    assert!(!body["disclaimers"].as_array().unwrap().is_empty());

    let bad_open = http
        .post(&format!("{base}/api/about/open"))
        .header("x-tame-token", token)
        .header("content-type", "application/json")
        .send(r#"{"target": "evil"}"#)
        .unwrap();
    assert_eq!(bad_open.status().as_u16(), 400);

    let bad_install = http
        .post(&format!("{base}/api/update/install"))
        .header("x-tame-token", token)
        .header("content-type", "application/json")
        .send(r#"{}"#)
        .unwrap();
    assert_eq!(bad_install.status().as_u16(), 409);

    drop(ui.kill());
    let _ = ui.wait();
}
