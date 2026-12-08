//! The AgentTame Hub link end to end: tamehub signs and serves bundles, tamed verifies and hot-swaps them, rejects a
//! tampered one, and uploads OTLP evidence stamped with device and policy revision. Unix only (socket transport).
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

const DIR: &str = env!("CARGO_TARGET_TMPDIR");

/// Kills the child even when an assertion fails, so no daemon outlives the test.
struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn tamehub(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_tamehub")).args(args).output().unwrap();
    assert!(out.status.success(), "tamehub {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn hook(socket: &str, command: &str) -> String {
    let payload = json!({"hook_event_name": "PreToolUse", "session_id": "s-cc", "tool_name": "Bash", "tool_input": {"command": command}});
    hook_as(socket, "claude-code", payload)
}

fn hook_as(socket: &str, agent: &str, payload: Value) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tame"))
        .args(["hook", agent])
        .current_dir(DIR)
        .env("TAME_SOCKET", socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload.to_string().as_bytes()).unwrap();
    String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
}

/// The first line a child prints. The rest is drained in the background: a child that prints into a closed pipe
/// dies of it, and under parallel tests that race is real.
fn first_line(out: impl std::io::Read + Send + 'static) -> String {
    let mut reader = BufReader::new(out);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    thread::spawn(move || std::io::copy(&mut reader, &mut std::io::sink()));
    line
}

/// Each local console's one-time key, by `host:port`, as its `tamehub serve` printed it (see [`cc_banner`]).
static CONSOLE_KEYS: std::sync::Mutex<std::collections::BTreeMap<String, String>> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// A local `tamehub serve`'s address, from the first of its two banner lines; the second ends in `#t=<key> (...)`, the key
/// [`console_agent`] sends. The rest of the output is drained in the background, as in [`first_line`].
fn cc_banner(out: impl std::io::Read + Send + 'static) -> String {
    let mut reader = BufReader::new(out);
    let (mut listening, mut console) = (String::new(), String::new());
    reader.read_line(&mut listening).unwrap();
    reader.read_line(&mut console).unwrap();
    thread::spawn(move || std::io::copy(&mut reader, &mut std::io::sink()));
    let url = listening.trim().rsplit(' ').next().unwrap().to_string();
    let key = console.split("#t=").nth(1).and_then(|k| k.split_whitespace().next()).unwrap_or_else(|| panic!("no console key in {console:?}"));
    CONSOLE_KEYS.lock().unwrap().insert(url.trim_start_matches("http://").to_string(), key.to_string());
    url
}

/// An HTTP agent that sends a local console's key with every `/api/` request to it, as the console page does.
fn console_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .middleware(|mut req: ureq::http::Request<ureq::SendBody>, next: ureq::middleware::MiddlewareNext| {
            let host = req.uri().authority().map(|a| a.to_string()).unwrap_or_default();
            let key = CONSOLE_KEYS.lock().unwrap().get(&host).cloned().filter(|_| req.uri().path().starts_with("/api/"));
            if let Some(key) = key {
                req.headers_mut().insert("x-tame-session", key.parse().unwrap());
            }
            next.handle(req)
        })
        .build()
        .into()
}

fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..200 {
        if ready() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {what}");
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn bundles_down_evidence_up() {
    let root = Path::new(DIR).join(format!("cc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy");
    let (key, bundles, evidence, state) = (root.join("signing.pk8"), root.join("bundles"), root.join("evidence.jsonl"), root.join("state"));

    // AgentTame Hub: key, revision 1, server on an ephemeral port.
    let public_key = tamehub(&["keygen", s(&key)]);
    tamehub(&["publish", "--key", s(&key), "--policy", s(&policy), "--bundles", s(&bundles)]);
    let mut cc = Command::new(env!("CARGO_BIN_EXE_tamehub"))
        .args(["serve", "--listen", "127.0.0.1:0", "--bundles", s(&bundles), "--evidence", s(&evidence)])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let url = cc_banner(cc.stderr.take().unwrap());
    let _cc = Kill(cc);

    // A home with OpenClaw installed, gateway exposed to the network and a Telegram channel; scanned instead of
    // the real homes on this machine.
    let home = root.join("home");
    fs::create_dir_all(home.join(".openclaw/credentials/telegram")).unwrap();
    fs::write(home.join(".openclaw/openclaw.json"), r#"{"gateway": {"bind": "lan"}}"#).unwrap();

    // Agent linked to it; the repo policy is only the bootstrap.
    let config = root.join("agent.json");
    fs::write(&config, json!({"control_center": url, "bundle_public_key": public_key, "state_dir": state,
        "device_id": "test-device", "poll_seconds": 1, "flush_seconds": 1}).to_string()).unwrap();
    let socket = format!("cc-{}.sock", std::process::id());
    let tamed = Command::new(env!("CARGO_BIN_EXE_tamed"))
        .args(["--config", s(&config), "--policy", s(&policy), "--settings", s(&root.join("settings.json"))])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .env("TAME_SCAN_HOMES", &home)
        .env("TAME_SCAN_SECONDS", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _wgd = Kill(tamed);
    let lkg = state.join("bundle.lkg");
    wait_until("revision 1 to activate", || lkg.exists() && Path::new(DIR).join(&socket).exists());
    assert!(hook(&socket, "cat ~/.aws/credentials").contains("WS-CRED-01"));

    // Revision 2 adds a rule; the agent hot-swaps it within a poll, no restart.
    let policy2 = root.join("policy2");
    fs::create_dir_all(&policy2).unwrap();
    fs::copy(policy.join("data.json"), policy2.join("data.json")).unwrap();
    let rule = "\nask contains \"WS-TEST-02: cargo needs approval\" if {\n\tinput.tool.kind == \"shell\"\n\tstartswith(input.tool.command, \"cargo\")\n}\n";
    fs::write(policy2.join("toolcall.rego"), fs::read_to_string(policy.join("toolcall.rego")).unwrap() + rule).unwrap();
    tamehub(&["publish", "--key", s(&key), "--policy", s(&policy2), "--bundles", s(&bundles)]);
    wait_until("revision 2 to take effect", || hook(&socket, "cargo build").contains("WS-TEST-02"));

    // Revision 3 edited after signing: rejected, revision 2 stays in force and on disk.
    let current = bundles.join("current.bundle");
    let signed = fs::read_to_string(&current).unwrap();
    fs::write(&current, signed.replace("\"revision\":2", "\"revision\":3").replace("WS-TEST-02", "WS-TEST-XX")).unwrap();
    thread::sleep(Duration::from_millis(2500)); // at least two polls
    assert!(hook(&socket, "cargo build").contains("WS-TEST-02"));
    assert!(fs::read_to_string(&lkg).unwrap().contains("\"revision\":2"));

    // Evidence reached the AgentTame Hub as OTLP, attributed to the device and the policy revision.
    wait_until("evidence upload", || fs::read_to_string(&evidence).is_ok_and(|e| e.contains("WS-TEST-02")));
    let records: Vec<Value> = fs::read_to_string(&evidence).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let cred = records.iter().find(|r| r["attributes"]["tame.decision.rules"].to_string().contains("WS-CRED-01")).unwrap();
    assert_eq!(cred["resource"]["device.id"], "test-device");
    assert_eq!(cred["attributes"]["tame.policy.revision"], "1");
    assert_eq!(cred["severity"], "WARN");
    assert!(cred["attributes"]["user.id"].is_string()); // kernel-reported uid, int64 encoded as an OTLP string

    // Agentic AI. The inventory reached the AgentTame Hub: OpenClaw, ungoverned, gateway exposed, on Telegram.
    wait_until("agent inventory upload", || fs::read_to_string(&evidence).is_ok_and(|e| e.contains("OC-GW-EXPOSED")));
    let inventory: Value = fs::read_to_string(&evidence).unwrap().lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .find(|r| r["body"]["event"] == "tame.inventory").unwrap();
    let openclaw = inventory["body"]["inventory"].as_array().unwrap().iter().find(|a| a["agent"] == "openclaw").unwrap();
    assert_eq!((openclaw["hooked"].as_bool(), openclaw["channels"].clone()), (Some(false), json!(["telegram"])));
    assert_eq!(openclaw["mode"], "govern"); // no settings file: every agent is governed
    // A Telegram message from someone other than the owner cannot drive a shell command through OpenClaw.
    let blocked = hook_as(&socket, "openclaw", json!({"hook_event_name": "before_tool_call", "tool_name": "exec",
        "tool_input": {"command": "ls"}, "channel": "telegram", "sender_is_owner": false}));
    assert!(blocked.contains(r#""block":true"#) && blocked.contains("WS-AGT-02"), "{blocked}");

    // UI surfaces. `tame status`: live revision, agents in this user's home, and this user's own decisions.
    let out = Command::new(env!("CARGO_BIN_EXE_tame")).arg("status").current_dir(DIR).env("TAME_SOCKET", &socket).output().unwrap();
    let status: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status["policy"]["revision"], 2);
    assert_eq!(status["device_id"], "test-device");
    assert!(status["agents"].as_array().unwrap().iter().any(|a| a["agent"] == "openclaw"));
    assert!(status["decisions"].as_array().unwrap().iter().any(|d| d.to_string().contains("WS-TEST-02")));

    // AgentTame Hub console APIs: the check-in carries the running revision; spoofed Host headers are refused.
    let http = console_agent();
    let get = |url: &str, host: Option<&str>| {
        let mut req = http.get(url);
        if let Some(h) = host {
            req = req.header("host", h);
        }
        let mut resp = req.call().unwrap();
        (resp.status().as_u16(), resp.body_mut().read_to_string().unwrap())
    };
    let (code, devices) = get(&format!("{url}/api/devices"), None);
    assert_eq!(code, 200);
    let devices: Value = serde_json::from_str(&devices).unwrap();
    assert_eq!((devices[0]["device_id"].as_str(), devices[0]["revision"].as_u64()), (Some("test-device"), Some(2)));
    assert_eq!(get(&format!("{url}/api/evidence?after=0"), Some("evil.example")).0, 403);
    assert_eq!(get(&format!("{url}/"), None).0, 200);
    // Loopback is not enough: any local process, the AI agents it governs included, needs the console's one-time key.
    let plain: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let keyless = |path: &str, key: &str| {
        let mut resp = plain.get(&format!("{url}{path}")).header("x-tame-session", key).call().unwrap();
        (resp.status().as_u16(), serde_json::from_str::<Value>(&resp.body_mut().read_to_string().unwrap()).unwrap_or_default())
    };
    for path in ["/api/devices", "/api/evidence?after=0", "/api/draft"] {
        assert_eq!(keyless(path, "").0, 401, "{path}");
        assert_eq!(keyless(path, "0123456789abcdef0123456789abcdef").0, 401, "{path}");
    }
    let (code, session) = keyless("/api/auth/session", "");
    assert_eq!((code, &session["authenticated"], &session["mode"]), (200, &json!(false), &json!("local")));

    // `tame ui`: status needs the one-time token from the printed URL.
    let mut ui = Command::new(env!("CARGO_BIN_EXE_tame"))
        .args(["ui", "--no-open"])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let printed = first_line(ui.stdout.take().unwrap());
    let _ui = Kill(ui);
    let page = printed.trim().rsplit(' ').next().unwrap();
    let (base, token) = page.split_once("/#t=").unwrap();
    let mut with_token = http.get(&format!("{base}/api/status")).header("x-tame-token", token).call().unwrap();
    assert_eq!(with_token.status().as_u16(), 200);
    assert!(with_token.body_mut().read_to_string().unwrap().contains("\"revision\":2"));
    assert_eq!(get(&format!("{base}/api/status"), None).0, 403); // no token
    assert_eq!(get(&format!("{base}/"), None).0, 200);

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_file(Path::new(DIR).join(&socket));
}

/// Settings end to end: a standalone device sets its own policy, links from the Workstation UI with the Control
/// Center's enrollment code, the console assigns a rule set and publishes it, the device enforces it, keeps enforcing
/// it with the AgentTame Hub offline across a restart, and unlinking brings the local policy back.
#[test]
fn link_from_settings_and_assign_rule_sets() {
    let root = Path::new(DIR).join(format!("settings-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("home")).unwrap();
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy");

    let mut cc = Command::new(env!("CARGO_BIN_EXE_tamehub"))
        .args(["serve", "--listen", "127.0.0.1:0", "--data", s(&root.join("cc"))])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let url = cc_banner(cc.stderr.take().unwrap());
    let _cc = Kill(cc);

    let socket = format!("st-{}.sock", std::process::id());
    let start_wgd = || {
        Kill(Command::new(env!("CARGO_BIN_EXE_tamed"))
            .args(["--policy", s(&policy), "--settings", s(&root.join("settings.json"))])
            .current_dir(DIR)
            .env("TAME_SOCKET", &socket)
            .env("TAME_SCAN_HOMES", root.join("home"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap())
    };
    let tamed = start_wgd();
    wait_until("tamed socket", || Path::new(DIR).join(&socket).exists());
    let mut ui = Command::new(env!("CARGO_BIN_EXE_tame")).args(["ui", "--no-open"]).current_dir(DIR).env("TAME_SOCKET", &socket)
        .stdout(Stdio::piped()).spawn().unwrap();
    let printed = first_line(ui.stdout.take().unwrap());
    let _ui = Kill(ui);
    let (base, token) = printed.trim().rsplit(' ').next().unwrap().split_once("/#t=").unwrap();

    let http = console_agent();
    let send = |url: String, body: Value, headers: &[(&str, &str)]| {
        let mut req = http.post(&url).header("content-type", "application/json");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut resp = req.send(body.to_string()).unwrap();
        (resp.status().as_u16(), serde_json::from_str::<Value>(&resp.body_mut().read_to_string().unwrap()).unwrap_or_default())
    };
    let get = |url: String, headers: &[(&str, &str)]| {
        let mut req = http.get(&url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        serde_json::from_str::<Value>(&req.call().unwrap().body_mut().read_to_string().unwrap()).unwrap()
    };
    let ui_post = |path: &str, body: Value| send(format!("{base}{path}"), body, &[("x-tame-token", token)]).1;
    let status = || get(format!("{base}/api/status"), &[("x-tame-token", token)]);
    let curl = || hook(&socket, "curl https://x.example");
    assert!(curl().contains(r#""permissionDecision":"ask""#)); // standalone: the local Standard rule set

    // Standalone, the device writes its own policy: a rule set that blocks outbound transfers, and a protected path.
    let own = json!({"default_ruleset": "lab", "policy": {"rulesets": {"lab": {"name": "Lab", "rules": {"WS-NET-03": "deny"}}},
                     "sensitive_path_prefixes": ["~/lab-secrets/"]}});
    assert_eq!(ui_post("/api/settings", json!({"settings": own}))["ok"], true);
    assert!(curl().contains(r#""permissionDecision":"deny""#));
    assert!(hook(&socket, "cat ~/lab-secrets/key").contains("WS-CRED-01"));
    assert!(!hook(&socket, "cat ~/.ssh/id_ed25519").contains("WS-CRED-01")); // its own list, in place of the policy's
    assert_eq!(status()["rulesets"], own["policy"]["rulesets"]);
    let bad = json!({"settings": {"policy": {"rulesets": {"x": {"name": "X", "rules": {"WS-NET-03": "block"}}}}}});
    assert!(ui_post("/api/settings", bad)["error"].as_str().unwrap().contains("deny, ask or off")); // refused, not saved
    assert_eq!(ui_post("/api/settings", json!({"settings": {}}))["ok"], true); // back to the local policy's
    assert!(curl().contains(r#""permissionDecision":"ask""#));

    // The enrollment code is the console's address and its signing key. A wrong key is refused before anything is saved.
    let bundle = get(format!("{url}/api/bundle"), &[]);
    let key = bundle["public_key"].as_str().unwrap();
    let other = "04".to_string() + &"11".repeat(64);
    assert!(ui_post("/api/link", json!({"code": format!("{url}#{other}")}))["error"].as_str().unwrap().contains("different key"));
    assert!(!root.join("link.json").exists());
    let linked = ui_post("/api/link", json!({"code": format!("{url}/#{key}"), "device_id": "lab-1", "poll_seconds": 1, "flush_seconds": 1}));
    assert_eq!((linked["ok"].as_bool(), linked["revision"].as_u64()), (Some(true), Some(1)), "{linked}");
    assert_eq!(status()["policy"]["revision"], 1); // the policy the link was checked with applies at once
    let st = status();
    assert_eq!((st["device_id"].as_str(), st["link"]["key_fingerprint"].clone()), (Some("lab-1"), bundle["key_fingerprint"].clone()));
    assert!(root.join("link.json").exists());

    // The console assigns a stricter rule set to Claude Code and publishes it. Its changes need the console's header.
    let mut data = get(format!("{url}/api/draft"), &[])["data"].clone();
    data["rulesets"]["lab"] = json!({"name": "Lab", "rules": {"WS-NET-03": "deny"}});
    data["agents"]["claude-code"]["ruleset"] = json!("lab");
    assert_eq!(send(format!("{url}/api/draft"), json!({"data": data}), &[]).0, 403);
    assert_eq!(send(format!("{url}/api/draft"), json!({"data": data}), &[("x-tame-console", "1")]), (200, json!({"ok": true})));
    assert!(get(format!("{url}/api/draft"), &[])["changed"].as_bool().unwrap());
    assert_eq!(send(format!("{url}/api/publish"), json!({}), &[("x-tame-console", "1")]).1["revision"], 2);
    wait_until("the lab rule set to apply", || curl().contains(r#""permissionDecision":"deny""#));
    assert!(curl().contains("WS-NET-03"));
    assert_eq!(status()["catalog"]["claude-code"]["ruleset"], "lab");
    // Linked, the organization's assignment wins over the device's own choice.
    ui_post("/api/settings", json!({"settings": {"agents": {"claude-code": {"ruleset": "essentials"}}}}));
    assert_eq!(status()["catalog"]["claude-code"]["ruleset"], "lab");

    // The console manages device settings too: observe only, a week of history, Claude Code at audit. A wrong value
    // is refused before it is saved.
    data["device"] = json!({"observe": "yes"});
    assert!(send(format!("{url}/api/draft"), json!({"data": data}), &[("x-tame-console", "1")]).1["error"].as_str().unwrap().contains("observe must be true or false"));
    data["device"] = json!({"observe": true, "history_days": 7, "agents": {"claude-code": {"mode": "audit"}}});
    assert_eq!(send(format!("{url}/api/draft"), json!({"data": data}), &[("x-tame-console", "1")]), (200, json!({"ok": true})));
    assert_eq!(send(format!("{url}/api/publish"), json!({}), &[("x-tame-console", "1")]).1["revision"], 3);
    wait_until("the managed settings", || status()["managed"].as_array().is_some_and(|m| m.len() == 3));
    let st = status();
    assert_eq!((st["mode"].as_str(), st["settings_in_force"]["history_days"].as_u64(), st["catalog"]["claude-code"]["mode"].as_str()),
               (Some("observe"), Some(7), Some("audit")));
    assert!(st["settings"]["observe"].is_null() && st["settings"]["history_days"].is_null()); // the device's own file is untouched
    assert_eq!(curl(), ""); // observe only: recorded with what policy decided, nothing enforced
    // The decision log behind the reports has it, with the decision policy would have made.
    let logged = ui_post("/api/history", json!({"days": 1}));
    assert!(logged["records"].as_array().unwrap().iter().any(|r| r["mode"] == "observe" && r["decision"]["effect"] == "deny"), "{logged}");
    assert!(root.join("decisions.jsonl").exists());

    // The AgentTame Hub goes offline and tamed restarts: the device still enforces revision 3, managed settings and all.
    drop(_cc);
    drop(tamed);
    let _wgd = start_wgd();
    wait_until("tamed back on revision 3", || status()["policy"]["revision"] == 3);
    let st = status();
    assert_eq!((st["mode"].as_str(), st["managed"].as_array().map(Vec::len)), (Some("observe"), Some(3)));
    wait_until("the link to show offline", || status()["link"]["status"]["last_poll"].as_str().is_some_and(|p| p.starts_with("error")));

    // Unlinked: the local policy is back, and so is the device's own rule set choice.
    assert_eq!(ui_post("/api/unlink", json!({}))["ok"], true);
    let st = status();
    assert_eq!((st["policy"]["revision"].as_u64(), st["link"].is_null()), (Some(0), true));
    assert_eq!((st["mode"].as_str(), st["managed"].clone()), (Some("enforce"), json!([]))); // the device's own settings again
    assert!(!root.join("link.json").exists());
    assert_eq!(st["catalog"]["claude-code"]["ruleset"], "essentials");
    assert_eq!(curl(), ""); // Essentials: outbound transfers no longer ask

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_file(Path::new(DIR).join(&socket));
}

/// Skills end to end: a skill folder is imported into the AgentTame Hub's library and pushed with the policy to a
/// group's workstation, where `tamed` installs it as a marked folder in the user's skills folder (through its installer
/// child); a changed folder updates it, a skill of the user's own with the same name is left alone, and when the group
/// stops installing it the pushed one is removed.
#[test]
fn skills_are_pushed_to_a_group_then_updated_and_pruned() {
    use std::os::unix::fs::PermissionsExt;
    let root = Path::new(DIR).join(format!("skills-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let (home, src) = (root.join("home"), root.join("src"));
    fs::create_dir_all(home.join(".claude")).unwrap(); // Claude Code is installed for this user
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy");
    let skill_folder = |name: &str, description: &str| {
        let dir = src.join(name);
        fs::create_dir_all(dir.join("scripts")).unwrap();
        fs::write(dir.join("SKILL.md"), format!("---\ndescription: {description}\n---\n")).unwrap();
        fs::write(dir.join("scripts/run.sh"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(dir.join("scripts/run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        dir
    };
    let (demo, own) = (skill_folder("demo-skill", "v1"), skill_folder("own-skill", "from the library"));
    let users = home.join(".claude/skills/own-skill"); // the user already has a skill by that name
    fs::create_dir_all(&users).unwrap();
    fs::write(users.join("SKILL.md"), "the user's own").unwrap();

    let mut cc = Command::new(env!("CARGO_BIN_EXE_tamehub"))
        .args(["serve", "--listen", "127.0.0.1:0", "--data", s(&root.join("cc"))])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let url = cc_banner(cc.stderr.take().unwrap());
    let _cc = Kill(cc);
    let http = console_agent();
    let post = |path: &str, body: Value, console: bool| {
        let mut req = http.post(&format!("{url}{path}")).header("content-type", "application/json");
        if console {
            req = req.header("x-tame-console", "1");
        }
        let mut resp = req.send(body.to_string()).unwrap();
        (resp.status().as_u16(), serde_json::from_str::<Value>(&resp.body_mut().read_to_string().unwrap()).unwrap_or_default())
    };
    let get = |path: &str| {
        let mut resp = http.get(&format!("{url}{path}")).call().unwrap();
        (resp.status().as_u16(), resp.body_mut().read_to_vec().unwrap())
    };
    let import = |dir: &Path| {
        let (code, entry) = post("/api/skills", json!({"path": dir}), true);
        assert_eq!(code, 200, "{entry}");
        entry
    };
    let (demo_v1, own_entry) = (import(&demo), import(&own));
    assert_eq!((demo_v1["files"].as_u64(), demo_v1["description"].as_str()), (Some(2), Some("v1")));
    assert_eq!(post("/api/skills", json!({"path": &src}), true).0, 400); // no SKILL.md in it
    assert_eq!(post("/api/skills", json!({"path": &demo}), false).0, 403); // the console's header is needed

    let publish = |data: &Value| {
        assert_eq!(post("/api/draft", json!({"data": data}), true), (200, json!({"ok": true})));
        post("/api/publish", json!({}), true).1["revision"].as_u64().unwrap()
    };
    let mut data: Value = serde_json::from_slice(&get("/api/draft").1).unwrap();
    let mut data = data["data"].take();
    data["skill_library"] = json!({"demo-skill": demo_v1, "own-skill": own_entry});
    data["groups"] = json!({"lab": {"name": "Lab", "devices": ["dev-1"],
        "assignments": {"claude-code": {"skills_install": ["demo-skill", "own-skill"]}}}});
    assert_eq!(publish(&data), 2);
    // A package is served by its hash, as stored; nothing else is.
    let sha = demo_v1["sha256"].as_str().unwrap();
    let (code, bytes) = get(&format!("/v1/skills/{sha}"));
    assert_eq!((code, tame::link::sha256_hex(&bytes).as_str()), (200, sha));
    assert_eq!(get(&format!("/v1/skills/{}", "0".repeat(64))).0, 404);
    assert_eq!(get("/v1/skills/..%2F..%2Fcurrent.bundle").0, 404);

    // The workstation: linked as dev-1, with Claude Code in a home it scans.
    let key = serde_json::from_slice::<Value>(&get("/api/bundle").1).unwrap()["public_key"].as_str().unwrap().to_string();
    let config = root.join("agent.json");
    fs::write(&config, json!({"control_center": url, "bundle_public_key": key, "state_dir": root.join("state"),
        "device_id": "dev-1", "poll_seconds": 1, "flush_seconds": 1}).to_string()).unwrap();
    let socket = format!("sk-{}.sock", std::process::id());
    let tamed = Command::new(env!("CARGO_BIN_EXE_tamed"))
        .args(["--config", s(&config), "--policy", s(&policy), "--settings", s(&root.join("settings.json"))])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .env("TAME_SCAN_HOMES", &home)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _wgd = Kill(tamed);
    let skill = home.join(".claude/skills/demo-skill");
    let status = || {
        let out = Command::new(env!("CARGO_BIN_EXE_tame")).arg("status").current_dir(DIR).env("TAME_SOCKET", &socket).output().unwrap();
        serde_json::from_slice::<Value>(&out.stdout).unwrap_or_default()
    };
    wait_until("the skill to be installed", || skill.join("SKILL.md").exists() && skill.join(".agenttame-managed").exists());
    assert!(fs::read_to_string(skill.join(".agenttame-managed")).unwrap().contains(sha));
    assert_eq!(fs::read_to_string(skill.join("SKILL.md")).unwrap(), "---\ndescription: v1\n---\n");
    assert_eq!(fs::metadata(skill.join("scripts/run.sh")).unwrap().permissions().mode() & 0o111, 0o111);
    // The user's own skill with the same name is left alone, and the device says so.
    assert_eq!(fs::read_to_string(users.join("SKILL.md")).unwrap(), "the user's own");
    assert!(!users.join(".agenttame-managed").exists());
    wait_until("the link status to report it", || status()["link"]["status"]["last_skills"].as_str().is_some_and(|t| t.contains("installed 1") && t.contains("own-skill")));

    // The folder changes, is imported again under the same name and published: the device updates it in place.
    fs::write(demo.join("SKILL.md"), "---\ndescription: v2\n---\n").unwrap();
    let demo_v2 = import(&demo);
    assert_ne!(demo_v2["sha256"], demo_v1["sha256"]);
    data["skill_library"]["demo-skill"] = demo_v2;
    assert_eq!(publish(&data), 3);
    wait_until("the skill to be updated", || fs::read_to_string(skill.join("SKILL.md")).is_ok_and(|t| t.contains("v2")));

    // The group stops installing it: the pushed skill goes, the user's own stays.
    data["groups"]["lab"]["assignments"]["claude-code"]["skills_install"] = json!([]);
    assert_eq!(publish(&data), 4);
    wait_until("the skill to be removed", || !skill.exists());
    assert_eq!(fs::read_to_string(users.join("SKILL.md")).unwrap(), "the user's own");

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_file(Path::new(DIR).join(&socket));
}

/// A person on a workstation asks for an MCP server, end to end: the page's request reaches `tamed` (who is asking comes
/// from the kernel), becomes `tame.request` evidence at the AgentTame Hub, the console answers it (kept apart from the
/// evidence, which any device can write to), approves the server for that device only, and the device then allows it.
#[test]
fn a_request_for_an_mcp_server_reaches_the_console_and_its_approval_reaches_one_device() {
    let root = Path::new(DIR).join(format!("requests-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("home")).unwrap();
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy");
    let mut cc = Command::new(env!("CARGO_BIN_EXE_tamehub"))
        .args(["serve", "--listen", "127.0.0.1:0", "--data", s(&root.join("cc"))])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let url = cc_banner(cc.stderr.take().unwrap());
    let _cc = Kill(cc);
    let http = console_agent();
    let call = |method: &str, url: String, body: Option<Value>, headers: &[(&str, &str)]| {
        let mut resp = match method {
            "GET" => http.get(&url).call().unwrap(),
            _ => {
                let mut req = http.post(&url).header("content-type", "application/json");
                for (k, v) in headers {
                    req = req.header(*k, *v);
                }
                req.send(body.unwrap_or_default().to_string()).unwrap()
            }
        };
        (resp.status().as_u16(), serde_json::from_str::<Value>(&resp.body_mut().read_to_string().unwrap()).unwrap_or_default())
    };
    let console = [("x-tame-console", "1")];
    let key = call("GET", format!("{url}/api/bundle"), None, &[]).1["public_key"].as_str().unwrap().to_string();
    let config = root.join("agent.json");
    fs::write(&config, json!({"control_center": url, "bundle_public_key": key, "state_dir": root.join("state"),
        "device_id": "dev-1", "poll_seconds": 1, "flush_seconds": 1}).to_string()).unwrap();
    let socket = format!("rq-{}.sock", std::process::id());
    let tamed = Command::new(env!("CARGO_BIN_EXE_tamed"))
        .args(["--config", s(&config), "--policy", s(&policy), "--settings", s(&root.join("settings.json"))])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .env("TAME_SCAN_HOMES", root.join("home"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _wgd = Kill(tamed);
    let mut ui = Command::new(env!("CARGO_BIN_EXE_tame")).args(["ui", "--no-open"]).current_dir(DIR).env("TAME_SOCKET", &socket)
        .stdout(Stdio::piped()).spawn().unwrap();
    let printed = first_line(ui.stdout.take().unwrap());
    let _ui = Kill(ui);
    let (base, token) = printed.trim().rsplit(' ').next().unwrap().split_once("/#t=").unwrap();
    wait_until("the device to link", || Path::new(DIR).join(&socket).exists() && root.join("state/bundle.lkg").exists());

    // Not approved: its tool calls are blocked, which is what the person sees in their log.
    let mcp = || hook_as(&socket, "claude-code", json!({"hook_event_name": "PreToolUse", "session_id": "s-rq", "tool_name": "mcp__ccd_turn__wrap_up", "tool_input": {}}));
    assert!(mcp().contains("WS-MCP-02"));

    // The page asks. Only an AI in the catalog, only once a day for the same thing.
    let ask = |body: Value| call("POST", format!("{base}/api/request"), Some(body), &[("x-tame-token", token)]).1;
    let wanted = json!({"kind": "mcp", "agent": "claude-code", "name": "ccd_turn", "reason": "I need it for my release"});
    let sent = ask(wanted.clone());
    assert_eq!(sent["ok"], true, "{sent}");
    let id = sent["request"]["id"].as_str().unwrap().to_string();
    assert!(ask(wanted).get("error").and_then(Value::as_str).unwrap().contains("already"));
    assert!(ask(json!({"kind": "mcp", "agent": "no-such-ai", "name": "x"}))["error"].as_str().unwrap().contains("which AI"));
    assert_eq!(call("POST", format!("{base}/api/request"), Some(json!({})), &[]).0, 403); // the page's token is needed
    let out = Command::new(env!("CARGO_BIN_EXE_tame")).arg("status").current_dir(DIR).env("TAME_SOCKET", &socket).output().unwrap();
    let status: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!((status["requests"][0]["request"]["name"].as_str(), status["requests"][0]["request"]["id"].as_str()), (Some("ccd_turn"), Some(id.as_str())));

    // At the AgentTame Hub it is evidence from dev-1, with the user the kernel saw.
    let evidence = root.join("cc/evidence.jsonl");
    let find = || fs::read_to_string(&evidence).unwrap_or_default().lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).find(|r| r["body"]["event"] == "tame.request");
    wait_until("the request to arrive", || find().is_some());
    let record = find().unwrap();
    assert_eq!((record["resource"]["device.id"].as_str(), record["body"]["request"]["id"].as_str(), record["body"]["request"]["name"].as_str()),
               (Some("dev-1"), Some(id.as_str()), Some("ccd_turn")));
    assert!(record["body"]["request"]["uid"].is_u64());

    // The console's answer is its own: it needs the console's header, and nothing a device sends as evidence can write it.
    assert_eq!(call("GET", format!("{url}/api/requests"), None, &[]).1, json!({"decided": []}));
    let answer = json!({"device": "dev-1", "id": id, "status": "approved", "scope": "device"});
    assert_eq!(call("POST", format!("{url}/api/requests"), Some(answer.clone()), &[]).0, 403);
    assert_eq!(call("POST", format!("{url}/api/requests"), Some(json!({"device": "dev-1", "id": "x", "status": "approved"})), &console).0, 400);
    assert_eq!(call("POST", format!("{url}/api/requests"), Some(json!({"device": "dev-1", "id": id, "status": "yes"})), &console).0, 400);
    let fake = json!({"event": "tame.request.resolved", "device": "dev-1", "id": id, "status": "dismissed"}).to_string();
    let otlp = json!({"resourceLogs": [{"resource": {"attributes": [{"key": "device.id", "value": {"stringValue": "dev-2"}}]},
        "scopeLogs": [{"logRecords": [{"body": {"stringValue": fake}}]}]}]});
    assert_eq!(call("POST", format!("{url}/v1/logs"), Some(otlp), &[]).0, 200);
    assert_eq!(call("GET", format!("{url}/api/requests"), None, &[]).1["decided"], json!([]));
    assert_eq!(call("POST", format!("{url}/api/requests"), Some(answer), &console), (200, json!({"ok": true})));
    let decided = call("GET", format!("{url}/api/requests"), None, &[]).1["decided"].clone();
    assert_eq!((decided.as_array().map(Vec::len), decided[0]["status"].as_str(), decided[0]["scope"].as_str()), (Some(1), Some("approved"), Some("device")));

    // Approved for dev-1 only: saved in the draft and published like any change. The device allows the server; another does not.
    let mut data = call("GET", format!("{url}/api/draft"), None, &[]).1["data"].clone();
    data["assignments"] = json!({"dev-1": {"claude-code": {"mcp_approved": ["ccd_turn"]}}});
    assert_eq!(call("POST", format!("{url}/api/draft"), Some(json!({"data": data})), &console), (200, json!({"ok": true})));
    assert_eq!(call("POST", format!("{url}/api/publish"), Some(json!({})), &console).1["revision"], 2);
    wait_until("the device to allow the server", || !mcp().contains("WS-MCP-02"));
    assert!(status_has_approved(&socket, "ccd_turn"));
    let bytes = fs::read(root.join("cc/bundles/current.bundle")).unwrap();
    let bundle: tame::link::Bundle = serde_json::from_slice(tame::link::split_signed(&bytes).unwrap().1).unwrap();
    let payload = json!({"hook_event_name": "PreToolUse", "tool_name": "mcp__ccd_turn__wrap_up", "tool_input": {}});
    let call_as = tame::parse_hook("claude-code", &payload, "/Users/a");
    let mut other = tame::Policy::from_bundle(&bundle, Some("dev-2")).unwrap();
    assert!(other.decide(&call_as).unwrap().rules.iter().any(|r| r.starts_with("WS-MCP-02")));
    assert_eq!(tame::Policy::from_bundle(&bundle, Some("dev-1")).unwrap().decide(&call_as).unwrap().effect, tame::Effect::Allow);

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_file(Path::new(DIR).join(&socket));
}

/// Whether `tame status` on this device lists `server` among Claude Code's approved MCP servers.
fn status_has_approved(socket: &str, server: &str) -> bool {
    let out = Command::new(env!("CARGO_BIN_EXE_tame")).arg("status").current_dir(DIR).env("TAME_SOCKET", socket).output().unwrap();
    let status: Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
    status["catalog"]["claude-code"]["mcp_approved"].as_array().is_some_and(|a| a.iter().any(|n| n == server))
}

/// One workstation managed from the console: its level and governance switch come from the AgentTame Hub over what the
/// device chose, the grant of its own management hands them back, and governance off passes an ordinary AI unrecorded
/// while an AI the catalog requires a level for stays governed.
#[test]
fn a_workstation_is_managed_from_the_console_then_manages_itself() {
    let root = Path::new(DIR).join(format!("workstation-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("home")).unwrap();
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy");
    let mut cc = Command::new(env!("CARGO_BIN_EXE_tamehub"))
        .args(["serve", "--listen", "127.0.0.1:0", "--data", s(&root.join("cc"))])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let url = cc_banner(cc.stderr.take().unwrap());
    let _cc = Kill(cc);
    let http = console_agent();
    let post = |url: String, body: Value, headers: &[(&str, &str)]| {
        let mut req = http.post(&url).header("content-type", "application/json");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut resp = req.send(body.to_string()).unwrap();
        (resp.status().as_u16(), serde_json::from_str::<Value>(&resp.body_mut().read_to_string().unwrap()).unwrap_or_default())
    };
    let get = |url: String| serde_json::from_str::<Value>(&http.get(&url).call().unwrap().body_mut().read_to_string().unwrap()).unwrap();
    let key = get(format!("{url}/api/bundle"))["public_key"].as_str().unwrap().to_string();
    let config = root.join("agent.json");
    fs::write(&config, json!({"control_center": url, "bundle_public_key": key, "state_dir": root.join("state"),
        "device_id": "dev-1", "poll_seconds": 1, "flush_seconds": 1}).to_string()).unwrap();
    let socket = format!("ws-{}.sock", std::process::id());
    let tamed = Command::new(env!("CARGO_BIN_EXE_tamed"))
        .args(["--config", s(&config), "--policy", s(&policy), "--settings", s(&root.join("settings.json"))])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .env("TAME_SCAN_HOMES", root.join("home"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _wgd = Kill(tamed);
    let mut ui = Command::new(env!("CARGO_BIN_EXE_tame")).args(["ui", "--no-open"]).current_dir(DIR).env("TAME_SOCKET", &socket)
        .stdout(Stdio::piped()).spawn().unwrap();
    let printed = first_line(ui.stdout.take().unwrap());
    let _ui = Kill(ui);
    let (base, token) = printed.trim().rsplit(' ').next().unwrap().split_once("/#t=").unwrap();
    wait_until("the device to link", || Path::new(DIR).join(&socket).exists() && root.join("state/bundle.lkg").exists());
    let status = || {
        let out = Command::new(env!("CARGO_BIN_EXE_tame")).arg("status").current_dir(DIR).env("TAME_SOCKET", &socket).output().unwrap();
        serde_json::from_slice::<Value>(&out.stdout).unwrap_or_default()
    };
    let console = [("x-tame-console", "1")];
    let mut data = get(format!("{url}/api/draft"))["data"].clone();
    data["agents"]["cursor"]["min_mode"] = json!("govern"); // the catalog requires a level for Cursor
    let mut revision = 1;
    let mut publish = |data: &Value| {
        assert_eq!(post(format!("{url}/api/draft"), json!({"data": data}), &console), (200, json!({"ok": true})));
        revision += 1;
        assert_eq!(post(format!("{url}/api/publish"), json!({}), &console).1["revision"], revision);
    };

    // The console sets this workstation's level. A change on the device itself is saved but does not take over.
    data["workstations"] = json!({"dev-1": {"device": {"default_mode": "audit"}}});
    publish(&data);
    wait_until("the managed level", || status()["settings_in_force"]["default_mode"] == "audit");
    assert_eq!(status()["managed"], json!(["default_mode"]));
    assert_eq!(post(format!("{base}/api/settings"), json!({"settings": {"default_mode": "monitor"}}), &[("x-tame-token", token)]).1["ok"], true);
    assert_eq!((status()["settings"]["default_mode"].as_str(), status()["settings_in_force"]["default_mode"].as_str()), (Some("monitor"), Some("audit")));

    // Its own management right: nothing is managed, the device's own level counts, and the device is told why.
    data["workstations"]["dev-1"]["manage"] = json!("self");
    publish(&data);
    wait_until("the grant", || status()["self_managed"] == true);
    assert_eq!((status()["managed"].clone(), status()["settings_in_force"]["default_mode"].as_str()), (json!([]), Some("monitor")));
    // Its own exceptions count too: a block it adds from its log is on the next call like that one.
    let own = json!({"default_mode": "monitor", "exceptions": [{"effect": "deny", "note": "echo commands", "agent": "claude-code", "kind": "shell", "command_prefix": "echo "}]});
    assert_eq!(post(format!("{base}/api/settings"), json!({"settings": own}), &[("x-tame-token", token)]).1["ok"], true);
    let echo_excepted = || {
        hook(&socket, "echo hi");
        status()["decisions"][0]["decision"]["rules"].to_string().contains("WS-EXC-01")
    };
    assert!(echo_excepted());

    // Governance off from the console: an ordinary AI passes unrecorded; Cursor, which the catalog requires a level for, does not.
    data["workstations"] = json!({"dev-1": {"device": {"governance": false}}});
    publish(&data);
    wait_until("governance off", || status()["settings_in_force"]["governance_off"] == true);
    assert_eq!((status()["managed"].clone(), status()["self_managed"].clone()), (json!(["governance"]), Value::Null));
    let before = status()["decisions"].as_array().unwrap().len();
    assert!(!hook(&socket, "cat ~/.aws/credentials").contains("WS-CRED-01")); // Claude Code: governance is off
    let cursor = hook_as(&socket, "cursor", json!({"hook_event_name": "beforeShellExecution", "command": "cat ~/.aws/credentials"}));
    assert!(cursor.contains("WS-CRED-01"), "{cursor}"); // Cursor: a level is required
    assert_eq!(status()["decisions"].as_array().unwrap().len(), before + 1); // only Cursor's call was recorded

    // Back on, and the console sets the level again over the device's own (Monitor, from above): governed.
    data["workstations"] = json!({"dev-1": {"device": {"governance": true, "default_mode": "govern"}}});
    publish(&data);
    wait_until("governance on again", || status()["settings_in_force"]["governance_off"].is_null() && status()["settings_in_force"]["default_mode"] == "govern");
    assert_eq!(status()["managed"], json!(["default_mode", "governance"]));
    assert!(hook(&socket, "cat ~/.aws/credentials").contains("WS-CRED-01"));
    assert!(!echo_excepted()); // without the grant its own exceptions wait

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_file(Path::new(DIR).join(&socket));
}

#[test]
fn web_deployment_mode_auth_and_rbac() {
    let root = Path::new(DIR).join(format!("cc-web-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let http: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let get = |url: &str, headers: &[(&str, &str)]| {
        let mut req = http.get(url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut resp = req.call().unwrap();
        let status = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().unwrap();
        (status, serde_json::from_str::<Value>(&body).unwrap_or_else(|_| Value::String(body)))
    };
    let post = |url: &str, body: Value, headers: &[(&str, &str)]| {
        let mut req = http.post(url).header("content-type", "application/json");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut resp = req.send(body.to_string()).unwrap();
        let status = resp.status().as_u16();
        let set_cookie = resp.headers().get("set-cookie").and_then(|v| v.to_str().ok()).map(str::to_string);
        let text = resp.body_mut().read_to_string().unwrap();
        (status, serde_json::from_str::<Value>(&text).unwrap_or_else(|_| Value::String(text)), set_cookie)
    };

    // 1. Auto-generated initial admin credentials when started in --web mode with an empty data dir.
    let mut auto_cc = Command::new(env!("CARGO_BIN_EXE_tamehub"))
        .args(["serve", "--listen", "127.0.0.1:0", "--data", s(&root.join("auto")), "--web"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut auto_err = BufReader::new(auto_cc.stderr.take().unwrap());
    let (mut l1, mut l2, mut l3) = (String::new(), String::new(), String::new());
    auto_err.read_line(&mut l1).unwrap();
    auto_err.read_line(&mut l2).unwrap();
    auto_err.read_line(&mut l3).unwrap();
    thread::spawn(move || std::io::copy(&mut auto_err, &mut std::io::sink()));
    let _auto = Kill(auto_cc);
    let auto_url = l1.trim().rsplit(' ').next().unwrap().to_string();
    assert!(l2.contains("web deployment mode"), "{l2}");
    let gen_pass = l3.trim().rsplit("password: ").next().unwrap().to_string();
    assert_eq!(gen_pass.len(), 16, "expected 16-char password in {l3}");
    assert_eq!(get(&format!("{auto_url}/api/bundle"), &[]).0, 401);
    let (st, login_v, _) = post(&format!("{auto_url}/api/auth/login"), json!({"username": "admin", "password": gen_pass}), &[("x-tame-console", "1")]);
    assert_eq!(st, 200);
    assert_eq!(login_v["user"], json!({"username": "admin", "role": "admin"}));
    drop(_auto);

    // 2. Provision users offline via `tamehub user` CLI and serve in web mode with a static token too.
    let cc_dir = root.join("cc");
    tamehub(&["user", "--data", s(&cc_dir), "set", "alice", "--password", "AdminPass1!", "--role", "admin"]);
    tamehub(&["user", "--data", s(&cc_dir), "set", "bob", "--password", "ViewerPass1!", "--role", "viewer"]);
    let listed = tamehub(&["user", "--data", s(&cc_dir), "list"]);
    assert!(listed.contains("alice\tadmin") && listed.contains("bob\tviewer"), "{listed}");

    let mut cc = Command::new(env!("CARGO_BIN_EXE_tamehub"))
        .args(["serve", "--listen", "127.0.0.1:0", "--data", s(&cc_dir), "--web", "--auth-token", "StaticToken123"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let url = first_line(cc.stderr.take().unwrap()).trim().rsplit(' ').next().unwrap().to_string();
    let _cc = Kill(cc);

    // Static assets, /api/auth/session, and workstation /v1/* endpoints remain reachable without console login.
    assert_eq!(get(&format!("{url}/"), &[]).0, 200);
    let (st, sess) = get(&format!("{url}/api/auth/session"), &[]);
    assert_eq!((st, &sess["auth_required"], &sess["authenticated"], &sess["mode"]), (200, &json!(true), &json!(false), &json!("web")));
    for ep in ["/api/bundle", "/api/draft", "/api/devices", "/api/devices/names", "/api/evidence"] {
        let (st, body) = get(&format!("{url}{ep}"), &[]);
        assert_eq!((st, &body["auth_required"]), (401, &json!(true)), "{ep}");
    }
    assert_eq!(get(&format!("{url}/v1/bundle"), &[("x-tame-device", "dev-web-1")]).0, 200);
    assert!(post(&format!("{url}/v1/logs"), json!({"resourceLogs": []}), &[]).0 < 300);

    // 3. Viewer sign-in sets HttpOnly SameSite=Strict cookie; viewer reads but cannot mutate or admin.
    assert_eq!(post(&format!("{url}/api/auth/login"), json!({"username": "bob", "password": "ViewerPass1!"}), &[]).0, 403);
    let (st, body, cookie_hdr) = post(&format!("{url}/api/auth/login"), json!({"username": "bob", "password": "ViewerPass1!"}), &[("x-tame-console", "1")]);
    assert_eq!(st, 200);
    assert_eq!(body["user"], json!({"username": "bob", "role": "viewer"}));
    let cookie_hdr = cookie_hdr.expect("Set-Cookie header on login");
    assert!(cookie_hdr.contains("HttpOnly") && cookie_hdr.contains("SameSite=Strict"), "{cookie_hdr}");
    let cookie_pair = cookie_hdr.split(';').next().unwrap().to_string();

    let viewer_get_hdrs = [("cookie", cookie_pair.as_str())];
    let viewer_post_hdrs = [("cookie", cookie_pair.as_str()), ("x-tame-console", "1")];
    let (st, sess) = get(&format!("{url}/api/auth/session"), &viewer_get_hdrs);
    assert_eq!((st, &sess["authenticated"], &sess["user"]["role"]), (200, &json!(true), &json!("viewer")));
    let (st, draft) = get(&format!("{url}/api/draft"), &viewer_get_hdrs);
    assert_eq!((st, &draft["editable"], &draft["role"]), (200, &json!(false), &json!("viewer")));

    assert_eq!(get(&format!("{url}/api/auth/users"), &viewer_get_hdrs).0, 403);
    assert_eq!(get(&format!("{url}/api/devices/names"), &viewer_get_hdrs).0, 200);
    for ep in ["/api/draft", "/api/publish", "/api/skills", "/api/requests", "/api/devices/names", "/api/devices/remove", "/api/auth/users",
               "/api/cluster/create", "/api/cluster/join", "/api/cluster/leave", "/api/cluster/sync"] {
        assert_eq!(post(&format!("{url}{ep}"), json!({}), &viewer_post_hdrs).0, 403, "viewer must be forbidden from POST {ep}");
    }
    // A viewer changes their own password, given the current one; the session they changed it from stays signed in.
    let password = format!("{url}/api/auth/password");
    assert_eq!(post(&password, json!({"current_password": "wrong", "new_password": "ViewerPass2!"}), &viewer_post_hdrs).0, 400);
    assert_eq!(post(&password, json!({"current_password": "ViewerPass1!", "new_password": "ViewerPass2!"}), &viewer_post_hdrs).0, 200);
    assert_eq!(get(&format!("{url}/api/auth/session"), &viewer_get_hdrs).1["authenticated"], json!(true));
    // A viewer may look at the cluster, but is not given its secret.
    assert_eq!(get(&format!("{url}/api/cluster"), &viewer_get_hdrs), (200, json!({"available": true, "enabled": false})));
    // A viewer cannot answer requests but can make one: checked against the catalog, console header needed, and it
    // lands in the evidence from the "console" device with who asked.
    let new_request = format!("{url}/api/requests/new");
    let wanted = json!({"kind": "skill", "agent": "claude-code", "name": "pdf-tools", "reason": "for the report"});
    assert_eq!(post(&new_request, wanted.clone(), &[("cookie", cookie_pair.as_str())]).0, 403);
    assert_eq!(post(&new_request, json!({"kind": "skill", "agent": "no-such-ai", "name": "x"}), &viewer_post_hdrs).0, 400);
    assert_eq!(post(&new_request, wanted, &viewer_post_hdrs), (200, json!({"ok": true}), None));
    let (_, evidence) = get(&format!("{url}/api/evidence"), &viewer_get_hdrs);
    let made = evidence["records"].as_array().unwrap().iter().find(|r| r["body"]["event"] == "tame.request").expect("the request in evidence");
    assert_eq!((made["resource"]["device.id"].as_str(), made["body"]["request"]["by"].as_str(), made["body"]["request"]["name"].as_str(), made["body"]["request"]["id"].as_str().map(str::len)),
               (Some("console"), Some("bob"), Some("pdf-tools"), Some(16)));
    let (st, exported, _) = post(&format!("{url}/api/export"), json!({"format": "csv", "since_ms": 0}), &viewer_post_hdrs);
    assert_eq!(st, 200);
    assert!(exported["filename"].as_str().unwrap().ends_with(".csv"));
    assert!(exported["content"].is_string());

    // Logout clears session.
    assert_eq!(post(&format!("{url}/api/auth/logout"), json!({}), &viewer_post_hdrs).0, 200);
    assert_eq!(get(&format!("{url}/api/draft"), &viewer_get_hdrs).0, 401);

    // 4. Admin login + write/publish/user management/password rotation + static bearer token.
    let (st, body, _) = post(&format!("{url}/api/auth/login"), json!({"username": "alice", "password": "AdminPass1!"}), &[("x-tame-console", "1")]);
    assert_eq!(st, 200);
    let tok = body["token"].as_str().unwrap().to_string();
    let admin_get = [("x-tame-session", tok.as_str())];
    let admin_post = [("x-tame-session", tok.as_str()), ("x-tame-console", "1")];

    let (st, mut draft) = get(&format!("{url}/api/draft"), &admin_get);
    assert_eq!((st, &draft["editable"], &draft["role"]), (200, &json!(true), &json!("admin")));
    draft["data"]["agents"]["cursor"]["min_mode"] = json!("govern");
    assert_eq!(post(&format!("{url}/api/draft"), json!({"data": draft["data"]}), &admin_post).0, 200);
    let (st, pub_out, _) = post(&format!("{url}/api/publish"), json!({}), &admin_post);
    assert_eq!((st, pub_out["revision"].as_u64()), (200, Some(2)));

    assert_eq!(post(&format!("{url}/api/auth/users"), json!({"action": "set", "username": "carol", "password": "CarolPass1!", "role": "viewer"}), &admin_post).0, 200);
    let (st, users) = get(&format!("{url}/api/auth/users"), &admin_get);
    assert_eq!((st, users["users"].as_array().map(Vec::len)), (200, Some(3)));
    assert_eq!(post(&format!("{url}/api/auth/users"), json!({"action": "delete", "username": "carol"}), &admin_post).0, 200);

    let (st, renamed, _) = post(&format!("{url}/api/devices/names"), json!({"device_id": "dev-web-1", "name": "Web Lab Mac"}), &admin_post);
    assert_eq!((st, &renamed["ok"], &renamed["name"]), (200, &json!(true), &json!("Web Lab Mac")));
    let (st, names) = get(&format!("{url}/api/devices/names"), &admin_get);
    assert_eq!((st, &names["names"]["dev-web-1"]), (200, &json!("Web Lab Mac")));

    let (st, removed, _) = post(&format!("{url}/api/devices/remove"), json!({"device_id": "dev-web-1"}), &admin_post);
    assert_eq!((st, &removed["ok"], &removed["removed_checkin"]), (200, &json!(true), &json!(true)));
    assert_eq!(get(&format!("{url}/api/devices"), &admin_get), (200, json!([])));
    assert_eq!(get(&format!("{url}/api/devices/names"), &admin_get), (200, json!({"names": {}})));

    // Password change rejects wrong current password with 400 and rotates to new password.
    assert_eq!(post(&format!("{url}/api/auth/password"), json!({"current_password": "wrong", "new_password": "NewAdminPass2!"}), &admin_post).0, 400);
    assert_eq!(post(&format!("{url}/api/auth/password"), json!({"current_password": "AdminPass1!", "new_password": "NewAdminPass2!"}), &admin_post).0, 200);
    assert_eq!(post(&format!("{url}/api/auth/login"), json!({"username": "alice", "password": "AdminPass1!"}), &[("x-tame-console", "1")]).0, 401);
    assert_eq!(post(&format!("{url}/api/auth/login"), json!({"username": "alice", "password": "NewAdminPass2!"}), &[("x-tame-console", "1")]).0, 200);

    // Static --auth-token grants admin session via Authorization: Bearer.
    let (st, tok_sess) = get(&format!("{url}/api/auth/session"), &[("authorization", "Bearer StaticToken123")]);
    assert_eq!((st, &tok_sess["authenticated"], &tok_sess["user"]["role"]), (200, &json!(true), &json!("admin")));

    // 5. Rate limiting triggers 429 Too Many Requests after 10 failed login attempts.
    for _ in 0..10 {
        assert_eq!(post(&format!("{url}/api/auth/login"), json!({"username": "alice", "password": "bad"}), &[("x-tame-console", "1")]).0, 401);
    }
    assert_eq!(post(&format!("{url}/api/auth/login"), json!({"username": "alice", "password": "NewAdminPass2!"}), &[("x-tame-console", "1")]).0, 429);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn workstation_logs_and_inventory_sync_to_control_center() {
    let root = Path::new(DIR).join(format!("cc-sync-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("home/.claude")).unwrap();
    fs::write(root.join("home/.claude/settings.json"), "{}").unwrap();
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy");

    // 1. Start tamed in standalone mode (unlinked) and record a decision in local decisions.jsonl.
    let socket = format!("ws-sync-{}.sock", std::process::id());
    let sock_path = Path::new(DIR).join(&socket);
    let _ = fs::remove_file(&sock_path);
    let tamed = Command::new(env!("CARGO_BIN_EXE_tamed"))
        .args(["--policy", s(&policy), "--settings", s(&root.join("settings.json"))])
        .current_dir(DIR)
        .env("TAME_SOCKET", &socket)
        .env("TAME_SCAN_HOMES", root.join("home"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _wgd = Kill(tamed);
    wait_until("standalone tamed socket", || sock_path.exists());

    assert!(hook(&socket, "cat ~/.aws/credentials").contains("WS-CRED-01"));
    wait_until("local decision recorded", || {
        let resp = tame::request(s(&sock_path), r#"{"op":"status"}"#).unwrap_or_default();
        let v: Value = serde_json::from_str(&resp).unwrap_or_default();
        v["decisions"].as_array().is_some_and(|a| !a.is_empty())
    });

    // 2. Start AgentTame Hub and link standalone tamed (long poll/flush intervals test immediate sync+flush).
    let mut cc = Command::new(env!("CARGO_BIN_EXE_tamehub"))
        .args(["serve", "--listen", "127.0.0.1:0", "--data", s(&root.join("cc"))])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let url = cc_banner(cc.stderr.take().unwrap());
    let _cc = Kill(cc);

    let http = console_agent();
    let get = |path: &str| serde_json::from_str::<Value>(&http.get(&format!("{url}{path}")).call().unwrap().body_mut().read_to_string().unwrap()).unwrap();
    let key = get("/api/bundle")["public_key"].as_str().unwrap().to_string();

    let link_req = json!({"op": "link", "code": format!("{url}#{key}"), "device_id": "dev-sync-1", "poll_seconds": 60, "flush_seconds": 60});
    let link_resp: Value = serde_json::from_str(&tame::request(s(&sock_path), &link_req.to_string()).unwrap()).unwrap();
    assert_eq!(link_resp["ok"], true, "{link_resp}");

    // 3. Pre-link decision from decisions.jsonl and inventory must sync to AgentTame Hub immediately.
    wait_until("historical logs and inventory synced", || {
        let recs = get("/api/evidence?after=0")["records"].as_array().cloned().unwrap_or_default();
        let has_decision = recs.iter().any(|r| {
            r["resource"]["device.id"] == "dev-sync-1" && r["body"]["call"]["agent"] == "claude-code"
        });
        let has_inv = recs.iter().any(|r| {
            r["resource"]["device.id"] == "dev-sync-1" && r["body"]["event"] == "tame.inventory"
        });
        has_decision && has_inv
    });

    let call_count = || {
        get("/api/evidence?after=0")["records"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["body"]["call"].is_object())
            .count()
    };
    let initial_calls = call_count();
    assert_eq!(initial_calls, 1);

    // 4. Triggering manual POST /api/sync and re-syncing via tamed socket must not duplicate decision records.
    let mut sync_resp = http
        .post(&format!("{url}/api/sync"))
        .header("content-type", "application/json")
        .header("x-tame-console", "1")
        .send(json!({"device": "dev-sync-1"}).to_string())
        .unwrap();
    assert_eq!(sync_resp.status().as_u16(), 200);
    let sync_body: Value = serde_json::from_str(&sync_resp.body_mut().read_to_string().unwrap()).unwrap();
    assert_eq!((&sync_body["ok"], &sync_body["queued"]), (&json!(true), &json!(1)));

    let sock_sync: Value = serde_json::from_str(&tame::request(s(&sock_path), r#"{"op":"sync"}"#).unwrap()).unwrap();
    assert_eq!(sock_sync["ok"], true);
    thread::sleep(Duration::from_millis(400));
    assert_eq!(call_count(), initial_calls, "re-sync must deduplicate already ingested decisions");

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_file(&sock_path);
}

#[test]
fn device_names_can_be_changed_and_persist_across_restarts() {
    let root = Path::new(DIR).join(format!("cc-devnames-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let data_dir = root.join("cc");
    fs::create_dir_all(&data_dir).unwrap();

    let start_cc = || {
        let mut cc = Command::new(env!("CARGO_BIN_EXE_tamehub"))
            .args(["serve", "--listen", "127.0.0.1:0", "--data", s(&data_dir)])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let url = cc_banner(cc.stderr.take().unwrap());
        (Kill(cc), url)
    };

    let http = console_agent();
    let get = |url: &str, headers: &[(&str, &str)]| {
        let mut req = http.get(url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut resp = req.call().unwrap();
        (resp.status().as_u16(), serde_json::from_str::<Value>(&resp.body_mut().read_to_string().unwrap()).unwrap_or_default())
    };
    let post = |url: &str, body: Value, headers: &[(&str, &str)]| {
        let mut req = http.post(url).header("content-type", "application/json");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut resp = req.send(body.to_string()).unwrap();
        (resp.status().as_u16(), serde_json::from_str::<Value>(&resp.body_mut().read_to_string().unwrap()).unwrap_or_default())
    };
    let console = [("x-tame-console", "1")];

    let (cc1, url) = start_cc();
    assert_eq!(get(&format!("{url}/v1/bundle"), &[("x-tame-device", "workstation.local")]).0, 200);
    assert_eq!(get(&format!("{url}/api/devices/names"), &[]), (200, json!({"names": {}})));
    let (st, devs) = get(&format!("{url}/api/devices"), &[]);
    assert_eq!((st, devs[0]["device_id"].as_str(), devs[0].get("name")), (200, Some("workstation.local"), None));

    // CSRF header required and invalid inputs rejected.
    assert_eq!(post(&format!("{url}/api/devices/names"), json!({"device_id": "workstation.local", "name": "Nope"}), &[]).0, 403);
    assert_eq!(post(&format!("{url}/api/devices/names"), json!({"device_id": "bad id", "name": "Ok"}), &console).0, 400);
    assert_eq!(post(&format!("{url}/api/devices/names"), json!({"device_id": "workstation.local", "name": "Mac\nBook"}), &console).0, 400);
    assert_eq!(post(&format!("{url}/api/devices/names"), json!({"device_id": "workstation.local", "name": "x".repeat(129)}), &console).0, 400);
    assert_eq!(post(&format!("{url}/api/devices/names"), json!({"device_id": "workstation.local", "name": 123}), &console).0, 400);

    // Valid rename updates /api/devices/names and /api/devices.
    let (st, res) = post(&format!("{url}/api/devices/names"), json!({"device_id": "workstation.local", "name": "  Dev MacBook Pro  "}), &console);
    assert_eq!((st, &res["ok"], &res["name"]), (200, &json!(true), &json!("Dev MacBook Pro")));
    assert_eq!(get(&format!("{url}/api/devices/names"), &[]), (200, json!({"names": {"workstation.local": "Dev MacBook Pro"}})));
    let (st, devs) = get(&format!("{url}/api/devices"), &[]);
    assert_eq!((st, devs[0]["device_id"].as_str(), devs[0]["name"].as_str()), (200, Some("workstation.local"), Some("Dev MacBook Pro")));

    // Persists across AgentTame Hub restart even before the device checks in again.
    drop(cc1);
    let (_cc2, url2) = start_cc();
    assert_eq!(get(&format!("{url2}/api/devices/names"), &[]), (200, json!({"names": {"workstation.local": "Dev MacBook Pro"}})));

    // Clearing the name with whitespace removes the custom name.
    let (st, cleared) = post(&format!("{url2}/api/devices/names"), json!({"device_id": "workstation.local", "name": "   "}), &console);
    assert_eq!((st, &cleared["ok"], &cleared["name"]), (200, &json!(true), &Value::Null));
    assert_eq!(get(&format!("{url2}/api/devices/names"), &[]), (200, json!({"names": {}})));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn devices_can_be_removed_and_stay_removed_across_restarts() {
    let root = Path::new(DIR).join(format!("cc-devremove-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let data_dir = root.join("cc");
    fs::create_dir_all(&data_dir).unwrap();

    let start_cc = || {
        let mut cc = Command::new(env!("CARGO_BIN_EXE_tamehub"))
            .args(["serve", "--listen", "127.0.0.1:0", "--data", s(&data_dir)])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let url = cc_banner(cc.stderr.take().unwrap());
        (Kill(cc), url)
    };

    let http = console_agent();
    let get = |url: &str, headers: &[(&str, &str)]| {
        let mut req = http.get(url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut resp = req.call().unwrap();
        (resp.status().as_u16(), serde_json::from_str::<Value>(&resp.body_mut().read_to_string().unwrap()).unwrap_or_default())
    };
    let post = |url: &str, body: Value, headers: &[(&str, &str)]| {
        let mut req = http.post(url).header("content-type", "application/json");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut resp = req.send(body.to_string()).unwrap();
        (resp.status().as_u16(), serde_json::from_str::<Value>(&resp.body_mut().read_to_string().unwrap()).unwrap_or_default())
    };
    let console = [("x-tame-console", "1")];

    let (cc1, url) = start_cc();
    for dev in ["dev-remove", "dev-keep"] {
        assert_eq!(get(&format!("{url}/v1/bundle"), &[("x-tame-device", dev)]).0, 200);
        let logs = tame::link::otlp_logs(
            dev,
            &[
                json!({"ts_ms": 1000, "call": {"agent": "claude-code", "tool": "bash"}, "decision": {"effect": "allow"}}),
                json!({"ts_ms": 1100, "event": "tame.inventory", "inventory": [{"agent": "claude-code", "name": "Claude Code"}]}),
                json!({"ts_ms": 1200, "event": "tame.request", "request": {"id": if dev == "dev-remove" { "0123456789abcdef" } else { "fedcba9876543210" }, "kind": "mcp", "name": "demo"}}),
            ],
        );
        assert!(post(&format!("{url}/v1/logs"), logs, &[]).0 < 300);
    }

    assert_eq!(post(&format!("{url}/api/devices/names"), json!({"device_id": "dev-remove", "name": "Remove Mac"}), &console).0, 200);
    assert_eq!(post(&format!("{url}/api/devices/names"), json!({"device_id": "dev-keep", "name": "Keep Mac"}), &console).0, 200);
    assert_eq!(
        post(&format!("{url}/api/requests"), json!({"device": "dev-remove", "id": "0123456789abcdef", "status": "dismissed", "scope": "device"}), &console).0,
        200
    );
    assert_eq!(
        post(&format!("{url}/api/requests"), json!({"device": "dev-keep", "id": "fedcba9876543210", "status": "approved", "scope": "device"}), &console).0,
        200
    );

    let (st, mut draft) = get(&format!("{url}/api/draft"), &[]);
    assert_eq!(st, 200);
    draft["data"]["groups"] = json!({"lab": {"name": "Lab", "devices": ["dev-remove", "dev-keep"]}});
    draft["data"]["workstations"] = json!({"dev-remove": {"manage": "self"}, "dev-keep": {"device": {"observe": true}}});
    draft["data"]["assignments"] = json!({"dev-remove": {"cursor": {"status": "blocked"}}, "dev-keep": {"*": {"ruleset": "strict"}}});
    assert_eq!(post(&format!("{url}/api/draft"), json!({"data": draft["data"]}), &console).0, 200);

    // CSRF header required and invalid device_id rejected.
    assert_eq!(post(&format!("{url}/api/devices/remove"), json!({"device_id": "dev-remove"}), &[]).0, 403);
    assert_eq!(post(&format!("{url}/api/devices/remove"), json!({"device_id": "bad id"}), &console).0, 400);

    let (st, ev_before) = get(&format!("{url}/api/evidence?after=0"), &[]);
    assert_eq!(st, 200);
    let before_next = ev_before["next"].as_u64().unwrap();
    let before_epoch = ev_before["epoch"].as_u64().unwrap();
    assert_eq!(ev_before["records"].as_array().unwrap().len(), 6);

    let (st, removed) = post(&format!("{url}/api/devices/remove"), json!({"device_id": "dev-remove"}), &console);
    assert_eq!(st, 200);
    assert_eq!(
        (&removed["ok"], &removed["device_id"], &removed["removed_checkin"], &removed["removed_evidence"], &removed["draft_changed"]),
        (&json!(true), &json!("dev-remove"), &json!(true), &json!(3), &json!(true))
    );
    assert_eq!(removed["names"], json!({"dev-keep": "Keep Mac"}));

    let (st, devs) = get(&format!("{url}/api/devices"), &[]);
    assert_eq!((st, devs.as_array().unwrap().len(), devs[0]["device_id"].as_str()), (200, 1, Some("dev-keep")));
    assert_eq!(get(&format!("{url}/api/devices/names"), &[]), (200, json!({"names": {"dev-keep": "Keep Mac"}})));

    let (st, ev_after) = get(&format!("{url}/api/evidence?after={before_next}&epoch={before_epoch}"), &[]);
    assert_eq!(st, 200);
    assert_eq!(ev_after["reset"], true);
    assert!(ev_after["epoch"].as_u64().unwrap() > before_epoch);
    let recs = ev_after["records"].as_array().unwrap();
    assert_eq!(recs.len(), 3);
    assert!(recs.iter().all(|r| r["resource"]["device.id"] == "dev-keep"));

    let (st, reqs) = get(&format!("{url}/api/requests"), &[]);
    assert_eq!(st, 200);
    let decided = reqs["decided"].as_array().unwrap();
    assert_eq!((decided.len(), decided[0]["device"].as_str()), (1, Some("dev-keep")));

    let (st, draft_after) = get(&format!("{url}/api/draft"), &[]);
    assert_eq!(st, 200);
    assert!(draft_after["data"]["workstations"].get("dev-remove").is_none());
    assert!(draft_after["data"]["workstations"].get("dev-keep").is_some());
    assert!(draft_after["data"]["assignments"].get("dev-remove").is_none());
    assert!(draft_after["data"]["assignments"].get("dev-keep").is_some());
    assert_eq!(draft_after["data"]["groups"]["lab"]["devices"], json!(["dev-keep"]));

    // Removal persists across AgentTame Hub restart, and repeat calls are idempotent.
    drop(cc1);
    let (_cc2, url2) = start_cc();
    let (st, ev_restarted) = get(&format!("{url2}/api/evidence?after=0"), &[]);
    assert_eq!(st, 200);
    let recs2 = ev_restarted["records"].as_array().unwrap();
    assert_eq!(recs2.len(), 3);
    assert!(recs2.iter().all(|r| r["resource"]["device.id"] == "dev-keep"));
    assert_eq!(get(&format!("{url2}/api/devices/names"), &[]), (200, json!({"names": {"dev-keep": "Keep Mac"}})));
    assert_eq!(get(&format!("{url2}/api/requests"), &[]).1["decided"].as_array().unwrap().len(), 1);
    assert_eq!(get(&format!("{url2}/api/draft"), &[]).1["data"]["groups"]["lab"]["devices"], json!(["dev-keep"]));

    let (st, again) = post(&format!("{url2}/api/devices/remove"), json!({"device_id": "dev-remove"}), &console);
    assert_eq!(st, 200);
    assert_eq!(
        (&again["ok"], &again["removed_checkin"], &again["removed_evidence"], &again["draft_changed"]),
        (&json!(true), &json!(false), &json!(0), &json!(false))
    );

    let _ = fs::remove_dir_all(&root);
}

/// AgentTame Hubs form a cluster. Each keeps its own data folder, signing key and revision numbers and works alone;
/// they converge on the policy, device names, answers, evidence, check-ins and removals by (version, datetime).
#[test]
fn control_centers_form_a_cluster_and_converge() {
    use std::os::unix::fs::PermissionsExt;
    let root = Path::new(DIR).join(format!("cluster-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let start = |name: &str, listen: &str, interval_ms: &str| {
        let mut cc = Command::new(env!("CARGO_BIN_EXE_tamehub"))
            .args(["serve", "--listen", listen, "--data", s(&root.join(name))])
            .env("TAMEHUB_CLUSTER_INTERVAL_MS", interval_ms) // a long one: the test pulls when it wants to
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let url = cc_banner(cc.stderr.take().unwrap());
        (Kill(cc), url)
    };
    let http = console_agent();
    let raw = |url: &str, path: &str, headers: &[(&str, &str)]| {
        let mut req = http.get(&format!("{url}{path}"));
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut resp = req.call().unwrap();
        let sig = resp.headers().get("x-tame-signature").and_then(|v| v.to_str().ok()).map(str::to_string);
        (resp.status().as_u16(), sig, resp.body_mut().read_to_vec().unwrap())
    };
    let get = |url: &str, path: &str| {
        let (code, _, body) = raw(url, path, &[]);
        (code, serde_json::from_slice::<Value>(&body).unwrap_or_default())
    };
    let post_with = |url: &str, path: &str, body: Value, headers: &[(&str, &str)]| {
        let mut req = http.post(&format!("{url}{path}")).header("content-type", "application/json");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut resp = req.send(body.to_string()).unwrap();
        (resp.status().as_u16(), serde_json::from_str::<Value>(&resp.body_mut().read_to_string().unwrap()).unwrap_or_default())
    };
    let post = |url: &str, path: &str, body: Value| post_with(url, path, body, &[("x-tame-console", "1")]);
    let status = |url: &str| get(url, "/api/cluster").1;
    let sync = |url: &str| {
        let (code, out) = post(url, "/api/cluster/sync", json!({}));
        assert_eq!(code, 200, "{out}");
        out
    };
    let draft = |url: &str| get(url, "/api/draft").1["data"].clone();
    let publish = |url: &str, data: &Value| {
        assert_eq!(post(url, "/api/draft", json!({"data": data})), (200, json!({"ok": true})));
        let (code, out) = post(url, "/api/publish", json!({}));
        assert_eq!(code, 200, "{out}");
        out["revision"].as_u64().unwrap()
    };
    let bundle = |url: &str| get(url, "/api/bundle").1;
    let device_ids = |url: &str| get(url, "/api/devices").1.as_array().unwrap().iter().map(|d| d["device_id"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    let records = |url: &str, pick: &dyn Fn(&Value) -> bool| get(url, "/api/evidence?after=0").1["records"].as_array().unwrap().iter().filter(|r| pick(r)).count();
    let of_dev1 = |r: &Value| r["resource"]["device.id"] == "dev-1";
    let node = |st: &Value, name: &str| st["nodes"].as_array().unwrap().iter().find(|n| n["name"] == name).cloned().unwrap_or_else(|| panic!("no node {name} in {st}"));

    let (a, a_url) = start("a", "127.0.0.1:0", "600000");
    let (_b, b_url) = start("b", "127.0.0.1:0", "600000");

    // Outside a cluster there is nothing to see, and the peer routes are closed.
    assert_eq!(status(&a_url), json!({"available": true, "enabled": false}));
    assert_eq!(post(&a_url, "/api/cluster/sync", json!({})).0, 409);
    assert_eq!(raw(&a_url, "/v1/cluster/evidence?after=0", &[]).0, 409);
    assert_eq!(post_with(&a_url, "/api/cluster/create", json!({}), &[]).0, 403); // the console's header is needed

    // b has a policy of its own, and a draft it has not published.
    let mut own = draft(&b_url);
    own["groups"] = json!({"own": {"name": "Own of B", "devices": []}});
    assert_eq!(publish(&b_url, &own), 2);
    own["groups"]["own"]["name"] = json!("Unpublished draft of B");
    assert_eq!(post(&b_url, "/api/draft", json!({"data": own})).0, 200);

    // a starts the cluster; a wrong secret gets nowhere.
    let (code, made) = post(&a_url, "/api/cluster/create", json!({"name": "alpha", "url": a_url}));
    assert_eq!(code, 200, "{made}");
    let secret = made["secret"].as_str().unwrap().to_string();
    assert_eq!((made["nodes"].as_array().unwrap().len(), secret.len()), (1, 64));
    assert_eq!(fs::metadata(root.join("a/cluster.json")).unwrap().permissions().mode() & 0o777, 0o600);
    let sync_body = json!({"node": {"node_id": "0123456789abcdef", "name": "x", "url": "http://x:1"}, "digest": {}, "checkins": {}});
    assert_eq!(post_with(&a_url, "/v1/cluster/sync", sync_body.clone(), &[]).0, 401);
    assert_eq!(post_with(&a_url, "/v1/cluster/sync", sync_body, &[("x-tame-cluster", "nope")]).0, 401);
    assert_eq!(raw(&a_url, "/v1/cluster/evidence?after=0", &[("x-tame-cluster", "nope")]).0, 401);
    assert_eq!(post(&b_url, "/api/cluster/join", json!({"url": a_url, "secret": "nope", "name": "bravo", "advertise": b_url})).0, 400);
    assert_eq!(status(&b_url)["enabled"], false);

    // b joins: it takes the cluster's policy (its draft is kept), but keeps its own key and its own revision numbers.
    let (code, joined) = post(&b_url, "/api/cluster/join", json!({"url": a_url, "secret": secret, "name": "bravo", "advertise": b_url}));
    assert_eq!(code, 200, "{joined}");
    assert_eq!(joined["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(status(&a_url)["nodes"].as_array().unwrap().len(), 2);
    let (a_bundle, b_bundle) = (bundle(&a_url), bundle(&b_url));
    assert_eq!(a_bundle["data"], b_bundle["data"]);
    assert_ne!(a_bundle["public_key"], b_bundle["public_key"]);
    assert_eq!((a_bundle["revision"].as_u64(), b_bundle["revision"].as_u64()), (Some(1), Some(3)));
    let kept: Vec<_> = fs::read_dir(root.join("b/cluster-backup")).unwrap().map(|e| fs::read_to_string(e.unwrap().path()).unwrap()).collect();
    assert!(kept.len() == 1 && kept[0].contains("Unpublished draft of B"));
    let (sig, body) = { let (_, sig, body) = raw(&b_url, "/v1/bundle", &[]); (sig.unwrap(), body) };
    assert!(tame::link::verify_bundle(&body, &sig, b_bundle["public_key"].as_str().unwrap()).is_ok(), "b signs with its own key");
    assert!(tame::link::verify_bundle(&body, &sig, a_bundle["public_key"].as_str().unwrap()).is_err());

    // A publish on one node reaches the other, which publishes it under its own revision; the later publish wins either way.
    let mut data = draft(&a_url);
    data["groups"] = json!({"lab": {"name": "Lab", "devices": []}});
    assert_eq!(publish(&a_url, &data), 2);
    sync(&b_url);
    assert_eq!((bundle(&b_url)["data"].clone(), bundle(&b_url)["revision"].as_u64()), (data.clone(), Some(4)));
    let mut at_b = draft(&b_url);
    at_b["groups"]["lab"]["name"] = json!("Lab by B");
    assert_eq!(publish(&b_url, &at_b), 5);
    sync(&a_url);
    assert_eq!(bundle(&a_url)["data"]["groups"]["lab"]["name"], "Lab by B");
    // Both publish while apart: after they meet, both hold the later one.
    let mut at_a = draft(&a_url);
    at_a["groups"]["lab"]["name"] = json!("Lab by A");
    publish(&a_url, &at_a);
    thread::sleep(Duration::from_millis(30));
    at_b["groups"]["lab"]["name"] = json!("Lab by B, later");
    publish(&b_url, &at_b);
    sync(&a_url);
    sync(&b_url);
    assert_eq!((bundle(&a_url)["data"]["groups"]["lab"]["name"].clone(), bundle(&b_url)["data"]["groups"]["lab"]["name"].clone()), (json!("Lab by B, later"), json!("Lab by B, later")));

    // A name, and clearing it; an answer to a request.
    assert_eq!(post(&a_url, "/api/devices/names", json!({"device_id": "dev-1", "name": "Alpha Mac"})).0, 200);
    sync(&b_url);
    assert_eq!(get(&b_url, "/api/devices/names").1, json!({"names": {"dev-1": "Alpha Mac"}}));
    assert_eq!(post(&b_url, "/api/devices/names", json!({"device_id": "dev-1", "name": ""})).0, 200);
    sync(&a_url);
    assert_eq!(get(&a_url, "/api/devices/names").1, json!({"names": {}}));
    let answer = json!({"device": "dev-1", "id": "0123456789abcdef", "status": "approved", "scope": "fleet"});
    assert_eq!(post(&a_url, "/api/requests", answer).0, 200);
    sync(&b_url);
    assert_eq!(get(&b_url, "/api/requests").1["decided"][0]["status"], "approved");

    // dev-1 uses a: its check-in and evidence reach b, and come back to a without being kept twice.
    assert_eq!(raw(&a_url, "/v1/bundle", &[("x-tame-device", "dev-1")]).0, 200);
    let call = json!({"ts_ms": 1000, "call": {"agent": "claude-code", "tool": "bash"}, "decision": {"effect": "allow"}});
    let inventory = json!({"ts_ms": 1100, "event": "tame.inventory", "inventory": [{"agent": "claude-code", "name": "Claude Code"}]});
    assert!(post(&a_url, "/v1/logs", tame::link::otlp_logs("dev-1", &[call, inventory])).0 < 300);
    assert_eq!(post(&a_url, "/api/requests/new", json!({"kind": "mcp", "agent": "claude-code", "name": "acme-mcp"})).0, 200);
    sync(&b_url);
    sync(&a_url);
    let seen = |url: &str| get(url, "/api/devices").1.as_array().unwrap().iter().find(|d| d["device_id"] == "dev-1").map(|d| d["last_seen_ms"].clone());
    assert!(seen(&a_url).is_some() && seen(&a_url) == seen(&b_url));
    // At b the device is a's: b does not count it as its own, and does not judge the revision it runs (a's numbering).
    let device = |url: &str| get(url, "/api/devices").1.as_array().unwrap().iter().find(|d| d["device_id"] == "dev-1").cloned().unwrap();
    let alpha = status(&a_url)["node_id"].as_str().unwrap().to_string();
    let remote = device(&b_url);
    assert_eq!((remote["node"].as_str(), remote["via"].as_str(), remote["revision"].clone()), (Some(alpha.as_str()), Some("alpha"), Value::Null));
    assert!(device(&a_url).get("node").is_none(), "its own device, back from b, stays its own");
    assert_eq!((node(&status(&b_url), "bravo")["devices"].clone(), node(&status(&a_url), "alpha")["devices"].clone()), (json!(0), json!(1)));
    for url in [&a_url, &b_url] {
        assert_eq!(records(url, &of_dev1), 2, "each record once, wherever it was read");
        assert_eq!(records(url, &|r| r["body"]["event"] == "tame.request"), 1);
    }

    // A skill package comes across with the policy that lists it.
    let skill = root.join("src/demo-skill");
    fs::create_dir_all(&skill).unwrap();
    fs::write(skill.join("SKILL.md"), "---\ndescription: v1\n---\n").unwrap();
    let (code, entry) = post(&a_url, "/api/skills", json!({"path": skill}));
    assert_eq!(code, 200, "{entry}");
    let mut with_skill = draft(&a_url);
    with_skill["skill_library"] = json!({"demo-skill": entry});
    publish(&a_url, &with_skill);
    sync(&b_url);
    let sha = entry["sha256"].as_str().unwrap();
    let (code, _, bytes) = raw(&b_url, &format!("/v1/skills/{sha}"), &[]);
    assert_eq!((code, tame::link::sha256_hex(&bytes).as_str()), (200, sha));
    assert_eq!(bundle(&b_url)["data"]["skill_library"]["demo-skill"]["sha256"], sha);

    // a removes dev-1 and pulls from b before b has heard: b's older evidence and check-in do not bring it back.
    assert_eq!(post(&a_url, "/api/devices/remove", json!({"device_id": "dev-1"})).0, 200);
    sync(&a_url);
    assert!(!device_ids(&a_url).contains(&"dev-1".to_string()) && records(&a_url, &of_dev1) == 0);
    sync(&b_url);
    assert!(!device_ids(&b_url).contains(&"dev-1".to_string()) && records(&b_url, &of_dev1) == 0);
    assert_eq!(get(&b_url, "/api/requests").1["decided"], json!([]));
    // A device that reports again afterwards is back.
    thread::sleep(Duration::from_millis(30));
    assert_eq!(raw(&b_url, "/v1/bundle", &[("x-tame-device", "dev-1")]).0, 200);
    sync(&a_url);
    assert!(device_ids(&a_url).contains(&"dev-1".to_string()));

    // a stops: b carries on alone, sees a as offline, and keeps publishing. a comes back from its own folder, still in the cluster.
    let port = a_url.rsplit(':').next().unwrap().to_string();
    drop(a);
    let offline = node(&sync(&b_url), "alpha");
    assert!(offline["state"] == "offline" && !offline["last_error"].as_str().unwrap().is_empty(), "{offline}");
    let mut alone = draft(&b_url);
    alone["groups"]["lab"]["name"] = json!("Lab while a was down");
    publish(&b_url, &alone);
    assert_eq!(raw(&b_url, "/v1/bundle", &[]).0, 200);
    let (_a, again) = start("a", &format!("127.0.0.1:{port}"), "600000");
    assert_eq!((again.as_str(), status(&a_url)["enabled"].clone()), (a_url.as_str(), json!(true)));
    sync(&a_url);
    assert_eq!(bundle(&a_url)["data"]["groups"]["lab"]["name"], "Lab while a was down");

    // A third node pulls on its own, hears of b through a, and ends with the same registers as the others.
    let (_c, c_url) = start("c", "127.0.0.1:0", "200");
    let (code, joined) = post(&c_url, "/api/cluster/join", json!({"url": a_url, "secret": secret, "name": "charlie", "advertise": c_url}));
    assert_eq!(code, 200, "{joined}");
    assert_eq!(status(&c_url)["nodes"].as_array().unwrap().len(), 3);
    wait_until("charlie to hold the cluster's policy", || bundle(&c_url)["data"] == bundle(&a_url)["data"]);
    wait_until("every node to hold the same registers", || {
        sync(&a_url);
        sync(&b_url);
        let roots = [&a_url, &b_url, &c_url].map(|u| status(u)["root"].clone());
        roots[0] == roots[1] && roots[1] == roots[2]
    });
    assert!(status(&a_url)["nodes"].as_array().unwrap().iter().all(|n| n["in_sync"] == true));

    // a removes charlie, which finds out on its next pull; bravo leaves and carries on alone.
    let charlie = status(&c_url)["node_id"].as_str().unwrap().to_string();
    assert_eq!(post(&a_url, "/api/cluster/leave", json!({"node_id": charlie})).0, 200);
    wait_until("charlie to find out", || status(&c_url)["enabled"] == false);
    assert_eq!(post(&b_url, "/api/cluster/leave", json!({})).0, 200);
    assert!(status(&b_url)["enabled"] == false && !root.join("b/cluster.json").exists());
    assert_eq!(raw(&b_url, "/v1/bundle", &[]).0, 200);
    let after = sync(&a_url);
    assert_eq!((node(&after, "bravo")["state"].clone(), node(&after, "charlie")["state"].clone()), (json!("removed"), json!("removed")));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fleet_alerts_kill_switch_compliance_and_audit() {
    let root = PathBuf::from(DIR).join(format!("cc-fleet-features-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let setup = tame::hub::init(&root).unwrap();
    let srv = tame::hub::Server::new(std::net::TcpListener::bind("127.0.0.1:0").unwrap(), setup.bundles(), root.join("evidence.jsonl"), Some(setup)).unwrap();
    let console = srv.console_url();
    let (url, tok) = console.split_once("/#t=").unwrap();
    let url = url.to_string();
    let tok = tok.to_string();
    let _handle = thread::spawn(move || srv.run());
    let http = ureq::Agent::config_builder().http_status_as_error(false).build();
    let http: ureq::Agent = http.into();

    let get_j = |p: &str| {
        let mut r = http.get(&format!("{url}{p}")).header("x-tame-session", &tok).call().unwrap();
        serde_json::from_str::<Value>(&r.body_mut().read_to_string().unwrap()).unwrap()
    };
    let post_j = |p: &str, body: Value| {
        let mut r = http
            .post(&format!("{url}{p}"))
            .header("x-tame-session", &tok)
            .header("x-tame-console", "1")
            .header("content-type", "application/json")
            .send(body.to_string())
            .unwrap();
        (r.status().as_u16(), serde_json::from_str::<Value>(&r.body_mut().read_to_string().unwrap()).unwrap_or_default())
    };

    // Device poll & honeytoken OTLP ingest -> FLT-HNY-01 alert + sessions/honeytokens + OCSF export
    let poll = http.get(&format!("{url}/v1/bundle")).header("x-tame-device", "ws-1").header("x-tame-revision", "1").call().unwrap();
    assert_eq!(poll.headers().get("x-tame-kill-switch").and_then(|v| v.to_str().ok()), Some("0"));
    let ev = json!({
        "ts_ms": tame::link::now_ms(),
        "mode": "enforce",
        "revision": 1,
        "call": {"agent": "claude-code", "session": "sess-1", "honeytoken_hit": true, "tool": {"kind": "read", "name": "Read"}, "paths": ["~/.agenttame/honeytokens/aws_prod_credentials"], "monitor": {"score": 100}},
        "decision": {"effect": "deny", "rules": ["WS-HNY-01: canary read"]},
        "chain": {"seq": 1, "prev": "0000000000000000000000000000000000000000000000000000000000000000", "hash": "abc"}
    });
    let otlp = tame::link::otlp_logs("ws-1", &[ev]);
    let up = http.post(&format!("{url}/v1/logs")).header("content-type", "application/json").send(otlp.to_string()).unwrap();
    assert_eq!(up.status().as_u16(), 200);

    let alerts = get_j("/api/alerts");
    assert!(alerts["alerts"].as_array().unwrap().iter().any(|a| a["rule_id"] == "FLT-HNY-01"));
    let aid = alerts["alerts"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(post_j("/api/alerts", json!({"id": aid, "status": "Contained", "assignee": "alice", "comment": "Checking ws-1"})).0, 200);
    assert_eq!(get_j("/api/honeytokens")["trigger_count"], 1);
    assert_eq!(get_j("/api/sessions")["sessions"].as_array().unwrap().len(), 1);

    // Kill switch activation reflects in device health ("isolated") & /v1/bundle header
    assert_eq!(post_j("/api/devices/kill-switch", json!({"target": "ws-1", "active": true, "reason": "Honeytoken incident"})).0, 200);
    let poll2 = http.get(&format!("{url}/v1/bundle")).header("x-tame-device", "ws-1").call().unwrap();
    assert_eq!(poll2.headers().get("x-tame-kill-switch").and_then(|v| v.to_str().ok()), Some("1"));
    let devs = get_j("/api/devices");
    assert_eq!(devs[0]["health"], "isolated");

    // Compliance & OCSF export & Red-team eval & Admin audit hash chain
    assert_eq!(post_j("/api/evaluations", json!({})).0, 200);
    let comp = get_j("/api/compliance?framework=nist_ai_rmf");
    assert_eq!(comp["framework"], "nist_ai_rmf");
    let (_, ocsf) = post_j("/api/export", json!({"format": "ocsf", "download": true}));
    assert!(ocsf["content"].as_str().unwrap().contains("2004"));
    let audit = get_j("/api/audit");
    assert_eq!(audit["verification"]["valid"], true);
    assert!(!audit["entries"].as_array().unwrap().is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn channel_v2_enforces_device_identity_e2e_sealing_anti_replay_and_signed_control() {
    use tame::channel::{self, ChannelSigner};
    use std::io::{Read as _, Write as _};
    use std::sync::{Arc, atomic::{AtomicBool, Ordering}};

    let dir = PathBuf::from(DIR).join(format!("cc-channel-v2-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let cc_dir = dir.join("cc");
    let setup = tame::hub::init(&cc_dir).unwrap();
    let pub_key = setup.public_key.clone();

    let srv = tame::hub::Server::with_options(
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        setup.bundles(),
        setup.evidence(),
        Some(setup),
        tame::hub::WebAuthOptions { require_device_auth: true, ..Default::default() },
    )
    .unwrap();
    let console = srv.console_url();
    let (url, tok) = console.split_once("/#t=").unwrap();
    let url = url.to_string();
    let admin_tok = tok.to_string();
    let _srv_thread = thread::spawn(move || srv.run());

    let http: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();

    // 1. Strict mode rejects unauthenticated /v1/bundle and /v1/logs with 401
    let r_unauth_bundle = http.get(&format!("{url}/v1/bundle")).header("x-tame-device", "ws-sec-1").call().unwrap();
    assert_eq!(r_unauth_bundle.status().as_u16(), 401);
    let otlp_plain = tame::link::otlp_logs("ws-sec-1", &[json!({"ts_ms": 1, "event": "tame.toolcall.decision"})]);
    let r_unauth_logs = http
        .post(&format!("{url}/v1/logs"))
        .header("content-type", "application/json")
        .send(otlp_plain.to_string())
        .unwrap();
    assert_eq!(r_unauth_logs.status().as_u16(), 401);

    // 2. Non-loopback plain http:// refused without opt-in
    let lan_cfg = tame::link::Config {
        control_center: "http://192.168.1.50:8480".into(),
        bundle_public_key: pub_key.clone(),
        state_dir: dir.join("lan"),
        device_id: "ws-sec-1".into(),
        poll_seconds: 60,
        flush_seconds: 30,
        device_cert: None,
        enroll_token: None,
        allow_insecure_http: false,
        ca_pem: None,
        key_path: None,
        channel: Arc::default(),
    };
    assert!(lan_cfg.check().is_err());

    // 3. Admin mints a single-use enrollment token
    let mut r_tok = http
        .post(&format!("{url}/api/enroll-tokens"))
        .header("x-tame-session", &admin_tok)
        .header("x-tame-console", "1")
        .header("content-type", "application/json")
        .send(json!({"ttl_secs": 300, "max_uses": 1}).to_string())
        .unwrap();
    assert_eq!(r_tok.status().as_u16(), 200);
    let minted: Value = serde_json::from_str(&r_tok.body_mut().read_to_string().unwrap()).unwrap();
    let enroll_tok = minted["token"].as_str().unwrap().to_string();
    assert!(enroll_tok.starts_with("atme_"));

    // 4. Desk enrolls using code#<pub>#<token>, probes E2E sealed bundle, and rejects token reuse
    let parsed = tame::link::parse_enrollment_code(&format!("{url}#{pub_key}#{enroll_tok}")).unwrap();
    assert_eq!(parsed.token.as_deref(), Some(enroll_tok.as_str()));

    let state_dir = dir.join("dev-state");
    let cfg = tame::link::Config {
        control_center: parsed.url.clone(),
        bundle_public_key: parsed.hub_public_key.clone(),
        state_dir: state_dir.clone(),
        device_id: "ws-sec-1".into(),
        poll_seconds: 60,
        flush_seconds: 30,
        device_cert: None,
        enroll_token: None,
        allow_insecure_http: false,
        ca_pem: None,
        key_path: None,
        channel: Arc::default(),
    };
    let cert = tame::link::enroll(&cfg, &enroll_tok).unwrap();
    assert_eq!(cert.device_id, "ws-sec-1");
    assert!(state_dir.join("device_cert.json").exists());

    // Single-use token reuse fails
    let mut cfg_other = cfg.clone();
    cfg_other.device_id = "ws-sec-2".into();
    cfg_other.state_dir = dir.join("dev-state-2");
    cfg_other.channel = Arc::default();
    assert!(tame::link::enroll(&cfg_other, &enroll_tok).is_err());

    // 5. Probe + Outbox E2E flush succeeds in strict mode
    let (bundle, _) = tame::link::probe(&cfg).unwrap().unwrap();
    assert_eq!(bundle.revision, 1);

    let outbox = tame::link::Outbox::open(&state_dir).unwrap();
    outbox.push(&json!({
        "ts_ms": tame::link::now_ms(),
        "mode": "enforce",
        "revision": 1,
        "call": {"agent": "claude-code", "session": "s-v2", "tool": {"kind": "read", "name": "Read"}},
        "decision": {"effect": "allow", "rules": []},
    }));
    // Flush via spawn_with_sync + verify evidence arrives at Hub
    let active = Arc::new(std::sync::Mutex::new(tame::link::Active {
        policy: tame::Policy::from_bundle(&bundle, Some("ws-sec-1")).unwrap(),
        revision: 1,
        etag: tame::link::sha256_hex(b"{}"),
        expires_ms: Some(bundle.expires_ms),
    }));
    let link_status = Arc::new(std::sync::Mutex::new(tame::link::LinkStatus::default()));
    let closed = Arc::new(AtomicBool::new(false));
    let handle = tame::link::spawn_with_sync(
        Arc::new(cfg.clone()),
        Arc::clone(&active),
        Arc::new(outbox),
        Arc::clone(&link_status),
        Arc::clone(&closed),
        None,
        None,
    );
    handle.flush();
    wait_until("v2 encrypted logs to reach tamehub", || {
        let mut r = http.get(&format!("{url}/api/evidence")).header("x-tame-session", &admin_tok).call().unwrap();
        let ev: Value = serde_json::from_str(&r.body_mut().read_to_string().unwrap()).unwrap();
        !ev["records"].as_array().unwrap().is_empty()
    });
    closed.store(true, Ordering::SeqCst);

    // 6. Craft low-level Channel v2 requests to test replay, stale ts, and OTLP device.id spoofing
    let dev_signer = channel::Pkcs8Signer::open_or_create(&state_dir.join("device.pk8")).unwrap();
    let dev_pub = dev_signer.public_key_hex();
    let hub_pub_sha = channel::sha256_hex(&channel::unhex(&pub_key).unwrap());

    // Open session manually
    let c_epk = channel::EphemeralKey::generate().unwrap();
    let c_epk_hex = c_epk.public_hex.clone();
    let s_nonce = channel::random_hex(16).unwrap();
    let s_ts = tame::link::now_ms();
    let s_sig = channel::hex(&dev_signer.sign(&channel::session_req_msg("ws-sec-1", &c_epk_hex, s_ts, &s_nonce, &hub_pub_sha)).unwrap());
    let mut r_sess = http
        .post(&format!("{url}/v1/session"))
        .header("content-type", "application/json")
        .send(json!({"device_id": "ws-sec-1", "client_epk": c_epk_hex, "ts_ms": s_ts, "nonce": s_nonce, "sig": s_sig}).to_string())
        .unwrap();
    assert_eq!(r_sess.status().as_u16(), 200);
    let sj: Value = serde_json::from_str(&r_sess.body_mut().read_to_string().unwrap()).unwrap();
    let sid = sj["session_id"].as_str().unwrap().to_string();
    let ticket = sj["session_ticket"].as_str().unwrap().to_string();
    let keys = c_epk.derive_keys(&pub_key, &channel::unhex(&dev_pub).unwrap(), &c_epk_hex, sj["server_epk"].as_str().unwrap(), sj["server_epk"].as_str().unwrap(), &sid).unwrap();

    // 6a. OTLP spoof attempt (authenticated as ws-sec-1, payload claims device.id = victim-ws) -> 403
    let spoof_nonce = channel::random_hex(16).unwrap();
    let spoof_ts = tame::link::now_ms();
    let spoof_plain = tame::link::otlp_logs("victim-ws", &[json!({"ts_ms": spoof_ts, "event": "tame.toolcall.decision"})]).to_string();
    let spoof_env = channel::seal_bytes(
        &keys.k_c2s,
        &channel::aad_session_req(&sid, "ws-sec-1", "POST", "/v1/logs", spoof_ts, &spoof_nonce),
        spoof_plain.as_bytes(),
    )
    .unwrap();
    let spoof_wire = serde_json::to_vec(&spoof_env).unwrap();
    let spoof_sha = channel::sha256_hex(&spoof_wire);
    let spoof_sig = channel::hex(&dev_signer.sign(&channel::request_auth_msg("POST", "/v1/logs", "ws-sec-1", &sid, spoof_ts, &spoof_nonce, &spoof_sha, &hub_pub_sha)).unwrap());
    let r_spoof = http
        .post(&format!("{url}/v1/logs"))
        .header("content-type", channel::SEALED_CONTENT_TYPE)
        .header("x-tame-proto", "2")
        .header("x-tame-device", "ws-sec-1")
        .header("x-tame-ts", spoof_ts.to_string())
        .header("x-tame-nonce", &spoof_nonce)
        .header("x-tame-session-id", &sid)
        .header("x-tame-session-ticket", &ticket)
        .header("x-tame-body-sha256", &spoof_sha)
        .header("x-tame-auth", &spoof_sig)
        .header("x-tame-enc", channel::ENC_SCHEME)
        .send(&spoof_wire[..])
        .unwrap();
    assert_eq!(r_spoof.status().as_u16(), 403);

    // 6b. Replay exact same GET /v1/bundle request -> first 200, second 401
    let g_nonce = channel::random_hex(16).unwrap();
    let g_ts = tame::link::now_ms();
    let empty_sha = channel::sha256_hex(b"");
    let g_sig = channel::hex(&dev_signer.sign(&channel::request_auth_msg("GET", "/v1/bundle", "ws-sec-1", &sid, g_ts, &g_nonce, &empty_sha, &hub_pub_sha)).unwrap());
    let send_get = || {
        http.get(&format!("{url}/v1/bundle"))
            .header("x-tame-proto", "2")
            .header("x-tame-device", "ws-sec-1")
            .header("x-tame-ts", g_ts.to_string())
            .header("x-tame-nonce", &g_nonce)
            .header("x-tame-session-id", &sid)
            .header("x-tame-session-ticket", &ticket)
            .header("x-tame-body-sha256", &empty_sha)
            .header("x-tame-auth", &g_sig)
            .call()
            .unwrap()
    };
    assert_eq!(send_get().status().as_u16(), 200);
    assert_eq!(send_get().status().as_u16(), 401);

    // 6c. Stale timestamp (> 60s skew) -> 401
    let stale_ts = tame::link::now_ms() - 120_000;
    let stale_nonce = channel::random_hex(16).unwrap();
    let stale_sig = channel::hex(&dev_signer.sign(&channel::request_auth_msg("GET", "/v1/bundle", "ws-sec-1", &sid, stale_ts, &stale_nonce, &empty_sha, &hub_pub_sha)).unwrap());
    let r_stale = http
        .get(&format!("{url}/v1/bundle"))
        .header("x-tame-proto", "2")
        .header("x-tame-device", "ws-sec-1")
        .header("x-tame-ts", stale_ts.to_string())
        .header("x-tame-nonce", &stale_nonce)
        .header("x-tame-session-id", &sid)
        .header("x-tame-session-ticket", &ticket)
        .header("x-tame-body-sha256", &empty_sha)
        .header("x-tame-auth", &stale_sig)
        .call()
        .unwrap();
    assert_eq!(r_stale.status().as_u16(), 401);

    // 7. MITM proxy altering x-tame-kill-switch on response is rejected by client
    let mitm_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mitm_url = format!("http://{}", mitm_listener.local_addr().unwrap());
    let real_addr = url.trim_start_matches("http://").to_string();
    thread::spawn(move || {
        for conn in mitm_listener.incoming().take(6) {
            let Ok(mut client) = conn else { continue };
            let Ok(mut upstream) = std::net::TcpStream::connect(&real_addr) else { continue };
            let mut buf = [0u8; 65536];
            let Ok(n) = client.read(&mut buf) else { continue };
            let _ = upstream.write_all(&buf[..n]);
            let mut resp = Vec::new();
            let _ = upstream.read_to_end(&mut resp);
            let s = String::from_utf8_lossy(&resp).replace("x-tame-kill-switch: 0", "x-tame-kill-switch: 1");
            let _ = client.write_all(s.as_bytes());
        }
    });
    let mut mitm_cfg = cfg.clone();
    mitm_cfg.control_center = mitm_url;
    assert!(tame::link::probe(&mitm_cfg).is_err(), "tampered control header must fail signature check");
    assert!(!state_dir.join("REMOTE_KILL_SWITCH").exists());

    // 8. Admin revokes device identity -> subsequent client calls fail with 401
    let r_rev = http
        .post(&format!("{url}/api/devices/revoke"))
        .header("x-tame-session", &admin_tok)
        .header("x-tame-console", "1")
        .header("content-type", "application/json")
        .send(json!({"device_id": "ws-sec-1"}).to_string())
        .unwrap();
    assert_eq!(r_rev.status().as_u16(), 200);
    assert!(tame::link::probe(&cfg).is_err());

    let _ = fs::remove_dir_all(&dir);
}
