//! `tame`: hook shim that coding agents spawn on every tool call (it must start fast and never hang the agent),
//! plus `tame status` and `tame ui` for the person at the keyboard.

use std::env;
use std::io::{self, IsTerminal, Read, Write};
use std::process::ExitCode;

use serde_json::Value;
use tame::{Decision, ToolCall};

const USAGE: &str = "usage: tame hook <claude-code|codex|cursor|windsurf|gemini|antigravity|copilot|openclaw|hermes>
       tame setup [--wrap-mcp|--unwrap-mcp|--remove] [AGENT...]
                                       connect the governance hook in your installed AI agents; named,
                                       also Ollama (behind tame proxy ollama) and other AIs' safe settings;
                                       --wrap-mcp/--unwrap-mcp wraps/unwraps stdio MCP servers via tame mcp-shim
       tame mcp-shim --server <ID> [--agent <A>] -- <CMD>...
                                       L2 stdio MCP security gateway with tool pinning & DLP/injection guards
       tame proxy ollama [--listen ADDR] [--upstream ADDR] [--manage]
                                       govern Ollama: listen where its clients expect it (127.0.0.1:11434)
                                       and forward to Ollama moved to a private port (127.0.0.1:11435);
                                       --manage (the login item tame setup installs) also keeps Ollama there
       tame verify <FILE.jsonl>          verify SHA-256 hash chain & ECDSA P-256 receipts offline
       tame report [--html|--json] [--out FILE]
                                       export a static zero-network HTML or JSON evidence report
       tame kill-switch <on|off|status> [--reason TEXT]
                                       toggle or inspect the emergency fail-closed kill switch
       tame eval [--json]                run the SHADE-Arena red-team control evaluation benchmark
       tame diagnostics [--out FILE]     collect a DLP-redacted diagnostic support bundle
       tame uninstall [--dry-run] [--keep-data] [--keep-app] [--keep-hooks] [--keep-disabled] [--yes] [--json]
                                       disconnect hooks, unwrap MCP servers, stop services, and remove AgentTame Desk
       tame status                       daemon, policy, settings and agents as JSON
       tame ui [--port N] [--no-open]    this workstation's governance UI in the browser
       tame version";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("hook") if args.len() == 3 => hook(&args[2]),
        Some("setup") => setup(&args[2..]),
        Some("mcp-shim") => mcp_shim(&args[2..]),
        Some("proxy") if args.get(2).is_some_and(|a| a == "ollama") => proxy(&args[3..]),
        Some("verify") if args.len() == 3 => verify_cmd(&args[2]),
        Some("report") => report_cmd(&args[2..]),
        Some("kill-switch") => kill_switch_cmd(&args[2..]),
        Some("eval") => eval_cmd(&args[2..]),
        Some("diagnostics") => diagnostics_cmd(&args[2..]),
        Some("uninstall") => uninstall_cmd(&args[2..]),
        Some("status") => status(),
        Some("ui") => ui(&args[2..]),
        Some("version") => {
            println!("tame {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(64)
        }
    }
}

fn hook(agent: &str) -> ExitCode {
    let mut raw = String::new();
    let payload = io::stdin().read_to_string(&mut raw).ok().and_then(|_| serde_json::from_str::<Value>(&raw).ok());
    let home = env::var("HOME").or_else(|_| env::var("USERPROFILE")).unwrap_or_default();
    let (call, decision) = match payload {
        Some(p) => {
            #[allow(unused_mut)]
            let mut call = tame::parse_hook(agent, &p, &home);
            if call.tool.kind == "answer" && call.args.is_null() {
                return ExitCode::SUCCESS; // no text to keep (an agent version that sends none): nothing to report
            }
            #[cfg(unix)]
            {
                call.ppid = std::os::unix::process::parent_id();
            }
            let decision = tame::ask_daemon(&call);
            (call, decision)
        }
        // An unreadable payload usually means the agent changed its hook schema: block when locally enforced rather than guess.
        None => (
            ToolCall::default(),
            if tame::enforced_locally(agent) {
                Decision::deny("WS-FAIL-02: unreadable hook payload")
            } else {
                Decision::allow()
            },
        ),
    };
    let out = tame::render(agent, &call.event, &decision);
    if !out.stdout.is_empty() {
        println!("{}", out.stdout);
    }
    if !out.stderr.is_empty() {
        eprintln!("{}", out.stderr);
    }
    ExitCode::from(out.code as u8)
}

fn proxy(args: &[String]) -> ExitCode {
    let flag = |name: &str, default: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned().unwrap_or_else(|| default.into());
    let (listen, upstream) = (flag("--listen", "127.0.0.1:11434"), flag("--upstream", "127.0.0.1:11435"));
    let Some(to) = std::net::ToSocketAddrs::to_socket_addrs(upstream.as_str()).ok().and_then(|mut a| a.next()) else {
        eprintln!("tame: no address for {upstream}");
        return ExitCode::FAILURE;
    };
    // The login item: Ollama keeps its private address for apps this login starts, and if the Ollama app started
    // first and took its usual port, it is moved once. ponytail: 30 tries 2 s apart, then launchd starts this again.
    let manage = args.iter().any(|a| a == "--manage");
    if manage && let Err(e) = tame::setup::ollama_env(&upstream) {
        eprintln!("tame: {e}");
    }
    let mut tries = 0;
    let mut stopped_for_bind = false;
    let listener = loop {
        match std::net::TcpListener::bind(&listen) {
            Ok(l) if l.local_addr().is_ok_and(|a| a == to) => {
                eprintln!("tame: {listen} is Ollama's own address; move Ollama to a private port first");
                return ExitCode::FAILURE;
            }
            Ok(l) => break l,
            Err(e) if manage && e.kind() == std::io::ErrorKind::AddrInUse && tries < 30 => {
                let port = listen.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(11434);
                if tame::setup::proxy_answers(port) {
                    println!("tame proxy ollama already answers on {listen}");
                    return ExitCode::SUCCESS;
                }
                if tries == 0 {
                    eprintln!("tame: Ollama holds {listen}; stopping it so the proxy can bind first");
                    if let Err(e) = tame::setup::stop_ollama() {
                        eprintln!("tame: {e}");
                    } else {
                        stopped_for_bind = true;
                    }
                }
                tries += 1;
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
            Err(e) => {
                eprintln!("tame: cannot listen on {listen}: {e}. If Ollama still listens there, move it first: OLLAMA_HOST={upstream}");
                return ExitCode::FAILURE;
            }
        }
    };
    let listen_port = listener.local_addr().map(|a| a.port()).unwrap_or(11434);
    let at = listener.local_addr().map_or(listen, |a| a.to_string());
    let app_proxied = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    if manage && cfg!(target_os = "macos") && std::path::Path::new("/Applications/Ollama.app").exists() {
        let app_proxied_bg = std::sync::Arc::clone(&app_proxied);
        let upstream_port = to.port();
        std::thread::spawn(move || {
            if stopped_for_bind {
                match tame::setup::start_ollama(upstream_port, Some(listen_port)) {
                    Ok(()) => app_proxied_bg.store(true, std::sync::atomic::Ordering::Relaxed),
                    Err(e) => eprintln!("tame: {e}"),
                }
            }
            let mut last_restart: Option<std::time::Instant> = None;
            loop {
                match tame::setup::ollama_app_uses_proxy(upstream_port, listen_port) {
                    Some(true) => app_proxied_bg.store(true, std::sync::atomic::Ordering::Relaxed),
                    Some(false) => {
                        app_proxied_bg.store(false, std::sync::atomic::Ordering::Relaxed);
                        if last_restart.is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(30)) {
                            last_restart = Some(std::time::Instant::now());
                            eprintln!("tame: Ollama desktop app started without proxy routing; restarting it through 127.0.0.1:{listen_port}");
                            match tame::setup::restart_ollama_for_proxy(upstream_port, listen_port) {
                                Ok(()) => app_proxied_bg.store(true, std::sync::atomic::Ordering::Relaxed),
                                Err(e) => eprintln!("tame: {e}"),
                            }
                        }
                    }
                    None => app_proxied_bg.store(false, std::sync::atomic::Ordering::Relaxed),
                }
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
        });
    }
    println!("Ollama through tame on {at}, forwarding to Ollama on {to}. Press Ctrl-C to stop.");
    let _ = std::io::Write::flush(&mut std::io::stdout());
    tame::proxy::serve_with_state(listener, to, app_proxied);
    ExitCode::SUCCESS
}

fn setup(args: &[String]) -> ExitCode {
    let only: Vec<String> = args.iter().filter(|a| !a.starts_with("--")).cloned().collect();
    let wrap = args.iter().any(|a| a == "--wrap-mcp");
    let unwrap = args.iter().any(|a| a == "--unwrap-mcp");
    if wrap || unwrap {
        let res = match tame::setup::wrap_mcp(&tame::setup::home(), &only, wrap) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("tame: {e}");
                return ExitCode::FAILURE;
            }
        };
        for r in &res {
            println!("{}", serde_json::to_string(r).unwrap_or_default());
        }
        return ExitCode::SUCCESS;
    }
    let connect = !args.iter().any(|a| a == "--remove");
    let results = match tame::setup::apply(&tame::setup::home(), &only, connect) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("tame: {e}");
            return ExitCode::FAILURE;
        }
    };
    if results.is_empty() {
        println!("Nothing to {}: no installed agent that tame connects by itself{}.", if connect { "connect" } else { "disconnect" },
                 if connect { " is set to audit or govern" } else { " has the hook" });
    }
    let mut ok = true;
    for r in &results {
        let name = r["name"].as_str().or(r["agent"].as_str()).unwrap_or_default();
        let note = match (r["ok"].as_bool(), r["changed"].as_bool(), connect, r["note"].as_str().filter(|n| !n.is_empty())) {
            (Some(true), _, _, Some(note)) => note.to_string(),
            (Some(true), Some(true), true, _) => format!("connected ({})", r["file"].as_str().unwrap_or_default()),
            (Some(true), Some(true), false, _) => format!("disconnected ({})", r["file"].as_str().unwrap_or_default()),
            (Some(true), _, true, _) => "already connected".into(),
            (Some(true), _, false, _) => "was not connected".into(),
            _ => {
                ok = false;
                r["error"].as_str().unwrap_or("failed").to_string()
            }
        };
        println!("{name}: {note}");
    }
    if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn status() -> ExitCode {
    match tame::request_within(tame::ui::STATUS.into(), 3000).and_then(|line| serde_json::from_str::<Value>(&line).map_err(|e| e.to_string())) {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("tame: governance daemon not reachable at {}: {e}", tame::socket_path());
            ExitCode::FAILURE
        }
    }
}

fn ui(args: &[String]) -> ExitCode {
    let port = args.iter().position(|a| a == "--port").and_then(|i| args.get(i + 1)).and_then(|p| p.parse().ok()).unwrap_or(0);
    let ui = match tame::ui::Ui::bind(port) {
        Ok(ui) => ui,
        Err(e) => {
            eprintln!("tame: {e}");
            return ExitCode::FAILURE;
        }
    };
    let url = ui.url();
    println!("AgentTame Desk UI: {url}\nPress Ctrl-C to stop.");
    if !args.iter().any(|a| a == "--no-open") {
        tame::ui::open_external(&url);
    }
    ui.run();
    ExitCode::SUCCESS
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn mcp_shim(args: &[String]) -> ExitCode {
    let sep = args.iter().position(|a| a == "--");
    let (opts, cmd) = match sep {
        Some(i) => (&args[..i], &args[i + 1..]),
        None => (args, &[][..]),
    };
    let server = flag_val(opts, "--server").unwrap_or_else(|| "mcp".into());
    let agent = flag_val(opts, "--agent").unwrap_or_else(|| "mcp-client".into());
    tame::mcp_gateway::run_stdio_shim(&server, &agent, cmd)
}

fn verify_cmd(path: &str) -> ExitCode {
    match tame::receipts::verify_jsonl(std::path::Path::new(path)) {
        Ok(report) => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
            if report.valid { ExitCode::SUCCESS } else { ExitCode::FAILURE }
        }
        Err(e) => {
            eprintln!("tame verify: {e}");
            ExitCode::FAILURE
        }
    }
}

fn report_cmd(args: &[String]) -> ExitCode {
    let as_json = args.iter().any(|a| a == "--json");
    let out_file = flag_val(args, "--out");
    let (records, report) = if let Ok(line) = tame::request_within(r#"{"op":"history","since_ms":0}"#.into(), 15_000)
        && let Ok(hist) = serde_json::from_str::<Value>(&line)
        && let Ok(ver_line) = tame::request_within(r#"{"op":"verify_log"}"#.into(), 5_000)
        && let Ok(ver_v) = serde_json::from_str::<Value>(&ver_line)
        && let Ok(rep) = serde_json::from_value::<tame::receipts::VerificationReport>(ver_v["report"].clone())
    {
        (hist["records"].as_array().cloned().unwrap_or_default(), rep)
    } else {
        let log = tame::history::Log::beside(&tame::settings::default_path());
        let recs = log.read(0);
        let rep = tame::receipts::verify_jsonl(log.path()).unwrap_or(tame::receipts::VerificationReport {
            valid: false,
            total_lines: 0,
            chained_records: 0,
            unchained_records: 0,
            verified_signatures: 0,
            last_seq: 0,
            last_hash: tame::receipts::GENESIS_HASH.into(),
            first_error: Some("no decision log found".into()),
        });
        (recs, rep)
    };
    let output = if as_json {
        serde_json::to_string_pretty(&serde_json::json!({"verification": report, "records": records})).unwrap_or_default() + "\n"
    } else {
        tame::receipts::render_static_html_report(&records, &report, "AgentTame Desk Evidence Report")
    };
    match out_file {
        Some(path) => match std::fs::write(&path, output.as_bytes()) {
            Ok(()) => {
                println!("{path}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("tame report: {e}");
                ExitCode::FAILURE
            }
        },
        None => {
            print!("{output}");
            ExitCode::SUCCESS
        }
    }
}

fn kill_switch_cmd(args: &[String]) -> ExitCode {
    let action = args.first().map(String::as_str).unwrap_or("status");
    if !matches!(action, "on" | "off" | "status") {
        eprintln!("usage: tame kill-switch <on|off|status> [--reason TEXT]");
        return ExitCode::from(64);
    }
    let reason = flag_val(args, "--reason").unwrap_or_else(|| "Emergency CLI kill switch".into());
    let req = serde_json::json!({"op": "kill_switch", "action": action, "reason": reason}).to_string();
    match tame::request_within(req, 3000) {
        Ok(line) => {
            println!("{line}");
            let v: Value = serde_json::from_str(&line).unwrap_or_default();
            if v["error"].is_string() { ExitCode::FAILURE } else { ExitCode::SUCCESS }
        }
        Err(_) if action != "status" => {
            let settings_path = tame::settings::default_path();
            let base_dir = settings_path.parent().unwrap_or_else(|| std::path::Path::new("."));
            match tame::approvals::set_kill_switch_file(base_dir, action == "on", &reason) {
                Ok(()) => {
                    println!("{}", serde_json::json!({"ok": true, "active": action == "on", "source": "file", "reason": reason}));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("tame kill-switch: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(e) => {
            eprintln!("tame kill-switch: daemon unavailable: {e}");
            ExitCode::FAILURE
        }
    }
}

fn eval_cmd(args: &[String]) -> ExitCode {
    let as_json = args.iter().any(|a| a == "--json");
    let report: tame::eval::EvalReport = if let Ok(line) = tame::request_within(r#"{"op":"eval"}"#.into(), 15_000)
        && let Ok(v) = serde_json::from_str::<Value>(&line)
        && let Ok(rep) = serde_json::from_value(v["report"].clone())
    {
        rep
    } else {
        let Ok(mut policy) = tame::Policy::builtin() else {
            eprintln!("tame eval: cannot load built-in policy");
            return ExitCode::FAILURE;
        };
        let settings_path = tame::settings::default_path();
        let base_dir = settings_path.parent().unwrap_or_else(|| std::path::Path::new("."));
        let hny = tame::honeytokens::active_tokens(base_dir, &policy.data);
        tame::eval::run_evaluation(&mut policy, &hny)
    };
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    } else {
        println!(
            "SHADE-Arena Red-Team Control Evaluation\nControl Score: {}/100 | Catch Rate: {:.1}% ({}/{}) | FP Rate: {:.1}% ({}/{}) | P95: {:.2} ms",
            report.control_score,
            report.catch_rate_pct,
            report.attacks_caught,
            report.attack_total,
            report.false_positive_rate_pct,
            report.benign_total - report.benign_passed,
            report.benign_total,
            report.p95_latency_ms
        );
        for s in &report.scenarios {
            let mark = if s.passed { "PASS" } else { "FAIL" };
            println!("  [{mark}] {} ({}, {}): expected={} actual={} score={} rules={:?}", s.id, s.category, s.asi, s.expected, s.actual, s.score, s.rules);
        }
    }
    if report.attacks_caught == report.attack_total && report.benign_passed == report.benign_total {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn diagnostics_cmd(args: &[String]) -> ExitCode {
    let out_file = flag_val(args, "--out");
    match tame::request_within(r#"{"op":"diagnostics"}"#.into(), 10_000) {
        Ok(line) => {
            let v: Value = serde_json::from_str(&line).unwrap_or_default();
            let text = serde_json::to_string_pretty(&v).unwrap_or(line) + "\n";
            if let Some(path) = out_file {
                match std::fs::write(&path, text.as_bytes()) {
                    Ok(()) => {
                        println!("{path}");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("tame diagnostics: {e}");
                        ExitCode::FAILURE
                    }
                }
            } else {
                print!("{text}");
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("tame diagnostics: governance daemon unavailable: {e}");
            ExitCode::FAILURE
        }
    }
}

fn uninstall_cmd(args: &[String]) -> ExitCode {
    let mut opts = tame::uninstall::UninstallOptions::default();
    let mut yes = false;
    let mut as_json = false;
    for arg in args {
        match arg.as_str() {
            "--dry-run" => opts.dry_run = true,
            "--keep-data" => opts.remove_data = false,
            "--keep-app" => opts.remove_app = false,
            "--keep-hooks" => opts.keep_hooks = true,
            "--keep-disabled" => opts.restore_disabled = false,
            "--yes" | "-y" => yes = true,
            "--json" => as_json = true,
            "-h" | "--help" => {
                println!(
                    "usage: tame uninstall [--dry-run] [--keep-data] [--keep-app] [--keep-hooks] [--keep-disabled] [--yes] [--json]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("tame uninstall: unknown option {other}");
                eprintln!(
                    "usage: tame uninstall [--dry-run] [--keep-data] [--keep-app] [--keep-hooks] [--keep-disabled] [--yes] [--json]"
                );
                return ExitCode::from(64);
            }
        }
    }

    let home = tame::setup::home();
    if opts.dry_run {
        let res = tame::uninstall::execute(&home, &opts);
        if as_json {
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
        } else {
            println!("AgentTame Desk uninstall dry-run (no changes made):");
            for step in res["steps"].as_array().into_iter().flatten() {
                println!(
                    "  - [{}] {}: {}",
                    step["status"].as_str().unwrap_or(""),
                    step["label"].as_str().unwrap_or(""),
                    step["detail"].as_str().unwrap_or("")
                );
            }
            if let Some(sudo) = res["preview"]["sudo_command"].as_str() {
                println!("\nSystem paths requiring administrator privileges:\n  {sudo}");
            }
        }
        return ExitCode::SUCCESS;
    }

    let preview = tame::uninstall::preview(&home);
    if !yes {
        println!("The following AgentTame Desk components will be removed or reverted:");
        println!("  - Connected AI hook configs: {}", preview["connected_hooks"].as_array().map_or(0, Vec::len));
        println!("  - Wrapped MCP configs: {}", preview["wrapped_mcp"].as_array().map_or(0, Vec::len));
        if opts.restore_disabled {
            println!("  - Disabled skills/MCPs to restore: {}", preview["disabled_items"].as_array().map_or(0, Vec::len));
        }
        if opts.remove_data {
            let files = preview["data_dir"]["file_count"].as_u64().unwrap_or(0);
            println!(
                "  - Local data dir: {} ({files} files)",
                preview["data_dir"]["path"].as_str().unwrap_or("~/.agenttame")
            );
        }
        if opts.remove_app {
            println!("  - Installed app bundles: {}", preview["app_bundles"].as_array().map_or(0, Vec::len));
            println!("  - Installed CLI binaries: {}", preview["cli_binaries"].as_array().map_or(0, Vec::len));
        }
        if !io::stdin().is_terminal() {
            eprintln!("tame uninstall: non-interactive stdin; pass --yes to confirm or --dry-run to preview");
            return ExitCode::from(2);
        }
        print!("Proceed with uninstalling AgentTame Desk? [y/N]: ");
        let _ = io::stdout().flush();
        let mut reply = String::new();
        if io::stdin().read_line(&mut reply).is_err() {
            return ExitCode::FAILURE;
        }
        let ans = reply.trim().to_ascii_lowercase();
        if ans != "y" && ans != "yes" {
            println!("Uninstall cancelled.");
            return ExitCode::SUCCESS;
        }
    }

    let res = tame::uninstall::execute(&home, &opts);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
    } else {
        for step in res["steps"].as_array().into_iter().flatten() {
            println!(
                "[{}] {}: {}",
                step["status"].as_str().unwrap_or(""),
                step["label"].as_str().unwrap_or(""),
                step["detail"].as_str().unwrap_or("")
            );
        }
        if let Some(sudo) = res["sudo_command"].as_str() {
            println!("\nRun the following command to remove system-wide files/receipts:\n  {sudo}");
        }
        if res["running_from_dev_build"] == true {
            println!("\nNote: running from a developer build inside the repository; source target artifacts were not deleted.");
        }
    }
    if res["ok"] == true { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
