//! `tamed`: privileged governance daemon. Answers hook decisions over a local socket and records evidence.
//!
//! usage: tamed [--policy DIR] [--observe] [--config FILE] [--settings FILE]
//!        env: TAME_SOCKET (socket path), TAME_SCAN_SECONDS (agent scan interval, default 300),
//!             TAME_SCAN_HOMES (path list to scan instead of every home on the device)
//!
//! The policy before any signed bundle comes from `--policy DIR`, else `./policy` when there is one, else the
//! built-in policy, so a desktop install runs with no policy folder at all.
//!
//! Two modes. **Standalone** (no link file): policy comes from DIR with this device's own rule sets, protected paths,
//! approved MCP servers and AI statuses from the settings (`Settings::local_data`), rebuilt when they change, and
//! evidence stays in the decision log. **AgentTame Hub** (`--config`, default `link.json` next to the settings file,
//! see `tame::link::Config`): policy comes from signed bundles and evidence is also queued in the state directory and
//! uploaded as OTLP. A link is saved only once its AgentTame Hub has answered with policy signed by the pinned key,
//! and that policy is kept as last-known-good at once, so from then on the device enforces it offline, across
//! restarts, until a newer bundle arrives (DIR is the bootstrap only when nothing was published yet). Linking and
//! unlinking from the Workstation UI rewrite that file and switch modes while tamed runs.
//!
//! `--settings` (default `tame::settings::default_path()`) says how closely each AI agent is governed on this device,
//! monitor, audit or govern, whether it only observes, its rule set while the device is standalone, and what else to
//! detect (see `tame::settings`). While linked, the organization's managed settings (`data.device`) are in force over
//! it. `--observe` blocks nothing, whatever the settings say.
//!
//! Every decision also goes to the decision log next to the settings file (`decisions.jsonl`, see `tame::history`),
//! kept `history_days` days, which refills the recent decisions at start and feeds the reports.
//!
//! The same socket answers `{"op":"status"}` for `tame status` and `tame ui`: daemon, policy, rule sets and link state,
//! the AI agents found on this device, the catalog, settings (the device's own, the ones in force, and which of them
//! the organization manages), and the caller's own recent decisions (identified by kernel peer credentials).
//! `{"op":"history","since_ms":N}` returns the caller's logged decisions since then, newest first. Root or the
//! daemon's own user may also send `{"op":"settings","settings":{..}}` (replace the settings),
//! `{"op":"link","code":"<address>#<key>",..}` and `{"op":"unlink"}`; anyone may send `{"op":"rescan"}` (look for
//! agents now).

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};
use tame::link::{self, Active, Config, LinkStatus, Outbox};
use tame::settings::{Mode, Settings, Store};
use tame::{Decision, Policy, ToolCall, agents};

/// Recent decisions kept in memory for the status view.
const RECENT: usize = 500;
/// Most records one history request returns.
const HISTORY_MAX: usize = 20_000;
/// An unchanged inventory is still re-reported this often, as a heartbeat.
const INVENTORY_HEARTBEAT_MS: u64 = 6 * 3600 * 1000;

/// The AgentTame Hub link as it is now. Linking from the settings page replaces it while tamed runs.
#[derive(Default)]
struct Linked {
    cfg: Option<Arc<Config>>,
    outbox: Option<Arc<Outbox>>,
    status: Arc<Mutex<LinkStatus>>,
    /// Set when this link is replaced: its threads stop and never install another bundle.
    closed: Arc<AtomicBool>,
    handle: Option<link::LinkHandle>,
    /// Standalone: the device's own policy choices the active policy was built with (`Settings::own_policy`).
    own_policy: Option<Value>,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--apply-skills") {
        return tame::skills::child_main(); // the installer tamed starts as the user whose skills folders it writes (see tame::skills)
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("usage: tamed [--policy DIR] [--observe] [--config FILE] [--settings FILE]\n       env: TAME_SOCKET, TAME_SCAN_SECONDS, TAME_SCAN_HOMES");
        return ExitCode::SUCCESS;
    }
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(PathBuf::from);
    if let Some(s) = flag("--socket") {
        unsafe {
            std::env::set_var("TAME_SOCKET", s);
        }
    }
    let observe = args.iter().any(|a| a == "--observe");
    let dir = flag("--policy");
    let settings = Arc::new(Store::new(flag("--settings").unwrap_or_else(tame::settings::default_path)));
    let link_path = flag("--config").unwrap_or_else(|| settings.path.with_file_name("link.json"));

    let base_dir = settings.path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new(".")).to_path_buf();
    let cfg = match Config::load(&link_path) {
        Ok(Some(mut c)) => {
            c.key_path = Some(base_dir.join("receipt.pk8"));
            if c.device_cert.is_none()
                && let Some(tok) = c.enroll_token.clone()
                && let Ok(cert) = link::enroll(&c, &tok)
            {
                c.device_cert = Some(cert);
                c.enroll_token = None;
                if let Ok(txt) = serde_json::to_string_pretty(&c) {
                    let _ = link::write_atomic(&link_path, format!("{txt}\n").as_bytes());
                }
            }
            Some(c)
        }
        Ok(None) => None,
        Err(e) => return fail(&e),
    };
    // Last-known-good signed bundle first; the bootstrap directory only when this device has none yet.
    let own = settings.get();
    let initial = match cfg.as_ref().and_then(link::load_last_known_good) {
        Some(lkg) => lkg,
        None => match bootstrap(dir.as_deref(), cfg.is_none().then_some(&own)) {
            Ok(a) => a,
            Err(e) => return fail(&format!("no usable policy: {e}")),
        },
    };
    eprintln!("tamed: enforcing policy revision {}", initial.revision);
    let active = Arc::new(Mutex::new(initial));
    let inventory = Arc::new(Mutex::new(Vec::new()));
    let (rescan, rescan_requests) = mpsc::sync_channel(1);
    let log = Arc::new(tame::history::Log::beside(&settings.path));
    let requests = Arc::new(tame::requests::Store::open(&settings.path));
    let link = Arc::new(Mutex::new(Linked { own_policy: cfg.is_none().then(|| own.own_policy()), ..Default::default() }));
    match cfg {
        Some(c) => match Outbox::open(&c.state_dir) {
            Ok(o) => *lock(&link) = start_link(c, Arc::new(o), &active, &log, &inventory, &requests, &rescan, &settings),
            Err(e) => return fail(&format!("state directory {}: {e}", c.state_dir.display())),
        },
        None => eprintln!("tamed: standalone, not linked to an AgentTame Hub (no {})", link_path.display()),
    }
    eprintln!("tamed: settings {} (default level: {:?})", settings.path.display(), settings.get().default_mode);
    spawn_scanner(Arc::clone(&active), Arc::clone(&inventory), Arc::clone(&link), Arc::clone(&settings), rescan_requests);
    spawn_skill_sync(Arc::clone(&active), Arc::clone(&link), Arc::clone(&settings));
    #[cfg(unix)]
    let own_uid = Some(tame::os::euid());
    #[cfg(not(unix))]
    let own_uid: Option<u32> = None; // ponytail: Windows callers are not attributed yet, so settings change by file only

    let socket = tame::socket_path();
    let started_ms = link::now_ms();
    let hny_tokens = Arc::new(Mutex::new(if own.honeytokens_active() {
        tame::honeytokens::ensure_planted(&base_dir, &lock(&active).policy.data).unwrap_or_default()
    } else {
        Vec::new()
    }));
    let chain = Arc::new(Mutex::new(tame::receipts::ChainState::open(&base_dir, log.path()).ok()));
    let tracker = Arc::new(Mutex::new(tame::monitor::SessionTracker::default()));
    let approval_store = Arc::new(Mutex::new(tame::approvals::ApprovalStore::default()));
    let kill_state = Arc::new(Mutex::new(tame::approvals::KillSwitchState::default()));
    let creds_findings = Arc::new(Mutex::new(Vec::<Value>::new()));
    let memory_findings = Arc::new(Mutex::new(Vec::<Value>::new()));
    let last_eval = Arc::new(Mutex::new(Option::<tame::eval::EvalReport>::None));

    let checker = Arc::new(tame::prompt_check::Checker::new(settings.path.with_file_name("prompt-check")));
    checker.sync(settings.get().prompt_check); // loading takes a while: start before the first prompt
    let kept = settings.get().history_days() * 86_400_000;
    let earlier = log.read(started_ms.saturating_sub(kept));
    let recent: Arc<Mutex<VecDeque<Value>>> = Arc::new(Mutex::new(earlier.into_iter().rev().take(RECENT).rev().collect()));
    spawn_ollama_app_reader(Arc::clone(&active), Arc::clone(&link), Arc::clone(&settings), Arc::clone(&checker),
                            Arc::clone(&log), Arc::clone(&recent), Arc::clone(&chain));
    spawn_threat_scanner(Arc::clone(&active), Arc::clone(&link), Arc::clone(&settings), Arc::clone(&hny_tokens),
                         Arc::clone(&creds_findings), Arc::clone(&memory_findings), base_dir.clone());
    // Hermes reports a session's chat platform only when the session starts; remember it for its tool calls.
    let sessions: Mutex<HashMap<String, String>> = Mutex::new(HashMap::new());
    eprintln!("tamed: listening on {socket} ({} mode)", if observe { "observe" } else { "enforce" });

    // ponytail: one engine behind a global lock; hook traffic is human-paced. Clone engines per thread if profiles say so.
    let served = tame::serve(&socket, move |uid, pid, line| {
        let request: Value = serde_json::from_str(line).unwrap_or_default();
        // Settings and the link are the device's, not any one user's: root, or the account the daemon runs as (development).
        let may_configure = uid.is_some() && (uid == Some(0) || uid == own_uid);
        let own = settings.get();
        sync_own_policy(&own, &link, &active, dir.as_deref());
        let (s, managed) = in_force(&own, &active, lock(&link).cfg.is_some());
        let observing = observe || s.observe;
        checker.sync(s.prompt_check);
        match request.get("op").and_then(Value::as_str) {
            Some("status") => {
                let (cfg, pending, link_status) = {
                    let l = lock(&link);
                    (l.cfg.clone(), l.outbox.as_ref().map_or(0, |o| o.pending_count()), lock(&l.status).clone())
                };
                let (ks_active, ks_reason, ks_source) = kill_switch_status(&kill_state, &base_dir, &link);
                let a = lock(&active);
                let source = if a.revision > 0 { "bundle" } else { "local" };
                let policy = json!({"revision": a.revision, "source": source, "sha256": a.etag, "expires_ms": a.expires_ms});
                let (catalog, rules) = (catalog(&s, &a.policy, cfg.is_some()), a.policy.rules.clone());
                let (rulesets, default_ruleset) = (a.policy.data["rulesets"].clone(), a.policy.data["default_ruleset"].clone());
                let (group, self_managed) = (a.policy.data["group"].clone(), a.policy.data["self_managed"].clone());
                let prompt_policy = a.policy.data["prompt_policy"].clone();
                let (paths, mcp, skills) = (a.policy.data["sensitive_path_prefixes"].clone(), a.policy.data["mcp_registry"].clone(), a.policy.data["skills_registry"].clone());
                drop(a);
                let mut agents = tame::visible_inventory(uid, lock(&inventory).iter());
                tame::mark_active(&mut agents, lock(&recent).iter(), link::now_ms());
                let link_json = cfg.map(|c| {
                    json!({"control_center": c.control_center, "device_id": c.device_id, "poll_seconds": c.poll_seconds,
                           "flush_seconds": c.flush_seconds, "key_fingerprint": link::fingerprint(&c.bundle_public_key),
                           "pending": pending, "status": link_status})
                });
                let chain_info = lock(&chain).as_ref().map(|c| {
                    json!({"key_id": c.key_id(), "seq": c.seq, "last_hash": c.prev_hash})
                });
                let now_ms = link::now_ms();
                let approvals = if uid.is_some() { lock(&approval_store).list_json(now_ms) } else { Vec::new() };
                let mut out = json!({
                    "version": env!("CARGO_PKG_VERSION"), "mode": if observing { "observe" } else { "enforce" },
                    "observe_forced": observe, "started_ms": started_ms, "decision_log": log.path(),
                    "device_id": link_json.as_ref().map(|l| l["device_id"].clone()), "device_name": default_device_id(),
                    "policy": policy, "group": group, "self_managed": self_managed, "link": link_json, "link_path": link_path,
                    "agents": agents,
                    "catalog": catalog, "rules": rules, "rulesets": rulesets, "default_ruleset": default_ruleset,
                    "sensitive_path_prefixes": paths, "mcp_registry": mcp, "skills_registry": skills,
                    "settings": own, "settings_in_force": s, "managed": managed,
                    "prompt_check": checker.status(), "prompt_policy": prompt_policy,
                    "settings_path": settings.path, "settings_editable": may_configure, "may_control": may_configure,
                    "kill_switch": {"active": ks_active, "reason": ks_reason, "source": ks_source},
                    "approvals": approvals,
                    "honeytokens": tame::honeytokens::summary_json(&lock(&hny_tokens)),
                    "credential_exposures": lock(&creds_findings).clone(),
                    "memory_findings": lock(&memory_findings).clone(),
                    "last_eval": lock(&last_eval).clone(),
                    "chain": chain_info,
                    "process": {"pid": std::process::id(), "exe": std::env::current_exe().ok(), "args": std::env::args().skip(1).collect::<Vec<_>>(),
                                "cwd": std::env::current_dir().ok(), "socket": tame::socket_path()},
                    "decisions_visible": uid.is_some(), "decisions": tame::visible_decisions(uid, lock(&recent).iter().rev(), 200),
                    "requests": requests.visible(uid),
                });
                out["settings_initialized"] = json!(settings.path.exists());
                return out.to_string();
            }
            Some("settings") => {
                if !may_configure {
                    return json!({"error": "only an administrator can change governance settings on this device"}).to_string();
                }
                return match Settings::parse(&request["settings"].to_string()).and_then(|new| {
                    settings.save(&new)?;
                    Ok(new)
                }) {
                    Ok(new) => {
                        sync_own_policy(&new, &link, &active, dir.as_deref());
                        let linked = lock(&link).cfg.is_some();
                        let (s, _) = in_force(&new, &active, linked);
                        let (cat, mcp_reg, skills_reg) = {
                            let a = lock(&active);
                            (catalog(&s, &a.policy, linked), a.policy.data["mcp_registry"].clone(), a.policy.data["skills_registry"].clone())
                        };
                        agents::refresh_item_statuses(&mut lock(&inventory), &cat, &mcp_reg, &skills_reg);
                        let _ = rescan.try_send(());
                        eprintln!("tamed: settings changed by uid {}", uid.unwrap_or_default());
                        json!({"ok": true})
                    }
                    Err(e) => json!({"error": e}),
                }
                .to_string();
            }
            Some(op @ ("link" | "unlink")) => {
                if !may_configure {
                    return json!({"error": "only an administrator can link this device to an AgentTame Hub"}).to_string();
                }
                let done = if op == "link" {
                    link_to(&request, &link_path, &link, &active, dir.as_deref(), &own, &log, &inventory, &requests, &rescan, &settings)
                } else {
                    unlink(&link_path, &link, &active, dir.as_deref(), &own, &log, &inventory, &requests, &rescan, &settings)
                };
                return match done {
                    Ok(v) => {
                        let _ = rescan.try_send(()); // the new AgentTame Hub gets this device's inventory now
                        eprintln!("tamed: {op} by uid {}", uid.unwrap_or_default());
                        v
                    }
                    Err(e) => json!({"error": e}),
                }
                .to_string();
            }
            // The caller's decisions in the log since `since_ms` (within the kept days), newest first, for reports.
            Some("history") => {
                let since = request["since_ms"].as_u64().unwrap_or(0).max(link::now_ms().saturating_sub(s.history_days() * 86_400_000));
                let records = log.read(since);
                return json!({"records": tame::visible_decisions(uid, records.iter().rev(), HISTORY_MAX), "days": s.history_days()}).to_string();
            }
            // Restart (the same program, arguments and folder, so a rebuilt binary takes over) or stop this daemon.
            Some("daemon") => {
                let action = request["action"].as_str().unwrap_or_default();
                if !may_configure {
                    return json!({"error": "only an administrator can restart or stop the governance daemon"}).to_string();
                }
                if !(action == "stop" || action == "restart" && cfg!(unix)) {
                    return json!({"error": "the action is restart or stop"}).to_string();
                }
                eprintln!("tamed: {action} by uid {}", uid.unwrap_or_default());
                let restart = action == "restart";
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(300)); // the answer reaches the caller first
                    if restart {
                        restart_self();
                    }
                    std::process::exit(0);
                });
                let note = if restart { "The governance daemon is restarting" } else { "The governance daemon stopped" };
                return json!({"ok": true, "note": note}).to_string();
            }
            // A person asks their organization to approve an MCP server or a skill (see `tame::requests`): any user may, for
            // themselves, while this device is linked to an AgentTame Hub to send it to.
            Some("request") => {
                let Some(outbox) = lock(&link).outbox.clone() else {
                    return json!({"error": "requests go to your organization's AgentTame Hub, and this device is not linked to one"}).to_string();
                };
                let Some(uid) = uid else { return json!({"error": "this system cannot tell which user is asking yet"}).to_string() };
                let catalog = lock(&active).policy.data["agents"].clone();
                return match tame::requests::check(&request, &catalog).and_then(|r| requests.add(uid, r, link::now_ms())) {
                    Ok(record) => {
                        println!("{record}");
                        outbox.push(&record);
                        if let Some(h) = lock(&link).handle.clone() {
                            h.flush();
                        }
                        json!({"ok": true, "request": record["request"]})
                    }
                    Err(e) => json!({"error": e}),
                }
                .to_string();
            }
            Some("sync") => {
                let _ = rescan.try_send(());
                if let Some(h) = lock(&link).handle.clone() {
                    h.trigger();
                }
                return json!({"ok": true}).to_string();
            }
            Some("rescan") => {
                let _ = rescan.try_send(()); // at most one queued: a burst of requests is one extra scan
                return json!({"ok": true}).to_string();
            }
            Some("kill_switch") => {
                let action = request["action"].as_str().unwrap_or("status");
                if action != "status" && !may_configure {
                    return json!({"error": "only an administrator can toggle the kill switch"}).to_string();
                }
                if action == "on" || action == "off" {
                    let active_on = action == "on";
                    let reason = request["reason"].as_str().unwrap_or("Administrator toggled kill switch");
                    if let Err(e) = tame::approvals::set_kill_switch_file(&base_dir, active_on, reason) {
                        return json!({"error": e}).to_string();
                    }
                    let mut ks = lock(&kill_state);
                    ks.active = active_on;
                    ks.reason = if active_on { reason.to_string() } else { String::new() };
                    ks.source = if active_on { "ui".into() } else { String::new() };
                    ks.updated_ms = link::now_ms();
                    drop(ks);
                    if !active_on {
                        // Also clear stale remote flag if user explicitly resets locally while disconnected;
                        // if still linked and CC insists, next poll restores it.
                        if let Some(cfg) = lock(&link).cfg.clone() {
                            let _ = fs::remove_file(cfg.state_dir.join("REMOTE_KILL_SWITCH"));
                        }
                        lock(&lock(&link).status).remote_kill_switch = false;
                    }
                    let ev = json!({"ts_ms": link::now_ms(), "event": "tame.kill_switch", "active": active_on, "reason": reason});
                    if let Some(o) = lock(&link).outbox.clone() && !s.telemetry_paused {
                        o.push(&ev);
                    }
                }
                let (ks_active, ks_reason, ks_source) = kill_switch_status(&kill_state, &base_dir, &link);
                return json!({"ok": true, "active": ks_active, "reason": ks_reason, "source": ks_source}).to_string();
            }
            Some("approvals") => {
                if uid.is_none() {
                    return json!({"approvals": []}).to_string();
                }
                return json!({"approvals": lock(&approval_store).list_json(link::now_ms())}).to_string();
            }
            Some("decide_approval") => {
                if uid.is_none() {
                    return json!({"error": "cannot verify local user"}).to_string();
                }
                let id = request["id"].as_str().unwrap_or_default();
                let decision = request["decision"].as_str().unwrap_or_default();
                return match lock(&approval_store).decide(id, decision, link::now_ms()) {
                    Ok(item) => {
                        if let Some(o) = lock(&link).outbox.clone() && !s.telemetry_paused {
                            o.push(&json!({"ts_ms": link::now_ms(), "event": "tame.approval", "approval": item}));
                        }
                        json!({"ok": true, "approval": item})
                    }
                    Err(e) => json!({"error": e}),
                }
                .to_string();
            }
            Some("undo") => {
                if uid.is_none() {
                    return json!({"error": "cannot verify local user"}).to_string();
                }
                let now_ms = link::now_ms();
                let call = if let Ok(c) = serde_json::from_value::<ToolCall>(request["call"].clone()) {
                    c
                } else {
                    let ts_target = request["ts_ms"].as_u64();
                    let found = lock(&recent)
                        .iter()
                        .rev()
                        .find(|r| {
                            (uid == Some(0) || own_uid == uid || r["call"]["uid"].as_u64().map(|u| u as u32) == uid)
                                && ts_target.is_none_or(|ts| r["ts_ms"].as_u64() == Some(ts))
                                && matches!(r["decision"]["effect"].as_str(), Some("deny" | "ask"))
                        })
                        .and_then(|r| serde_json::from_value::<ToolCall>(r["call"].clone()).ok());
                    let Some(c) = found else {
                        return json!({"error": "no matching recent blocked action found to undo"}).to_string();
                    };
                    c
                };
                return lock(&approval_store).grant_undo(&call, now_ms).to_string();
            }
            Some("eval") => {
                let hny = lock(&hny_tokens).clone();
                let report = {
                    let mut a = lock(&active);
                    tame::eval::run_evaluation(&mut a.policy, &hny)
                };
                *lock(&last_eval) = Some(report.clone());
                if let Some(o) = lock(&link).outbox.clone() && !s.telemetry_paused {
                    o.push(&json!({"ts_ms": link::now_ms(), "event": "tame.eval", "report": report}));
                }
                return json!({"ok": true, "report": report}).to_string();
            }
            Some("verify_log") => {
                return match tame::receipts::verify_jsonl(log.path()) {
                    Ok(report) => json!({"ok": true, "report": report}),
                    Err(e) => json!({"error": e}),
                }
                .to_string();
            }
            Some("honeytokens") => {
                return json!({"honeytokens": tame::honeytokens::summary_json(&lock(&hny_tokens))}).to_string();
            }
            Some("telemetry_preview") => {
                let pending = lock(&link).outbox.as_ref().map_or(0, |o| o.pending_count());
                let sample = tame::visible_decisions(uid, lock(&recent).iter().rev(), 30);
                return json!({
                    "paused": s.telemetry_paused,
                    "privacy_level": match s.effective_privacy_level() {
                        tame::dlp::PrivacyLevel::L0 => "L0",
                        tame::dlp::PrivacyLevel::L1 => "L1",
                        tame::dlp::PrivacyLevel::L2 => "L2",
                    },
                    "pending_count": pending,
                    "sample": sample,
                })
                .to_string();
            }
            Some("diagnostics") => {
                let verify = tame::receipts::verify_jsonl(log.path()).ok();
                let mut rec = tame::visible_decisions(uid, lock(&recent).iter().rev(), 100);
                if rec.len() < 100 {
                    let all = log.read(0);
                    let from_log = tame::visible_decisions(uid, all.iter().rev(), 100);
                    if from_log.len() > rec.len() {
                        rec = from_log;
                    }
                }
                let scrubbed_recent: Vec<Value> = rec
                    .into_iter()
                    .map(|mut item| {
                        scrub_diagnostic_record(&mut item);
                        item
                    })
                    .collect();
                return json!({
                    "generated_ms": link::now_ms(),
                    "version": env!("CARGO_PKG_VERSION"),
                    "mode": if observing { "observe" } else { "enforce" },
                    "policy_revision": lock(&active).revision,
                    "kill_switch": kill_switch_status(&kill_state, &base_dir, &link),
                    "verification": verify,
                    "honeytokens": tame::honeytokens::summary_json(&lock(&hny_tokens)),
                    "credential_exposures": lock(&creds_findings).clone(),
                    "memory_findings": lock(&memory_findings).clone(),
                    "last_eval": lock(&last_eval).clone(),
                    "agents": tame::visible_inventory(uid, lock(&inventory).iter()),
                    "recent_decisions": scrubbed_recent,
                })
                .to_string();
            }
            _ => {}
        }

        let linked = lock(&link).cfg.is_some();
        let (ks_active, ks_reason, _) = kill_switch_status(&kill_state, &base_dir, &link);
        let now_ms = link::now_ms();
        let (call, mut decision, revision, level, policy_data_opt) = match serde_json::from_value::<ToolCall>(request) {
            Ok(mut call) => {
                (call.uid, call.pid) = (uid, pid); // kernel truth overrides whatever the client claimed
                // The prompt's text goes to the prompt check, policy never sees it, and the log keeps it only when this
                // device records chat text (below); the check's verdict is tamed's own.
                let text = std::mem::take(&mut call.prompt);
                call.prompt_check = None;
                if call.tool.kind == "prompt" && s.prompt_check && !text.trim().is_empty() {
                    let policy = lock(&active).policy.data["prompt_policy"].clone();
                    call.prompt_check = checker.check(&text.chars().take(tame::PROMPT_CHARS).collect::<String>(), &policy);
                }
                if !text.is_empty() {
                    for hit in tame::dlp::scan_dlp(&text).into_iter().map(|m| m.rule_id) {
                        if !call.dlp_hits.contains(&hit) {
                            call.dlp_hits.push(hit);
                        }
                    }
                    for flag in tame::normalize::scan_instruction_text(&text).into_iter().map(|s| s.id) {
                        if !call.injection_flags.contains(&flag) {
                            call.injection_flags.push(flag);
                        }
                    }
                }
                // Chat text (any agent's prompts and answers) stays only when this device records it; an answer without it is no evidence.
                let chat = matches!(call.tool.kind.as_str(), "prompt" | "answer");
                if chat && !s.record_chat_text {
                    if call.tool.kind == "answer" {
                        return serde_json::to_string(&Decision::allow()).unwrap_or_default();
                    }
                    call.args = Value::Null;
                } else if call.tool.kind == "prompt" && call.args.is_null() && !text.is_empty() {
                    call.args = json!({"prompt": text}); // a hook's prompt (Ollama's request already carries its own text)
                }
                call.args = tame::bound_args(std::mem::take(&mut call.args), if chat { tame::CHAT_TEXT_BYTES } else { tame::ARGS_BYTES });
                if call.tool.kind == "session" {
                    if !call.session.is_empty() && !call.origin.channel.is_empty() {
                        let mut sess = lock(&sessions);
                        if sess.len() >= 1000 {
                            sess.clear(); // ponytail: crude bound; an LRU if long-lived sessions get evicted too often
                        }
                        sess.insert(call.session.clone(), call.origin.channel.clone());
                    }
                    return serde_json::to_string(&Decision::allow()).unwrap_or_default();
                }
                if call.origin.channel.is_empty() {
                    if let Some(channel) = lock(&sessions).get(&call.session) {
                        call.origin.channel = channel.clone();
                    }
                }
                if tame::honeytokens::matches_call(&lock(&hny_tokens), &call, &text).is_some() {
                    call.honeytoken_hit = true;
                }
                let (policy_data, revision, level, disabled) = {
                    let a = lock(&active);
                    (
                        a.policy.data.clone(),
                        a.revision,
                        s.mode(&call.agent, &a.policy.data["agents"]),
                        s.disabled(&call.agent, &a.policy.data["agents"]),
                    )
                };
                if disabled && !ks_active {
                    return serde_json::to_string(&Decision::allow()).unwrap_or_default(); // governance off for it here
                }
                if ks_active {
                    (call, Decision::deny(format!("WS-KILL-01: kill switch active ({ks_reason})")), revision, Mode::Govern, None)
                } else {
                    {
                        let mut tr = lock(&tracker);
                        tr.enrich_call(&mut call, &policy_data, now_ms);
                    }
                    let mon_cfg = tame::monitor::MonitorConfig {
                        ml_monitor: s.ml_monitor,
                        tier3_monitor: s.tier3_monitor,
                        bridge_url: std::env::var("TAME_ML_BRIDGE_URL").ok().filter(|v| !v.is_empty()),
                        model_dir: settings.path.with_file_name("prompt-check"),
                    };
                    let verdict = {
                        let tr = lock(&tracker);
                        tame::monitor::score_action(&call, &text, &policy_data, &tr, Some(&checker), &mon_cfg)
                    };
                    call.monitor = Some(verdict);
                    let mut a = lock(&active);
                    let own_exceptions = own_exceptions(&s, &a.policy, linked);
                    let decision = a.policy.decide_as(&call, local_ruleset(&s, &call.agent, linked), own_exceptions).unwrap_or_else(|e| {
                        if call.is_high_risk() { Decision::deny(format!("WS-FAIL-01: policy error: {e}")) } else { Decision::allow() }
                    });
                    drop(a);
                    (call, decision, revision, level, Some(policy_data))
                }
            }
            Err(_) => (ToolCall { uid, pid, ..Default::default() }, Decision::deny("WS-FAIL-02: malformed request"), 0, s.default_mode, None),
        };
        let enforced = ks_active || (!observing && level == Mode::Govern);
        let mon_score = call.monitor.as_ref().map_or(0, |m| m.score);
        if decision.effect == tame::Effect::Ask && enforced {
            let fixed_hit = decision.rules.iter().any(|r| tame::FIXED_RULES.contains(&r.as_str()));
            if !fixed_hit && lock(&approval_store).consume_grant(&call, now_ms).is_some() {
                decision = Decision::allow();
            } else {
                lock(&approval_store).record_ask(&call, &decision.rules, mon_score, now_ms);
            }
        }
        if let Some(pd) = &policy_data_opt {
            lock(&tracker).record_outcome(&call, decision.effect, mon_score, pd, now_ms);
        }
        let taxonomy = tame::taxonomy::tags_for_rules(&decision.rules);
        let mut record = json!({
            "ts_ms": now_ms,
            "mode": if enforced { "enforce" } else { "observe" },
            "revision": revision,
            "call": call,
            "decision": decision,
            "taxonomy": taxonomy,
        });
        apply_privacy(&mut record, s.effective_privacy_level());
        record_decision(record, &link, &log, &recent, &chain, s.telemetry_paused);
        serde_json::to_string(&if enforced { decision } else { Decision::allow() }).unwrap_or_default()
    });
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&format!("cannot serve on {socket}: {e}")),
    }
}

fn kill_switch_status(kill_state: &Mutex<tame::approvals::KillSwitchState>, base_dir: &Path, link: &Mutex<Linked>) -> (bool, String, String) {
    let l = lock(link);
    let remote = lock(&l.status).remote_kill_switch
        || l.cfg.as_ref().is_some_and(|c| c.state_dir.join("REMOTE_KILL_SWITCH").exists());
    drop(l);
    if remote {
        return (true, "Remote kill switch activated by AgentTame Hub".into(), "console".into());
    }
    tame::approvals::is_kill_switch_active(&lock(kill_state), base_dir)
}

fn redact_value_strings(v: &mut Value) {
    match v {
        Value::String(s) => {
            let (clean, _) = tame::dlp::redact_dlp(s, tame::dlp::PrivacyLevel::L1);
            *s = clean;
        }
        Value::Array(arr) => {
            for item in arr {
                redact_value_strings(item);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                redact_value_strings(val);
            }
        }
        _ => {}
    }
}

fn scrub_diagnostic_record(item: &mut Value) {
    apply_privacy(item, tame::dlp::PrivacyLevel::L1);
    for ptr in ["/call/args", "/call/tool/command", "/call/tool/target", "/call/canonical", "/call/paths"] {
        if let Some(target) = item.pointer_mut(ptr) {
            redact_value_strings(target);
        }
    }
}

fn apply_privacy(record: &mut Value, level: tame::dlp::PrivacyLevel) {
    match level {
        tame::dlp::PrivacyLevel::L0 => {
            if let Some(call) = record.get_mut("call").and_then(Value::as_object_mut) {
                call.insert("args".into(), Value::Null);
                call.insert("paths".into(), Value::Array(Vec::new()));
                call.remove("prompt_check");
            }
        }
        tame::dlp::PrivacyLevel::L1 => {
            if let Some(prompt) = record.pointer("/call/args/prompt").and_then(Value::as_str).map(str::to_string) {
                let (clean, _) = tame::dlp::redact_dlp(&prompt, tame::dlp::PrivacyLevel::L1);
                if let Some(obj) = record.pointer_mut("/call/args").and_then(Value::as_object_mut) {
                    obj.insert("prompt".into(), Value::String(clean));
                }
            }
        }
        tame::dlp::PrivacyLevel::L2 => {}
    }
}

/// Every decision goes to stdout, the AgentTame Hub outbox when linked (unless telemetry is paused),
/// the hash-chained decision log, and the recent list.
fn record_decision(mut record: Value, link: &Mutex<Linked>, log: &tame::history::Log, recent: &Mutex<VecDeque<Value>>,
                   chain: &Mutex<Option<tame::receipts::ChainState>>, telemetry_paused: bool) {
    if let Some(c) = lock(chain).as_mut() {
        c.stamp(&mut record);
    }
    println!("{record}");
    if !telemetry_paused && let Some(o) = lock(link).outbox.clone() {
        o.push(&record);
    }
    log.append(&record);
    let mut r = lock(recent);
    if r.len() == RECENT {
        r.pop_front();
    }
    r.push_back(record);
}

/// Records each answer in the Ollama app's own chat window when it is NOT already routed through `tame proxy ollama`
/// (see `tame::proxy::app_answers`): a prompt decision for the user whose history it is, always observe, since it
/// already happened. Policy still decides it, so a cloud model shows what enforcement would have done. When the
/// desktop app goes through `tame proxy ollama`, prompts are inspected and enforced in real time instead.
// ponytail: polls every 10 s from when it first sees a history (chats while tamed is down go unrecorded) and remembers
// what it recorded in memory, which grows by one entry per answer until tamed restarts.
fn already_proxied_in_recent(recent: &Mutex<VecDeque<Value>>, uid: Option<u32>, model: &str, ts_ms: u64) -> bool {
    let low = ts_ms.saturating_sub(600_000);
    let high = ts_ms.saturating_add(30_000);
    lock(recent).iter().any(|r| {
        let rec_ts = r["ts_ms"].as_u64().unwrap_or(0);
        let c = &r["call"];
        let rec_uid = c["uid"].as_u64().map(|u| u as u32);
        let uid_ok = match (uid, rec_uid) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        rec_ts >= low
            && rec_ts <= high
            && c["agent"] == "ollama"
            && c["tool"]["kind"] == "prompt"
            && c["event"] != "Ollama app chat"
            && c["tool"]["target"] == model
            && uid_ok
    })
}

fn spawn_ollama_app_reader(active: Arc<Mutex<Active>>, link: Arc<Mutex<Linked>>, settings: Arc<Store>, checker: Arc<tame::prompt_check::Checker>,
                           log: Arc<tame::history::Log>, recent: Arc<Mutex<VecDeque<Value>>>,
                           chain: Arc<Mutex<Option<tame::receipts::ChainState>>>) {
    thread::spawn(move || {
        let mut seen: HashMap<PathBuf, (u64, HashSet<(String, u64)>)> = HashMap::new();
        loop {
            let linked = lock(&link).cfg.is_some();
            let (s, _) = in_force(&settings.get(), &active, linked);
            checker.sync(s.prompt_check);
            let ollama_port = {
                let a = lock(&active);
                a.policy.data["agents"]["ollama"]["ports"][0].as_u64().unwrap_or(11434) as u16
            };
            let app_proxied = tame::setup::proxy_app_proxied(ollama_port);
            for home in agents::homes(&s.scan_homes) {
                let db = tame::proxy::app_history(&home);
                if !db.exists() {
                    continue;
                }
                let (since, done) = seen.entry(db.clone()).or_insert_with(|| (link::now_ms(), HashSet::new()));
                for answer in tame::proxy::app_answers(&db, *since, s.record_chat_text || s.prompt_check).unwrap_or_default() {
                    if !done.insert(answer.key()) {
                        continue; // recorded already; the app wrote the chat again
                    }
                    let uid = agents::owner_uid(&home);
                    if app_proxied || already_proxied_in_recent(&recent, uid, &answer.model, answer.ts_ms) {
                        continue;
                    }
                    let prompt_text: String = answer.prompt.chars().take(tame::PROMPT_CHARS).collect();
                    let mut call = tame::proxy::app_chat_call(&answer, uid);
                    if !s.record_chat_text {
                        call.args = Value::Null;
                    }
                    let (disabled, prompt_policy) = {
                        let a = lock(&active);
                        (s.disabled(&call.agent, &a.policy.data["agents"]), a.policy.data["prompt_policy"].clone())
                    };
                    if disabled {
                        continue;
                    }
                    if s.prompt_check && !prompt_text.trim().is_empty() {
                        call.prompt_check = checker.check(&prompt_text, &prompt_policy);
                    }
                    let mut a = lock(&active);
                    let own_exceptions = own_exceptions(&s, &a.policy, linked);
                    let decision = a.policy.decide_as(&call, local_ruleset(&s, &call.agent, linked), own_exceptions).unwrap_or_else(|_| Decision::allow());
                    let revision = a.revision;
                    drop(a);
                    let mut record = json!({"ts_ms": answer.ts_ms, "mode": "observe", "revision": revision, "call": call, "decision": decision});
                    apply_privacy(&mut record, s.effective_privacy_level());
                    record_decision(record, &link, &log, &recent, &chain, s.telemetry_paused);
                }
            }
            thread::sleep(Duration::from_secs(10));
        }
    });
}

/// Replaces this process with a fresh run of the same program (its socket is closed on exec, so the new run binds it
/// again); returns only when that fails, and then this daemon stops.
fn restart_self() {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        match std::env::current_exe() {
            Ok(exe) => eprintln!("tamed: restart failed: {}", std::process::Command::new(exe).args(std::env::args_os().skip(1)).exec()),
            Err(e) => eprintln!("tamed: restart failed: {e}"),
        }
    }
}

/// The policy before any signed bundle: `--policy DIR`, else `./policy` when there is one, else the built-in policy
/// (the desktop app's own service carries no policy folder). A standalone device's own choices (`own`) go on top.
fn bootstrap(dir: Option<&Path>, own: Option<&Settings>) -> Result<Active, String> {
    let (sources, data) = match dir {
        Some(d) => tame::read_policy_dir(d)?,
        None if Path::new("policy").is_dir() => tame::read_policy_dir(Path::new("policy"))?,
        None => (
            tame::DEFAULT_POLICY.iter().filter(|(n, _)| n.ends_with(".rego")).map(|(n, s)| (n.to_string(), s.to_string())).collect(),
            tame::DEFAULT_POLICY.iter().find(|(n, _)| *n == "data.json").map(|(_, d)| d.to_string()),
        ),
    };
    let data = match own {
        Some(s) => Some(s.local_data(serde_json::from_str(data.as_deref().unwrap_or("{}")).map_err(|e| format!("data.json: {e}"))?).to_string()),
        None => data,
    };
    Ok(Active { policy: Policy::from_sources(sources, data.as_deref())?, revision: 0, etag: String::new(), expires_ms: None })
}

/// Standalone, the policy follows the device's own choices: built again when they change (the settings page, or the
/// file edited by hand). Linked, the AgentTame Hub's policy is left alone.
fn sync_own_policy(own: &Settings, link: &Mutex<Linked>, active: &Mutex<Active>, dir: Option<&Path>) {
    let mut l = lock(link);
    let wanted = own.own_policy();
    if l.cfg.is_some() || l.own_policy.as_ref() == Some(&wanted) {
        return;
    }
    l.own_policy = Some(wanted); // also when it fails: one try per change, not one per tool call
    match bootstrap(dir, Some(own)) {
        Ok(a) => *lock(active) = a,
        Err(e) => eprintln!("tamed: keeping the current policy: this device's own policy does not compile: {e}"),
    }
}

fn start_link(cfg: Config, outbox: Arc<Outbox>, active: &Arc<Mutex<Active>>, log: &Arc<tame::history::Log>,
              inventory: &Arc<Mutex<Vec<Value>>>, requests: &Arc<tame::requests::Store>,
              rescan: &mpsc::SyncSender<()>, settings: &Arc<Store>) -> Linked {
    eprintln!("tamed: linked to AgentTame Hub {} as {}", cfg.control_center, cfg.device_id);
    let (cfg, status, closed) = (Arc::new(cfg), Arc::default(), Arc::default());
    let (sync_outbox, sync_log, sync_inventory, sync_requests, sync_rescan, sync_settings) = (
        Arc::clone(&outbox),
        Arc::clone(log),
        Arc::clone(inventory),
        Arc::clone(requests),
        rescan.clone(),
        Arc::clone(settings),
    );
    let backfilled_to_ms = AtomicU64::new(0);
    let on_sync: link::SyncFn = Arc::new(move |last_log_ms, need_inventory| {
        let outbox_empty = sync_outbox.pending_count() == 0;
        if need_inventory {
            let inv = lock(&sync_inventory).clone();
            if !inv.is_empty() {
                sync_outbox.push(&json!({"ts_ms": link::now_ms(), "event": "tame.inventory", "inventory": inv}));
            }
            let _ = sync_rescan.try_send(());
        }
        if let Some(since_ms) = last_log_ms {
            if since_ms == 0 && outbox_empty {
                backfilled_to_ms.store(0, Ordering::SeqCst);
                for req in sync_requests.all() {
                    sync_outbox.push(&req);
                }
            }
            let threshold = since_ms.max(backfilled_to_ms.load(Ordering::SeqCst));
            let kept_since = link::now_ms().saturating_sub(sync_settings.get().history_days() * 86_400_000);
            let log_since = (if threshold > 0 { threshold.saturating_add(1) } else { 0 }).max(kept_since);
            let records = sync_log.read(log_since);
            if !records.is_empty() {
                let max_ts = records.iter().filter_map(|r| r["ts_ms"].as_u64()).max().unwrap_or(threshold);
                for record in records {
                    sync_outbox.push(&record);
                }
                backfilled_to_ms.store(max_ts, Ordering::SeqCst);
            }
        }
    });
    let collect_inventory = Arc::clone(inventory);
    let on_collect: link::CollectFn = Arc::new(move |path| {
        // Asked just after a start, before the first scan: wait for it (this runs on a thread of its own).
        for _ in 0..60 {
            if !lock(&collect_inventory).is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        if !agents::lists_skill(&lock(&collect_inventory), path) {
            return Err(format!("{path} is not a skill folder this workstation reported"));
        }
        // The name only has to be a valid one: the AgentTame Hub keeps the files under its own id.
        tame::skills::import(path, Some("collected")).map(|i| i.package)
    });
    let handle = link::spawn_with_sync(Arc::clone(&cfg), Arc::clone(active), Arc::clone(&outbox), Arc::clone(&status), Arc::clone(&closed),
        Some(on_sync), Some(on_collect));
    Linked { cfg: Some(cfg), outbox: Some(outbox), status, closed, handle: Some(handle), own_policy: None }
}

/// Links to `next` (None: unlinks) while decisions keep flowing. A different signing key starts over from the
/// bootstrap policy, or that AgentTame Hub's last-known-good bundle: every AgentTame Hub counts its own revisions.
#[allow(clippy::too_many_arguments)]
fn relink(link: &Mutex<Linked>, active: &Arc<Mutex<Active>>, dir: Option<&Path>, next: Option<Config>, own: &Settings,
          log: &Arc<tame::history::Log>, inventory: &Arc<Mutex<Vec<Value>>>, requests: &Arc<tame::requests::Store>,
          rescan: &mpsc::SyncSender<()>, settings: &Arc<Store>) -> Result<(), String> {
    let mut l = lock(link);
    let same_key = l.cfg.as_ref().zip(next.as_ref()).is_some_and(|(a, b)| a.bundle_public_key == b.bundle_public_key);
    let fresh = match same_key {
        true => None,
        false => Some(match next.as_ref().and_then(link::load_last_known_good) {
            Some(lkg) => lkg,
            None => bootstrap(dir, next.is_none().then_some(own))?,
        }),
    };
    let outbox = match &next {
        Some(c) => Some(match (&l.cfg, &l.outbox) {
            (Some(old), Some(o)) if old.state_dir == c.state_dir => Arc::clone(o),
            _ => Arc::new(Outbox::open(&c.state_dir).map_err(|e| format!("state directory {}: {e}", c.state_dir.display()))?),
        }),
        None => None,
    };
    l.closed.store(true, Ordering::SeqCst);
    if let Some(fresh) = fresh {
        eprintln!("tamed: enforcing policy revision {}", fresh.revision);
        *lock(active) = fresh;
    }
    *l = match (next, outbox) {
        (Some(c), Some(o)) => start_link(c, o, active, log, inventory, requests, rescan, settings),
        _ => {
            eprintln!("tamed: standalone: not linked to an AgentTame Hub any more");
            Linked { own_policy: Some(own.own_policy()), ..Default::default() }
        }
    };
    Ok(())
}

/// Links this device to the AgentTame Hub an enrollment code names, once it has answered with policy signed by that
/// code's key; keeps that policy as last-known-good and saves the link where tamed reads it at start.
#[allow(clippy::too_many_arguments)]
fn link_to(request: &Value, link_path: &Path, link: &Mutex<Linked>, active: &Arc<Mutex<Active>>, dir: Option<&Path>, own: &Settings,
           log: &Arc<tame::history::Log>, inventory: &Arc<Mutex<Vec<Value>>>, requests: &Arc<tame::requests::Store>,
           rescan: &mpsc::SyncSender<()>, settings: &Arc<Store>) -> Result<Value, String> {
    let parsed = link::parse_enrollment_code(request["code"].as_str().unwrap_or_default())?;
    let device_id = match request["device_id"].as_str().map(str::trim).or(parsed.device_id.as_deref()) {
        Some(d) if !d.is_empty() => d.to_string(),
        _ => default_device_id(),
    };
    let enroll_token = request["token"].as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).or(parsed.token);
    let base_dir = settings.path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let mut cfg = Config {
        control_center: parsed.url,
        bundle_public_key: parsed.hub_public_key,
        state_dir: PathBuf::new(),
        device_id,
        poll_seconds: request["poll_seconds"].as_u64().unwrap_or(60),
        flush_seconds: request["flush_seconds"].as_u64().unwrap_or(30),
        device_cert: None,
        enroll_token: None,
        allow_insecure_http: request["allow_insecure_http"].as_bool().unwrap_or(false),
        ca_pem: None,
        key_path: Some(base_dir.join("receipt.pk8")),
        channel: Arc::default(),
    };
    cfg.check()?;
    cfg.state_dir = match lock(link).cfg.clone() {
        // The same AgentTame Hub keeps its state folder, and the evidence still queued there.
        Some(c) if c.bundle_public_key == cfg.bundle_public_key => c.state_dir.clone(),
        // One state folder per signing key: that AgentTame Hub's last-known-good bundle and its own evidence queue.
        _ => {
            let key = link::fingerprint(&cfg.bundle_public_key).replace(' ', "").to_ascii_lowercase();
            link_path.parent().unwrap_or(Path::new(".")).join("state").join(format!("cc-{}", &key[..16]))
        }
    };
    if let Some(tok) = enroll_token {
        cfg.device_cert = Some(link::enroll(&cfg, &tok)?);
    }
    let probed = link::probe(&cfg)?;
    if let Some((bundle, signed)) = &probed {
        link::keep_last_known_good(&cfg, bundle, signed)?;
    }
    if let Some(parent) = link_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())? + "\n";
    link::write_atomic(link_path, text.as_bytes()).map_err(|e| format!("cannot save {}: {e}", link_path.display()))?;
    relink(link, active, dir, Some(cfg), own, log, inventory, requests, rescan, settings)?;
    Ok(json!({"ok": true, "revision": probed.map(|(b, _)| b.revision)}))
}

/// Back to standalone: the link file goes, the bootstrap policy comes back. Evidence still queued stays in its state
/// folder until this device links to that AgentTame Hub again.
#[allow(clippy::too_many_arguments)]
fn unlink(link_path: &Path, link: &Mutex<Linked>, active: &Arc<Mutex<Active>>, dir: Option<&Path>, own: &Settings,
          log: &Arc<tame::history::Log>, inventory: &Arc<Mutex<Vec<Value>>>, requests: &Arc<tame::requests::Store>,
          rescan: &mpsc::SyncSender<()>, settings: &Arc<Store>) -> Result<Value, String> {
    match fs::remove_file(link_path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("cannot remove {}: {e}", link_path.display())),
        _ => {}
    }
    relink(link, active, dir, None, own, log, inventory, requests, rescan, settings)?;
    Ok(json!({"ok": true}))
}

/// This computer's name as a device ID: printable ASCII without spaces, which is what a link accepts.
fn default_device_id() -> String {
    let name = tame::os::hostname();
    let name: String = name.trim_end_matches(".local").chars().map(|c| if c.is_ascii_graphic() { c } else { '-' }).take(128).collect();
    if name.is_empty() { "workstation".into() } else { name }
}

/// What the scanner and the settings pages work from: the organization's catalog and this device's own additions,
/// each agent with its effective level (`mode`) and rule set (`ruleset`), and the rule set it would get without a
/// choice of its own (`ruleset_default`).
fn catalog(s: &Settings, policy: &Policy, linked: bool) -> Value {
    let mut catalog = s.catalog(&policy.data["agents"]);
    let device_default = (!linked).then_some(s.default_ruleset.as_str());
    for (id, spec) in catalog.as_object_mut().into_iter().flatten() {
        let (ruleset, fallback) = (policy.ruleset_id(id, local_ruleset(s, id, linked)), policy.ruleset_id(id, device_default));
        if let Some(spec) = spec.as_object_mut() {
            spec.insert("ruleset".into(), json!(ruleset));
            spec.insert("ruleset_default".into(), json!(fallback));
        }
    }
    catalog
}

/// The settings in force: this device's own, with its organization's managed values (`data.device` in the signed
/// bundle) on top while it is linked. Also the keys the organization set.
fn in_force(own: &Settings, active: &Mutex<Active>, linked: bool) -> (Settings, Vec<String>) {
    if linked { own.with_managed(&lock(active).policy.data["device"]) } else { (own.clone(), Vec::new()) }
}

/// The device's own rule set choice counts only while it is standalone; a linked device runs its organization's.
fn local_ruleset<'a>(s: &'a Settings, agent: &str, linked: bool) -> Option<&'a str> {
    if linked { None } else { s.ruleset(agent) }
}

/// The device's own exceptions count while it is standalone, or linked with its AgentTame Hub's leave to decide for
/// itself (`data.self_managed`); the organization's apply either way.
fn own_exceptions<'a>(s: &'a Settings, policy: &Policy, linked: bool) -> &'a [tame::Exception] {
    if linked && policy.data["self_managed"] != true { &[] } else { &s.exceptions }
}

/// Rescan the device for AI agents on an interval, or at once when asked; report the inventory as evidence when it
/// changes or a new link starts, and as a heartbeat otherwise. ponytail: interval polling; FSEvents / inotify / USN
/// triggers when the OS adapters land.
/// Background external-threat scanner: credential exposure fingerprints, agent memory poisoning, and per-device honeytokens.
fn spawn_threat_scanner(active: Arc<Mutex<Active>>, link: Arc<Mutex<Linked>>, settings: Arc<Store>,
                        hny_tokens: Arc<Mutex<Vec<tame::honeytokens::Honeytoken>>>,
                        creds_findings: Arc<Mutex<Vec<Value>>>, memory_findings: Arc<Mutex<Vec<Value>>>, base_dir: PathBuf) {
    thread::spawn(move || {
        loop {
            let linked = lock(&link).cfg.is_some();
            let (s, _) = in_force(&settings.get(), &active, linked);
            let homes = agents::homes(&s.scan_homes);
            if s.honeytokens_active() {
                let policy_data = lock(&active).policy.data.clone();
                if let Ok(tokens) = tame::honeytokens::ensure_planted(&base_dir, &policy_data) {
                    *lock(&hny_tokens) = tokens;
                }
            } else {
                lock(&hny_tokens).clear();
            }
            *lock(&creds_findings) = tame::scanners::scan_credential_exposure(&homes);
            *lock(&memory_findings) = tame::scanners::scan_memory_files(&homes);
            let every = std::env::var("TAME_SCAN_SECONDS").ok().and_then(|v| v.parse().ok()).or(s.scan_seconds).unwrap_or(300u64).max(1);
            thread::sleep(Duration::from_secs(every));
        }
    });
}

fn spawn_scanner(active: Arc<Mutex<Active>>, inventory: Arc<Mutex<Vec<Value>>>, link: Arc<Mutex<Linked>>, settings: Arc<Store>,
                 rescan: Receiver<()>) {
    thread::spawn(move || {
        let (mut last_digest, mut last_sent, mut last_outbox) = (String::new(), 0u64, 0usize);
        loop {
            let (outbox, linked) = {
                let l = lock(&link);
                (l.outbox.clone(), l.cfg.is_some())
            };
            let (s, _) = in_force(&settings.get(), &active, linked);
            let (catalog, mcp_registry, skills_registry) = {
                let a = lock(&active);
                (catalog(&s, &a.policy, linked), a.policy.data["mcp_registry"].clone(), a.policy.data["skills_registry"].clone())
            };
            let found = agents::scan_with_registries(&catalog, &agents::homes(&s.scan_homes), &mcp_registry, &skills_registry);
            let digest = link::sha256_hex(Value::Array(found.clone()).to_string().as_bytes());
            let now = link::now_ms();
            let target = outbox.as_ref().map_or(0, |o| Arc::as_ptr(o) as usize);
            if digest != last_digest || target != last_outbox || now - last_sent > INVENTORY_HEARTBEAT_MS {
                let record = json!({"ts_ms": now, "event": "tame.inventory", "inventory": found});
                println!("{record}");
                if let Some(o) = &outbox {
                    o.push(&record);
                    if let Some(h) = lock(&link).handle.clone() {
                        h.flush();
                    }
                }
                (last_digest, last_sent, last_outbox) = (digest, now, target);
            }
            *lock(&inventory) = found;
            let every = std::env::var("TAME_SCAN_SECONDS").ok().and_then(|v| v.parse().ok()).or(s.scan_seconds).unwrap_or(300u64).max(1);
            if rescan.recv_timeout(Duration::from_secs(every)) == Err(RecvTimeoutError::Disconnected) {
                thread::sleep(Duration::from_secs(every));
            }
        }
    });
}

/// Keeps the skills folders on this device as the AgentTame Hub says (see `tame::skills`): every poll interval it works
/// out what each should hold from the policy in force, and makes it so when that changed, or now and then to repair what
/// a user deleted. Only while linked and enforcing a signed bundle: the bootstrap policy names no skills, and must
/// never prune what a bundle pushed.
fn spawn_skill_sync(active: Arc<Mutex<Active>>, link: Arc<Mutex<Linked>>, settings: Arc<Store>) {
    thread::spawn(move || {
        let mut last: Option<(String, u64)> = None;
        loop {
            let (cfg, status) = {
                let l = lock(&link);
                (l.cfg.clone(), Arc::clone(&l.status))
            };
            let wait = cfg.as_ref().map_or(30, |c| c.poll_seconds).max(1);
            let (revision, data) = {
                let a = lock(&active);
                (a.revision, a.policy.data.clone())
            };
            match cfg {
                Some(cfg) if revision > 0 => {
                    let homes = agents::homes(&in_force(&settings.get(), &active, true).0.scan_homes);
                    let plans = tame::skills::wanted(&data, &homes);
                    let digest = link::sha256_hex(serde_json::to_string(&plans).unwrap_or_default().as_bytes());
                    let now = link::now_ms();
                    if last.as_ref().is_none_or(|(d, at)| *d != digest || now.saturating_sub(*at) > tame::skills::REPAIR_SECONDS * 1000) {
                        let outcome = tame::skills::sync(plans, &mut |sha| tame::skills::fetch(&cfg, sha), &mut |plan| tame::skills::apply_in_child(plan));
                        let summary = tame::skills::summary(&outcome);
                        if summary != "in step" {
                            eprintln!("tamed: skills: {summary}");
                            let mut s = lock(&status);
                            (s.last_skills_ms, s.last_skills) = (now, summary);
                        }
                        last = (!outcome.fetch_failed).then_some((digest, now)); // a package that could not be fetched is tried again
                    }
                }
                _ => last = None,
            }
            thread::sleep(Duration::from_secs(wait));
        }
    });
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("tamed: {msg}");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedupes_proxied_ollama_app_records_from_history() {
        let recent = Mutex::new(VecDeque::from([
            json!({
                "ts_ms": 1_795_000_000_000u64,
                "call": {
                    "agent": "ollama",
                    "event": "POST /api/chat (Ollama app)",
                    "uid": 501,
                    "tool": {"kind": "prompt", "name": "Ollama app", "target": "gemma4:e2b-mlx"}
                }
            }),
            json!({
                "ts_ms": 1_795_000_005_000u64,
                "call": {
                    "agent": "ollama",
                    "event": "Ollama app chat",
                    "uid": 501,
                    "tool": {"kind": "prompt", "name": "Ollama app", "target": "llama3.2:3b"}
                }
            }),
        ]));
        assert!(already_proxied_in_recent(&recent, Some(501), "gemma4:e2b-mlx", 1_795_000_010_000));
        assert!(!already_proxied_in_recent(&recent, Some(502), "gemma4:e2b-mlx", 1_795_000_010_000));
        assert!(!already_proxied_in_recent(&recent, Some(501), "llama3.2:3b", 1_795_000_010_000));
    }

    #[test]
    fn diagnostics_scrub_redacts_secrets_in_commands_and_args_while_keeping_chain() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let mut rec = json!({
            "ts_ms": 1_795_000_000_000u64,
            "call": {
                "agent": "claude-code",
                "canonical": format!("export AWS_ACCESS_KEY_ID={secret}"),
                "paths": [format!("/tmp/{secret}.txt")],
                "args": {
                    "prompt": format!("use {secret}"),
                    "nested": {"cmd": format!("echo {secret}")}
                },
                "tool": {
                    "kind": "shell",
                    "command": format!("export AWS_ACCESS_KEY_ID={secret}"),
                    "target": format!("https://example.com?k={secret}")
                }
            },
            "chain": {"seq": 1, "hash": "abcdef123456"}
        });
        scrub_diagnostic_record(&mut rec);
        let serialized = rec.to_string();
        assert!(!serialized.contains(secret), "secret leaked in {serialized}");
        assert_eq!(rec["chain"]["hash"], "abcdef123456");
    }
}
