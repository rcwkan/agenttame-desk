//! Agentic-AI inventory and posture (design A.11): which AI agents live on this device, whether the governance hook
//! is wired into each, and risky settings, read straight from each agent's own files. AIs without a hook are watched
//! by monitors the catalog configures per AI (see [`watch`] and [`local_api`]): the MCP servers they may call, the
//! settings that take a person out of the loop, when they were last used, the models they hold or serve, and whether
//! they are running. The catalog comes from policy data (`data.agents`), so the AgentTame Hub can add an agent, tune
//! its monitors, or block it, without a new release.
//!
//! Never reads secret values: messaging channels are inferred from credential directory and variable *names*, MCP
//! servers by name only, activity from file dates only.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use serde_json::{Value, json};

const MAX_FILE: u64 = 1024 * 1024;

/// Home directories to scan: `TAME_SCAN_HOMES` (an OS path list) when set, else `configured` (the device settings), else
/// every readable home on this device. Running as root reads them all; an unprivileged daemon naturally sees only
/// what it may read.
pub fn homes(configured: &[String]) -> Vec<PathBuf> {
    if let Some(list) = std::env::var_os("TAME_SCAN_HOMES") {
        return std::env::split_paths(&list).collect();
    }
    if !configured.is_empty() {
        return configured.iter().map(PathBuf::from).collect();
    }
    let mut out = BTreeSet::new();
    if let Some(h) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        out.insert(PathBuf::from(h));
    }
    for parent in ["/Users", "/home", "C:\\Users"] {
        for e in fs::read_dir(parent).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let skip = name.starts_with('.') || matches!(name.as_str(), "Shared" | "Public" | "Default" | "Default User" | "All Users" | "Guest");
            if !skip && e.path().is_dir() {
                out.insert(e.path());
            }
        }
    }
    out.into_iter().collect()
}

/// Whether `path` is a skill folder `inventory` (what `scan` found) lists: the only paths an AgentTame Hub or the
/// workstation UI may have read, packed or shown, never any other one they name.
pub fn lists_skill(inventory: &[Value], path: &str) -> bool {
    !path.is_empty() && inventory.iter().any(|e| e["skill_items"].as_array().is_some_and(|s| s.iter().any(|s| s["path"] == path)))
}

/// Every catalog agent found: one entry per user home, or one device-wide entry for agents detected only by absolute
/// paths (desktop apps such as agentic browsers). `mcp_registry` is the policy's approved MCP servers.
pub fn scan(catalog: &Value, homes: &[PathBuf], mcp_registry: &Value) -> Vec<Value> {
    scan_with_registries(catalog, homes, mcp_registry, &Value::Null)
}

/// Like [`scan`], also scoring discovered skills against `skills_registry`.
pub fn scan_with_registries(catalog: &Value, homes: &[PathBuf], mcp_registry: &Value, skills_registry: &Value) -> Vec<Value> {
    let Some(agents) = catalog.as_object() else { return Vec::new() };
    let scan = Scan { mcp_registry, skills_registry, processes: processes() };
    let mut out = Vec::new();
    for (id, spec) in agents {
        let hints = strings(&spec["homes"]);
        let per_user: Vec<Value> = homes
            .iter()
            .filter_map(|home| hints.iter().filter(|h| h.starts_with('~')).find_map(|h| find(h, home)).map(|dir| entry(id, spec, Some(home), &dir, &scan)))
            .collect();
        // An app installed for everyone counts once, and only when no user's own folder already shows it.
        if per_user.is_empty()
            && let Some(found) = hints.iter().filter(|h| !h.starts_with('~')).find_map(|h| find(h, Path::new("/")))
        {
            out.push(entry(id, spec, None, &found, &scan));
        }
        out.extend(per_user);
    }
    out
}

/// What every entry of one scan works from.
struct Scan<'a> {
    mcp_registry: &'a Value,
    skills_registry: &'a Value,
    /// Executable paths of the programs running now.
    processes: Vec<String>,
}

/// Executable paths of the programs running now; an app's shows its bundle (`/Applications/Claude.app/...`).
/// ponytail: macOS `ps` only; /proc on Linux and the process list on Windows when apps there need it.
fn processes() -> Vec<String> {
    if !cfg!(target_os = "macos") {
        return Vec::new();
    }
    std::process::Command::new("/bin/ps")
        .args(["-axo", "comm="])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).lines().map(str::to_string).collect())
        .unwrap_or_default()
}

/// Where this agent is installed for `home`, if it is: the first detection hint that exists.
pub fn installed(spec: &Value, home: &Path) -> Option<PathBuf> {
    strings(&spec["homes"]).iter().find_map(|h| find(h, home))
}

/// A detection hint that exists, resolved: `~/` is `home`, and a trailing `*` on the last component matches versioned
/// folder names (`~/.vscode/extensions/github.copilot-*`; the last in sort order, usually the newest, is reported).
pub(crate) fn find(hint: &str, home: &Path) -> Option<PathBuf> {
    let path = expand(hint, home);
    let Some(prefix) = path.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix('*')) else {
        return path.exists().then_some(path);
    };
    fs::read_dir(path.parent()?)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(prefix)))
        .max()
}

#[derive(Default)]
struct Posture {
    findings: Vec<Value>,
    channels: Vec<String>,
    skills: usize,
    skill_items: Vec<Value>,
    port: Option<u16>,
    /// Local models installed, and the ones loaded in memory now (a model stays loaded a few minutes after use).
    models: Vec<String>,
    model_items: Vec<Value>,
    running_models: Vec<String>,
    /// Its requests reach tamed by a route no file shows (Ollama: `tame proxy ollama` answers on its port).
    hooked: bool,
    /// MCP servers it is configured to call, by name, and those not in the approved registry.
    mcp_servers: Vec<String>,
    mcp_unapproved: Vec<String>,
    mcp_items: Vec<Value>,
    /// When its activity files last changed (milliseconds since the epoch).
    last_active_ms: Option<u64>,
}

impl Posture {
    fn add(&mut self, id: &str, severity: &str, title: &str, detail: impl Into<String>) {
        self.findings.push(json!({"id": id, "severity": severity, "title": title, "detail": detail.into()}));
    }
}

fn entry(id: &str, spec: &Value, home: Option<&Path>, found: &Path, scan: &Scan) -> Value {
    let mut p = Posture::default();
    let name = spec["name"].as_str().unwrap_or(id);
    match (id, home) {
        ("openclaw", Some(h)) => openclaw(&mut p, h),
        ("hermes", Some(h)) => hermes(&mut p, h),
        _ => {}
    }
    if let Some(h) = home {
        watch(id, &mut p, spec, h, scan);
    }
    if let (Some(kind), Some(port)) = (spec["api"].as_str(), spec["ports"][0].as_u64()) {
        local_api(&mut p, kind, name, port as u16);
    }
    let marker = spec["hook_marker"].as_str().unwrap_or_default();
    let hooked = !marker.is_empty()
        && (p.hooked
            || strings(&spec["hook_files"])
                .iter()
                .filter_map(|f| if f.starts_with('~') { home.map(|h| expand(f, h)) } else { Some(PathBuf::from(f)) })
                .any(|p| read_small(&p).is_some_and(|text| text.contains(marker))));
    let status = spec["status"].as_str().unwrap_or("unknown");
    let mode = spec["mode"].as_str().unwrap_or("govern");
    let mut findings = Vec::new();
    if status == "blocked" {
        findings.push(json!({"id": "AG-BLOCKED", "severity": "critical", "title": "Installed but blocked by policy",
            "detail": "Your organization does not allow this agent. Remove it; its tool calls are denied."}));
    }
    // Monitor means "detect only": a missing hook is the chosen setting there, not a finding.
    if !marker.is_empty() && !hooked && mode != "monitor" {
        findings.push(json!({"id": "AG-NO-HOOK", "severity": "serious", "title": "Governance hook not connected",
            "detail": format!("This agent is set to {mode}, but its tool calls are not reaching the governance daemon.")}));
    }
    findings.append(&mut p.findings);
    if p.skills > 0 {
        findings.push(json!({"id": "AG-SKILLS", "severity": "info", "title": format!("{} add-on skills installed", p.skills),
            "detail": "Community skill registries have shipped malware; review these against the approved list."}));
    }
    let mut ports = spec["ports"].as_array().into_iter().flatten().filter_map(Value::as_u64).map(|v| v as u16).collect::<Vec<_>>();
    ports.extend(p.port);
    let apps: Vec<String> = strings(&spec["homes"]).into_iter().filter(|h| h.ends_with(".app")).map(|h| h + "/").collect();
    let running = ports.iter().any(|&port| {
        TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_millis(150)).is_ok()
    }) || scan.processes.iter().any(|exe| apps.iter().any(|app| exe.starts_with(app.as_str())));
    let enabled = spec["enabled"].as_bool() != Some(false);
    if !enabled {
        findings.clear(); // governance off for it on this device: listed, not checked
    }
    let mut found = json!({
        "agent": id,
        "name": name,
        "class": spec["class"].as_str().unwrap_or("unknown"),
        "status": status,
        "mode": mode,
        "enabled": enabled,
        "ruleset": spec["ruleset"].as_str().unwrap_or_default(),
        "user": home.and_then(Path::file_name).map(|n| n.to_string_lossy().into_owned()),
        "path": display(found, home),
        "owner_uid": home.and_then(owner_uid),
        "hookable": !marker.is_empty(),
        "hooked": hooked,
        "running": running,
        "channels": p.channels,
        "skills": p.skills,
        "skill_items": p.skill_items,
        "models": p.models,
        "model_items": p.model_items,
        "running_models": p.running_models,
        "mcp_servers": p.mcp_servers,
        "mcp_unapproved": p.mcp_unapproved,
        "mcp_items": p.mcp_items,
        "last_active_ms": p.last_active_ms,
        "findings": findings,
        "connect": spec["connect"].as_str().unwrap_or_default(),
        "monitoring": spec["monitoring"].as_str().unwrap_or_default(),
    });
    evaluate_items(&mut found); // after `hooked` is known
    found
}

/// The catalog's monitors for one user's install, each reading only names, dates and the settings it names:
/// - `mcp`: MCP servers it may call (`{"file", "key"}` a JSON pointer to a name -> server object, `{"yaml", "key"}`
///   a top-level YAML section, `{"dir"}` one folder per server), checked against the approved registry; tools in a
///   server's `autoApprove` or `alwaysAllow` list run without asking.
/// - `checks`: settings that take the person out of the loop (see [`check`]), each a finding when it matches.
/// - `activity`: files or folders whose newest date tells when it was last used.
/// - `skills`: folders of add-on skills.
/// - `models_dir`: models on disk (`{"dir", "layout"}`, layout `hf` or `gguf`).
/// Resolves a catalog status (`blocked`, then the middle one of `keys` (`ask` or `monitored`), then `approved`, as the
/// policy does: an AI's own choice beats the registry's, except blocked) or `default_status` for an MCP server or skill
/// on agent `id`.
fn item_status<'a>(id: &str, name: &str, keys: [&'a str; 4], spec: &Value, registry: &Value, default_status: &'a str) -> &'a str {
    let [blocked_key, middle_key, approved_key, middle] = keys;
    let in_list = |k: &str| spec[k].as_array().is_some_and(|a| a.iter().any(|x| x.as_str() == Some(name)));
    let applies = |e: &Value| e["agents"].as_array().is_none_or(|a| a.is_empty() || a.iter().any(|x| x.as_str() == Some(id)));
    let entry = registry.get(name);
    if in_list(blocked_key) || entry.is_some_and(|e| e["status"] == "blocked" && applies(e)) {
        "blocked"
    } else if in_list(middle_key) || !in_list(approved_key) && entry.is_some_and(|e| e["status"] == middle && applies(e)) {
        middle
    } else if in_list(approved_key) || entry.is_some_and(|e| e["status"].as_str() != Some("blocked") && applies(e)) {
        "approved"
    } else {
        default_status
    }
}

/// A skill's status for agent `id` under catalog entry `spec` and `registry`: blocked, monitored, approved or unreviewed.
pub(crate) fn skill_status(id: &str, name: &str, spec: &Value, registry: &Value) -> &'static str {
    item_status(id, name, SKILL_KEYS, spec, registry, "unreviewed")
}

/// The catalog lists that decide an MCP server's status, `[blocked, ask, approved]`, and the middle one's status (see
/// `policy/toolcall.rego`).
const MCP_KEYS: [&str; 4] = ["mcp_blocked", "mcp_ask", "mcp_approved", "ask"];
/// Nothing gates a skill call by call: a monitored skill runs, and each use is recorded (WS-SKL-02).
const SKILL_KEYS: [&str; 4] = ["skills_blocked", "skills_monitored", "skills_approved", "monitored"];

/// Recomputes `status` on cached `mcp_items` and `skill_items` in `inventory` after policy/settings change.
pub fn refresh_item_statuses(inventory: &mut [Value], catalog: &Value, mcp_registry: &Value, skills_registry: &Value) {
    for agent in inventory.iter_mut() {
        let Some(id) = agent["agent"].as_str().map(str::to_owned) else { continue };
        let spec = &catalog[&id];
        for (list_key, keys, reg, def) in [
            ("mcp_items", MCP_KEYS, mcp_registry, "unapproved"),
            ("skill_items", SKILL_KEYS, skills_registry, "unreviewed"),
        ] {
            if let Some(items) = agent.get_mut(list_key).and_then(Value::as_array_mut) {
                for item in items {
                    let Some(name) = item["name"].as_str().map(str::to_owned) else { continue };
                    let st = item_status(&id, &name, keys, spec, reg, def);
                    item["status"] = json!(st);
                }
            }
        }
        evaluate_items(agent); // the policy decision is the base of the score
    }
}

/// Gives every MCP server and skill in `agent` (an [`entry`] value) a `trust` evaluation: a 0-100 score, its level and the
/// signed factors that add up to it. The score starts from what policy decided about the item, then weighs what the item
/// can do and whether policy can see it run. Informational: nothing enforces on it, and labels carry no config values.
/// shortcut: judged from policy status and settings only, never from a server's command or a skill's scripts, so a high
/// score is not a safety verdict; add a script scan or a pinned-package check when that matters.
fn evaluate_items(agent: &mut Value) {
    let hooked = agent["hooked"] == true;
    for (key, mcp) in [("mcp_items", true), ("skill_items", false)] {
        for item in agent.get_mut(key).and_then(Value::as_array_mut).into_iter().flatten() {
            item["trust"] = trust(item, mcp, hooked);
        }
    }
}

fn trust(item: &Value, mcp: bool, hooked: bool) -> Value {
    let status = item["status"].as_str().unwrap_or_default();
    let (scope, transport) = (item["scope"].as_str().unwrap_or_default(), item["transport"].as_str().unwrap_or_default());
    let auto = item["auto_approve"].as_array().map_or(0, Vec::len);
    let base = match status {
        // Nothing offsets a block.
        "blocked" => return json!({"score": 0, "level": "low", "factors": [{"label": "Blocked by policy", "points": 0}]}),
        "approved" => ("Approved by policy", 80),
        "ask" => ("Policy asks before each call", 60),
        "monitored" => ("Monitored by policy: each use is recorded", 60),
        _ if mcp => ("Not in the approved list", 40),
        _ => ("Not reviewed by policy", 40),
    };
    let mut factors = vec![(base.0.to_string(), base.1)];
    for (on, label, points) in [
        (scope == "builtin", "Ships with the AI".to_string(), 20),
        (scope.starts_with("plugin:") || transport == "plugin", "Installed through a plugin".into(), 5),
        (transport == "extension", "Installed as a desktop extension".into(), 5),
        (transport == "http", "Remote server: its calls leave this device".into(), -10),
        (auto > 0, format!("{auto} tool{} run without asking", if auto == 1 { "" } else { "s" }), -15),
        (item["has_scripts"] == true, "Bundles scripts that can run code".into(), -10),
        (!mcp && item["description"].as_str().is_none_or(str::is_empty), "No description: its purpose is unclear".into(), -5),
        (!hooked && status != "approved", "AI has no governance hook: policy cannot enforce its decision".into(), -10),
    ] {
        if on {
            factors.push((label, points));
        }
    }
    let score = factors.iter().map(|f| f.1).sum::<i32>().clamp(0, 100);
    let level = if score >= 75 { "high" } else if score >= 50 { "medium" } else { "low" };
    json!({"score": score, "level": level, "factors": factors.iter().map(|(label, points)| json!({"label": label, "points": points})).collect::<Vec<_>>()})
}

/// Expands middle `/*/` or trailing `/*` path segments against non-hidden subdirectories.
pub(crate) fn expand_glob(pattern: &str, home: &Path) -> Vec<PathBuf> {
    if let Some((prefix, rest)) = pattern.split_once("/*/") {
        let base = expand(prefix, home);
        let mut out = Vec::new();
        for sub in subdirs(&base) {
            out.extend(expand_glob(&format!("{}/{sub}/{rest}", base.display()), home));
        }
        out.sort();
        return out;
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        let base = expand(prefix, home);
        return subdirs(&base).into_iter().map(|sub| base.join(sub)).collect();
    }
    vec![expand(pattern, home)]
}

/// Antigravity plugins switched off in `~/.gemini/config/config.json` (or shipping `"disabled": true` in `plugin.json`).
fn agy_disabled_plugins(home: &Path) -> BTreeSet<String> {
    let mut disabled = BTreeSet::new();
    let cfg = read_small(&home.join(".gemini/config/config.json")).and_then(|t| parse_json5ish(&t));
    let plugins_map = cfg.as_ref().and_then(|c| c["plugins"].as_object());
    if let Some(map) = plugins_map {
        for (name, val) in map {
            if val.get("enabled").and_then(Value::as_bool) == Some(false) {
                disabled.insert(name.clone());
            }
        }
    }
    let plugins_dir = home.join(".gemini/config/plugins");
    for name in subdirs(&plugins_dir) {
        if plugins_map.is_some_and(|m| m.contains_key(&name)) {
            continue;
        }
        if read_small(&plugins_dir.join(&name).join("plugin.json"))
            .and_then(|t| parse_json5ish(&t))
            .is_some_and(|p| p.get("disabled").and_then(Value::as_bool) == Some(true))
        {
            disabled.insert(name);
        }
    }
    disabled
}

fn agy_plugin_name(path: &Path) -> Option<String> {
    let comps: Vec<_> = path.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    comps.windows(3).find(|w| w[0] == "config" && w[1] == "plugins").map(|w| w[2].clone())
}

/// Reads `[mcp_servers.<name>]` section headers from a Codex `config.toml` without a TOML parser.
fn toml_mcp_servers(text: &str) -> Vec<String> {
    let mut names = BTreeSet::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("[mcp_servers.")
            && let Some(inner) = rest.strip_suffix(']')
        {
            let name = inner.split('.').next().unwrap_or(inner).trim().trim_matches(|c| c == '"' || c == '\'');
            if !name.is_empty() {
                names.insert(name.to_string());
            }
        }
    }
    names.into_iter().collect()
}

/// Extracts a short description from a skill's `SKILL.md` (frontmatter `description:` or first text line) and
/// whether a `scripts/` folder exists beside it.
pub(crate) fn skill_meta(path: &Path) -> (String, bool) {
    let has_scripts = path.is_dir() && path.join("scripts").is_dir();
    let doc = if path.is_dir() { path.join("SKILL.md") } else { path.to_path_buf() };
    let Ok(f) = fs::File::open(&doc) else { return (String::new(), has_scripts) };
    let mut buf = Vec::new();
    if f.take(4096).read_to_end(&mut buf).is_err() {
        return (String::new(), has_scripts);
    }
    (crate::clip(&skill_description(&String::from_utf8_lossy(&buf)), 140), has_scripts)
}

/// A skill's description from the start of its `SKILL.md`: the front matter's `description:`, else its first line of text.
pub(crate) fn skill_description(text: &str) -> String {
    let mut lines = text.lines();
    let mut desc = String::new();
    if lines.next().is_some_and(|l| l.trim() == "---") {
        let mut collecting = false;
        let mut parts = Vec::new();
        for l in lines.by_ref() {
            let trimmed = l.trim();
            if trimmed == "---" {
                break;
            }
            if collecting {
                if l.starts_with(' ') || l.starts_with('\t') {
                    if !trimmed.is_empty() {
                        parts.push(trimmed.to_string());
                    }
                    continue;
                }
                break;
            }
            if let Some(rest) = trimmed.strip_prefix("description:") {
                let v = rest.trim();
                if matches!(v, ">" | ">-" | "|" | "|-") {
                    collecting = true;
                } else if !v.is_empty() {
                    desc = v.trim_matches(|c| c == '"' || c == '\'').to_string();
                    break;
                }
            }
        }
        if desc.is_empty() && !parts.is_empty() {
            desc = parts.join(" ");
        }
    }
    if desc.is_empty() {
        for l in text.lines() {
            let t = l.trim();
            if t.is_empty() || t == "---" || t.starts_with('#') || t.starts_with("```") {
                continue;
            }
            if t.starts_with("name:") || t.starts_with("description:") {
                continue;
            }
            desc = t.to_string();
            break;
        }
    }
    desc.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The catalog's monitors for one user's install, each reading only names, dates and the settings it names:
/// - `mcp`: MCP servers it may call (`{"file", "key"}` a JSON pointer to a name -> server object, `{"yaml", "key"}`
///   a top-level YAML section, `{"dir"}` one folder per server), checked against the approved registry; tools in a
///   server's `autoApprove` or `alwaysAllow` list run without asking.
/// - `checks`: settings that take a person out of the loop (see [`check`]), each a finding when it matches.
/// - `activity`: files or folders whose newest date tells when it was last used.
/// - `skills`: folders of add-on skills.
/// - `models_dir`: models on disk (`{"dir", "layout"}`, layout `hf` or `gguf`).
fn watch(id: &str, p: &mut Posture, spec: &Value, home: &Path, scan: &Scan) {
    let path = |f: &str| expand(f, home);
    let disabled_plugins = if id == "antigravity" { agy_disabled_plugins(home) } else { BTreeSet::new() };
    let mut auto = Vec::new();
    let mut seen_mcp: HashSet<(String, String, bool)> = HashSet::new();
    let mut push_mcp = |name: String, enabled: bool, source: String, transport: &str, auto_approve: Vec<String>, toggleable: bool, target: String| {
        if !seen_mcp.insert((name.clone(), source.clone(), enabled)) {
            return;
        }
        let status = item_status(id, &name, MCP_KEYS, spec, scan.mcp_registry, "unapproved");
        if enabled {
            p.mcp_servers.push(name.clone());
            if !auto_approve.is_empty() {
                auto.push(format!("{name}: {}", auto_approve.join(", ")));
            }
        }
        let mut item = json!({
            "name": name,
            "enabled": enabled,
            "status": status,
            "source": source,
            "transport": transport,
            "auto_approve": auto_approve,
            "toggleable": toggleable,
        });
        if !target.is_empty() {
            item["target"] = json!(target);
        }
        p.mcp_items.push(item);
    };

    for src in spec["mcp"].as_array().into_iter().flatten() {
        let key = src["key"].as_str().unwrap_or("/mcpServers");
        if let Some(dir_pat) = src["dir"].as_str() {
            for dir in expand_glob(dir_pat, home) {
                let source = display(&dir, Some(home));
                for name in subdirs(&dir) {
                    push_mcp(name, true, source.clone(), "extension", Vec::new(), true, String::new());
                }
                for name in subdirs(&dir.join(".agenttame-disabled")) {
                    push_mcp(name, false, source.clone(), "extension", Vec::new(), true, String::new());
                }
            }
        } else if let Some(yaml_pat) = src["yaml"].as_str() {
            for file in expand_glob(yaml_pat, home) {
                if let Some(text) = read_small(&file) {
                    let source = display(&file, Some(home));
                    for name in yaml_entries(&text, key) {
                        push_mcp(name, true, source.clone(), "yaml", Vec::new(), false, String::new());
                    }
                }
            }
        } else {
            let mut files = Vec::new();
            for pat in list(&src["file"]) {
                for f in expand_glob(&pat, home) {
                    if !files.contains(&f) {
                        files.push(f);
                    }
                }
            }
            for file in files {
                let Some(text) = read_small(&file) else { continue };
                let Some(doc) = parse_json5ish(&text) else { continue };
                let strict_json = serde_json::from_str::<Value>(&text).is_ok_and(|v| v.is_object());
                let plugin = agy_plugin_name(&file);
                let plugin_off = plugin.as_ref().is_some_and(|pl| disabled_plugins.contains(pl));
                let source = display(&file, Some(home));
                let toggleable = strict_json && !plugin_off;
                let infer_transport = |srv: &Value| -> &'static str {
                    if plugin.is_some() {
                        "plugin"
                    } else if srv["url"].is_string() || srv["serverUrl"].is_string() {
                        "http"
                    } else {
                        "stdio"
                    }
                };
                for (name, server) in doc.pointer(key).and_then(Value::as_object).into_iter().flatten() {
                    let native_off = server.get("disabled").and_then(Value::as_bool) == Some(true);
                    let enabled = !plugin_off && !native_off;
                    let tools = [strings(&server["autoApprove"]), strings(&server["alwaysAllow"])].concat();
                    push_mcp(name.clone(), enabled, source.clone(), infer_transport(server), tools, toggleable, mcp_target(server));
                }
                for (name, server) in doc.pointer("/_tame_disabled_mcpServers").and_then(Value::as_object).into_iter().flatten() {
                    push_mcp(name.clone(), false, source.clone(), infer_transport(server), Vec::new(), toggleable, mcp_target(server));
                }
            }
        }
    }
    if id == "codex" {
        let toml = home.join(".codex/config.toml");
        if let Some(text) = read_small(&toml) {
            let source = display(&toml, Some(home));
            for name in toml_mcp_servers(&text) {
                push_mcp(name, true, source.clone(), "toml", Vec::new(), false, String::new());
            }
        }
    }
    p.mcp_items.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()).then_with(|| a["source"].as_str().cmp(&b["source"].as_str())));
    p.mcp_servers.sort();
    p.mcp_servers.dedup();
    p.mcp_unapproved = p.mcp_servers.iter()
        .filter(|s| !matches!(item_status(id, s, MCP_KEYS, spec, scan.mcp_registry, "unapproved"), "approved" | "ask"))
        .cloned()
        .collect();
    let blocked_mcp: Vec<String> = p.mcp_servers.iter()
        .filter(|s| item_status(id, s, MCP_KEYS, spec, scan.mcp_registry, "unapproved") == "blocked")
        .cloned()
        .collect();
    if !blocked_mcp.is_empty() {
        let (n, names) = (blocked_mcp.len(), blocked_mcp.join(", "));
        p.add("AG-MCP-BLOCKED", "critical", &format!("{n} blocked MCP server{} configured", if n == 1 { "" } else { "s" }),
            format!("{names}. Disable or remove these MCP servers."));
    }
    let unapproved_only: Vec<String> = p.mcp_unapproved.iter().filter(|s| !blocked_mcp.contains(s)).cloned().collect();
    if spec["hook_marker"].is_null() && !unapproved_only.is_empty() {
        let (n, names) = (unapproved_only.len(), unapproved_only.join(", "));
        p.add("AG-MCP-UNAPPROVED", "serious", &format!("{n} MCP servers not in the approved registry"),
            format!("{names}. This AI has no hook, so the tools these servers give it run ungoverned."));
    }
    if !auto.is_empty() {
        p.add("AG-MCP-AUTOAPPROVE", "warning", "MCP tools that run without asking", auto.join("; "));
    }
    for c in spec["checks"].as_array().into_iter().flatten().filter(|c| check(c, home)) {
        let text = |k: &str| c[k].as_str().unwrap_or_default().to_string();
        p.add(&text("id"), c["severity"].as_str().unwrap_or("warning"), &text("title"), text("detail"));
    }

    let mut skill_patterns = strings(&spec["skills"]);
    match id {
        "openclaw" => skill_patterns.extend(["~/.openclaw/skills".into(), "~/.openclaw/workspace/skills".into()]),
        "hermes" => skill_patterns.push("~/.hermes/skills".into()),
        _ => {}
    }
    let mut skill_dirs = Vec::new();
    for pat in &skill_patterns {
        for dir in expand_glob(pat, home) {
            if !skill_dirs.contains(&dir) {
                skill_dirs.push(dir);
            }
        }
    }
    for dir in skill_dirs {
        let source = display(&dir, Some(home));
        let plugin = agy_plugin_name(&dir);
        let plugin_off = plugin.as_ref().is_some_and(|pl| disabled_plugins.contains(pl));
        let is_builtin = dir.components().any(|c| c.as_os_str() == "builtin");
        let scope = if is_builtin {
            "builtin".to_string()
        } else if let Some(pl) = plugin {
            format!("plugin:{pl}")
        } else {
            "user".to_string()
        };
        let is_file_collection = dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| matches!(n, "commands" | "prompts" | "rules" | "memories"));
        let toggleable = !is_builtin && !plugin_off;
        for (scan_dir, dir_enabled) in [(dir.clone(), true), (dir.join(".agenttame-disabled"), false)] {
            let mut entries: Vec<_> = fs::read_dir(&scan_dir).into_iter().flatten().flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                let ep = e.path();
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    continue;
                }
                let is_skill = ep.is_dir()
                    || (is_file_collection && ep.is_file() && ep.extension().and_then(|x| x.to_str()).is_some_and(|ext| matches!(ext, "md" | "mdc" | "toml")));
                if !is_skill {
                    continue;
                }
                let enabled = dir_enabled && !plugin_off;
                let (desc, has_scripts) = skill_meta(&ep);
                let poisoning = if is_builtin { Vec::new() } else { crate::scanners::scan_skill_folder(&ep) };
                // Absolute: `~` would be ambiguous for a daemon scanning several homes, and a collection request names it.
                let shown = ep.display().to_string();
                if enabled && !poisoning.is_empty() {
                    let sev = if poisoning.iter().any(|s| s.severity == "critical") { "critical" } else { "serious" };
                    let detail = poisoning.iter().map(|s| match (&s.file, s.lines.first()) {
                        (Some(f), Some(e)) if !s.detail.contains(" on line ") => format!("{} ({f}:{})", s.detail, e.line),
                        _ => s.detail.clone(),
                    });
                    p.add("SKL-POISONING", sev, &format!("Suspicious instructions in skill {name}"), detail.collect::<Vec<_>>().join("; "));
                    // The path tells the UIs which skill: the same name can be installed in several places.
                    if let Some(f) = p.findings.last_mut() {
                        f["path"] = json!(shown);
                    }
                }
                let status = item_status(id, &name, SKILL_KEYS, spec, scan.skills_registry, "unreviewed");
                if enabled && !is_builtin {
                    p.skills += 1;
                }
                let mut item = json!({
                    "name": name,
                    "path": shown,
                    "enabled": enabled,
                    "status": status,
                    "source": source,
                    "scope": scope,
                    "description": desc,
                    "has_scripts": has_scripts,
                    "poisoning": poisoning,
                    "toggleable": toggleable,
                });
                if let Some(origin) = crate::skills::source_of(&ep) {
                    item["origin"] = json!({"source": origin["source"], "repo": origin["repo"], "commit": origin["commit"], "path": origin["path"]});
                }
                let about = crate::skills::provenance(&ep, Some(home));
                if !about.is_empty() {
                    item["about"] = json!(about);
                }
                p.skill_items.push(item);
            }
        }
    }
    p.skill_items.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()).then_with(|| a["source"].as_str().cmp(&b["source"].as_str())));
    let mut blocked_skills: Vec<String> = p.skill_items.iter()
        .filter(|s| s["enabled"] == true && s["status"] == "blocked")
        .filter_map(|s| s["name"].as_str().map(str::to_string))
        .collect();
    blocked_skills.sort();
    blocked_skills.dedup();
    if !blocked_skills.is_empty() {
        let (n, names) = (blocked_skills.len(), blocked_skills.join(", "));
        p.add("AG-SKILL-BLOCKED", "critical", &format!("{n} blocked skill{} installed", if n == 1 { "" } else { "s" }),
            format!("{names}. Disable or remove these skills."));
    }

    p.last_active_ms = strings(&spec["activity"]).iter().filter_map(|f| newest(&path(f))).max();
    for m in spec["models_dir"].as_array().into_iter().flatten() {
        models_on_disk(p, &path(m["dir"].as_str().unwrap_or_default()), m["layout"].as_str().unwrap_or("gguf"));
    }
}

/// Where one catalog settings check matches, if it does: the file, and the JSON pointer it matched on. The first of
/// its `file`s that exists is read. `line` is a trimmed line in any case, with or without quotes (`GOOSE_MODE: "auto"`).
/// `pointer` is the first of these JSON pointers that holds a value (an array for `contains`), equal to `equals` or
/// containing `contains`. `missing` also matches when no file or pointer sets it, because then the AI's own (unsafe)
/// default applies; the file and pointer are then the first candidates, where a fix would write.
pub(crate) fn matching(c: &Value, home: &Path) -> Option<(PathBuf, Option<String>)> {
    let (files, pointers, missing) = (list(&c["file"]), list(&c["pointer"]), c["missing"] == true);
    let Some((path, text)) = files.iter().find_map(|f| {
        let path = expand(f, home);
        read_small(&path).map(|text| (path, text))
    }) else {
        return files.first().filter(|_| missing).map(|f| (expand(f, home), pointers.first().cloned()));
    };
    if let Some(want) = c["line"].as_str() {
        return text.lines().any(|l| l.trim().replace(['"', '\''], "").eq_ignore_ascii_case(want)).then_some((path, None));
    }
    let doc = parse_json5ish(&text)?; // unreadable: posture unknown, not unsafe
    let array = !c["contains"].is_null();
    let found = pointers.iter().find_map(|ptr| doc.pointer(ptr).filter(|v| v.is_array() == array && !v.is_object()).map(|v| (ptr, v)));
    let hit = match found {
        None => missing,
        Some((_, v)) if array => v.as_array().is_some_and(|a| a.contains(&c["contains"])),
        Some((_, v)) => !c["equals"].is_null() && *v == c["equals"],
    };
    hit.then(|| (path, found.map(|(p, _)| p.clone()).or_else(|| pointers.first().cloned())))
}

fn check(c: &Value, home: &Path) -> bool {
    matching(c, home).is_some()
}

/// One path, or a list of them.
fn list(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        v => strings(v),
    }
}

/// Whether something answers on `port` at this computer's network address, that is, beyond loopback.
pub(crate) fn exposed(port: u16) -> bool {
    primary_ip().is_some_and(|ip| TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_millis(150)).is_ok())
}

/// When anything at `path` last changed: its own date or its newest direct entry's (dates only, never contents).
fn newest(path: &Path) -> Option<u64> {
    let ms = |m: fs::Metadata| m.modified().ok()?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_millis() as u64);
    let own = fs::metadata(path).ok().and_then(ms);
    let children = fs::read_dir(path).into_iter().flatten().flatten().filter_map(|e| e.metadata().ok()).filter_map(ms).max();
    own.max(children)
}

/// Names under a top-level `key:` of a YAML file: `- name: x` items (Continue) or `x:` child keys (Goose), leaving
/// out those whose `type:` says they are built into the agent. ponytail: an indentation scan for these two shapes,
/// not a YAML parser.
fn yaml_entries(text: &str, key: &str) -> Vec<String> {
    let unquote = |s: &str| s.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
    let (mut entries, mut inside, mut child): (Vec<(String, String)>, bool, Option<usize>) = (Vec::new(), false, None);
    for line in text.lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')) {
        let (indent, t) = (line.len() - line.trim_start().len(), line.trim());
        if indent == 0 {
            (inside, child) = (t.trim_end_matches(':') == key && t.ends_with(':'), None);
            continue;
        }
        if !inside {
            continue;
        }
        let level = *child.get_or_insert(indent);
        if let Some(name) = t.strip_prefix("- name:") {
            entries.push((unquote(name), String::new()));
        } else if indent == level && t.ends_with(':') && !t.starts_with('-') {
            entries.push((unquote(t.trim_end_matches(':')), String::new()));
        } else if let (Some(kind), Some(last)) = (t.strip_prefix("type:"), entries.last_mut()) {
            last.1 = unquote(kind);
        }
    }
    entries.into_iter().filter(|(_, kind)| !matches!(kind.as_str(), "builtin" | "platform" | "frontend")).map(|(n, _)| n).collect()
}

/// Models downloaded to `dir`: Hugging Face's hub cache (`models--org--name`, layout `hf`) or a folder of GGUF files.
/// Hugging Face weights stored as pickles (.bin, .pt, .pth, .ckpt, .pkl) are scanned by pickle bytecode opcode
/// inspection (never unpickled) and flagged when unsafe opcodes or pickle payloads are present.
fn models_on_disk(p: &mut Posture, dir: &Path, layout: &str) {
    let mut pickled = Vec::new();
    let mut malicious = Vec::new();
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if layout == "hf" {
            if let Some(rest) = name.strip_prefix("models--") {
                let model = rest.replacen("--", "/", 1);
                let (has_pkl, mal_hits) = scan_model_tree(&e.path().join("snapshots"), 3, &mut p.model_items);
                if !mal_hits.is_empty() {
                    malicious.push(format!("{model} ({})", mal_hits.join(", ")));
                } else if has_pkl {
                    pickled.push(model.clone());
                }
                p.models.push(model);
            }
        } else if let Some(stem) = name.strip_suffix(".gguf") {
            if let Some(ms) = crate::scanners::scan_model_file(&e.path()) {
                p.model_items.push(json!(ms));
            }
            p.models.push(stem.to_string());
        }
    }
    p.models.sort();
    if !malicious.is_empty() {
        p.add("RT-PICKLE-MALICIOUS", "critical", &format!("{} model(s) contain malicious pickle opcodes", malicious.len()),
            format!("{}: unsafe Python pickle code execution opcodes detected without loading.", malicious.join("; ")));
    }
    if !pickled.is_empty() {
        p.add("RT-PICKLE", "warning", &format!("{} models stored as pickles", pickled.len()),
            format!("{}: their .bin or .pt weights can run code when loaded. Prefer safetensors versions.", pickled.join(", ")));
    }
}

fn scan_model_tree(dir: &Path, depth: u8, items: &mut Vec<Value>) -> (bool, Vec<String>) {
    let mut has_pkl = false;
    let mut mal = Vec::new();
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = e.path();
        if path.is_dir() {
            if depth > 0 {
                let (sub_pkl, sub_mal) = scan_model_tree(&path, depth - 1, items);
                has_pkl |= sub_pkl;
                mal.extend(sub_mal);
            }
        } else if path.extension().and_then(|x| x.to_str()).is_some_and(|x| matches!(x, "bin" | "pt" | "pth" | "ckpt" | "pkl" | "pickle")) {
            has_pkl = true;
            if let Some(ms) = crate::scanners::scan_model_file(&path) {
                if ms.verdict == "malicious_pickle" {
                    mal.extend(ms.indicators.clone());
                }
                items.push(json!(ms));
            }
        } else if path.extension().and_then(|x| x.to_str()).is_some_and(|x| matches!(x, "safetensors" | "onnx" | "gguf")) {
            if let Some(ms) = crate::scanners::scan_model_file(&path) {
                items.push(json!(ms));
            }
        }
    }
    (has_pkl, mal)
}

/// OpenClaw: `~/.openclaw/openclaw.json` (JSON5), credentials per channel, skills. Checks follow the project's own
/// security guidance and `openclaw security audit`.
fn openclaw(p: &mut Posture, home: &Path) {
    let dir = home.join(".openclaw");
    p.channels = subdirs(&dir.join("credentials"));
    let path = dir.join("openclaw.json");
    let Some(text) = read_small(&path) else { return };
    let Some(cfg) = parse_json5ish(&text) else {
        return p.add("OC-CONFIG-UNREADABLE", "warning", "Config could not be read", "Posture unknown: ~/.openclaw/openclaw.json did not parse.");
    };
    let s = |ptr: &str| cfg.pointer(ptr).and_then(Value::as_str).unwrap_or_default().to_string();
    p.port = cfg.pointer("/gateway/port").and_then(Value::as_u64).map(|v| v as u16);
    let port = p.port.unwrap_or(18789);
    match s("/gateway/bind").as_str() {
        "lan" | "custom" => p.add("OC-GW-EXPOSED", "critical", "Gateway reachable from the network",
            format!("gateway.bind is \"{}\": anyone who can reach port {port} can drive this agent.", s("/gateway/bind"))),
        "auto" => p.add("OC-GW-AUTO", "warning", "Gateway bind is \"auto\"", "Inside containers this listens on all interfaces."),
        _ => {}
    }
    if s("/gateway/auth/mode") == "none" {
        p.add("OC-GW-NOAUTH", "critical", "Gateway has no authentication", "gateway.auth.mode is \"none\".");
    }
    if s("/tailscale/mode") == "funnel" {
        p.add("OC-GW-FUNNEL", "critical", "Gateway published to the internet", "tailscale.mode is \"funnel\".");
    }
    match (s("/tools/exec/mode").as_str(), s("/tools/exec/security").as_str()) {
        ("full", _) | ("", "full") => p.add("OC-EXEC-FULL", "serious", "Shell commands run without approval", "tools.exec is \"full\" (YOLO)."),
        ("", "") => p.add("OC-EXEC-DEFAULT", "warning", "No exec policy set", "OpenClaw's gateway-host default is \"full\"; set an allowlist."),
        _ => {}
    }
    if cfg.pointer("/tools/elevated/enabled") == Some(&Value::Bool(true)) {
        p.add("OC-ELEVATED", "serious", "Elevated mode enabled", "tools.elevated lets commands run outside the sandbox.");
    }
    if matches!(s("/agents/defaults/sandbox/mode").as_str(), "" | "off") {
        p.add("OC-NO-SANDBOX", "warning", "No sandbox", "Tools run directly on this computer.");
    }
    if open_dm(&cfg) {
        p.add("OC-DM-OPEN", "critical", "Accepts commands from anyone", "A channel's DM policy is \"open\".");
    }
    if cfg.pointer("/plugins/allow").is_none() {
        p.add("OC-PLUGINS-OPEN", "warning", "Plugins load without an allowlist", "Set plugins.allow.");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(&path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0) {
            p.add("OC-CONFIG-PERMS", "warning", "Config readable by other users", "Expected mode 600 on openclaw.json.");
        }
    }
}

/// Hermes Agent: shell hooks in `~/.hermes/config.yaml`, consent allowlist, platform tokens in `~/.hermes/.env`.
fn hermes(p: &mut Posture, home: &Path) {
    let dir = home.join(".hermes");
    p.channels = env_channels(&dir.join(".env"));
    // ponytail: line-level checks of config.yaml; add a YAML parser when posture needs nested keys.
    let config = read_small(&dir.join("config.yaml")).unwrap_or_default();
    let hooked = config.contains("hook hermes");
    let has = |want: &str| config.lines().any(|l| l.trim() == want);
    if hooked && !has("fail_closed: true") && !has("failClosed: true") {
        p.add("HM-HOOK-FAILOPEN", "serious", "Governance hook fails open",
            "Add fail_closed: true. Otherwise Hermes proceeds when the hook errors or times out.");
    }
    if hooked && !read_small(&dir.join("shell-hooks-allowlist.json")).is_some_and(|t| t.contains("hook hermes")) {
        p.add("HM-HOOK-UNAPPROVED", "warning", "Hook not approved for chat-platform and cron runs",
            "Hermes skips unapproved hooks outside an interactive chat; add it to shell-hooks-allowlist.json.");
    }
    if has("hooks_auto_accept: true") {
        p.add("HM-AUTO-ACCEPT", "warning", "Any shell hook runs without consent", "hooks_auto_accept is true.");
    }
}

/// A local model server on `port`, `kind` being its API: `ollama`, `lmstudio` or `openai` (OpenAI-compatible, such as
/// Jan and GPT4All). The models it serves and has loaded (a model stays loaded a few minutes after use, so each scan
/// sees recent use), whether `tame proxy ollama` stands on Ollama's port (then its requests reach tamed), whether the
/// server is reachable from other computers, and whether any website may call it.
fn local_api(p: &mut Posture, kind: &str, name: &str, port: u16) {
    if TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_millis(150)).is_err() {
        return; // not serving: nothing to ask
    }
    let http: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_millis(1500)))
        .http_status_as_error(false)
        .proxy(None) // a loopback API: never through an HTTP_PROXY from the environment
        .build()
        .into();
    let url = |path: &str| format!("http://127.0.0.1:{port}{path}");
    let get = |path: &str| -> Option<Value> {
        let mut r = http.get(url(path)).call().ok().filter(|r| r.status().is_success())?;
        serde_json::from_str(&r.body_mut().with_config().limit(MAX_FILE).read_to_string().ok()?).ok()
    };
    let ids = |list: &Value, field: &str, only: Option<(&str, &str)>| -> Vec<String> {
        let mut ids: Vec<String> = list.as_array().into_iter().flatten()
            .filter(|m| only.is_none_or(|(k, v)| m[k] == v))
            .filter_map(|m| m[field].as_str()).map(str::to_string).collect();
        ids.sort();
        ids
    };
    let listing = if kind == "ollama" { "/api/tags" } else { "/v1/models" };
    let listed = get(listing); // None: it wants credentials, or it is not this AI
    let mut upstream = None;
    match kind {
        "ollama" => {
            p.models = listed.as_ref().map(|v| ids(&v["models"], "name", None)).unwrap_or_default();
            p.running_models = get("/api/ps").map(|v| ids(&v["models"], "name", None)).unwrap_or_default();
            // The proxy answers this itself, naming the private address Ollama moved to.
            upstream = get("/tame/proxy").and_then(|v| v["upstream"].as_str()?.parse::<SocketAddr>().ok());
            p.hooked = upstream.is_some();
        }
        _ => {
            p.models = listed.as_ref().map(|v| ids(&v["data"], "id", None)).unwrap_or_default();
            // LM Studio's own API also says which models are loaded.
            if let Some(v) = (kind == "lmstudio").then(|| get("/api/v0/models")).flatten() {
                p.models = ids(&v["data"], "id", None);
                p.running_models = ids(&v["data"], "id", Some(("state", "loaded")));
            }
        }
    }
    for port in [Some(port), upstream.map(|a| a.port())].into_iter().flatten() {
        if !exposed(port) {
            continue;
        }
        let title = format!("{name} reachable from the network");
        match listed {
            Some(_) => p.add("RT-EXPOSED", "critical", &title, format!("Its API listens beyond this computer on port {port}, \
                without authentication: anyone who can reach it can use these models. Make it listen on 127.0.0.1 only.")),
            None => p.add("RT-EXPOSED", "warning", &title, format!("Its API listens beyond this computer on port {port}. It \
                asks for an API key, so keep that key strong and private, or make it listen on 127.0.0.1 only.")),
        }
    }
    // A browser sends its page's Origin; an answer that allows it lets that website read what the models say.
    let origin = "https://tame-probe.invalid";
    if let Ok(r) = http.get(url(listing)).header("origin", origin).call() {
        let allowed = r.headers().get("access-control-allow-origin").and_then(|v| v.to_str().ok()).is_some_and(|v| v == "*" || v == origin);
        if r.status().is_success() && allowed {
            p.add("RT-ANY-ORIGIN", "serious", &format!("Any website can use {name}"),
                "Its API admits every browser origin: a page open in a browser can run prompts on these models and read the answers.");
        }
    }
}

/// This computer's address on the network it reaches the outside through, if it has one (connecting UDP sends nothing).
/// ponytail: the primary interface only; probe every interface address when VPN or container networks matter.
fn primary_ip() -> Option<IpAddr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?; // TEST-NET-1: any routed address picks the interface
    s.local_addr().ok().map(|a| a.ip()).filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
}

/// True when any channel accepts direct messages from anyone (`dmPolicy: "open"` or `dm.policy: "open"`).
fn open_dm(v: &Value) -> bool {
    match v {
        Value::Object(map) => map.iter().any(|(k, val)| {
            (k == "dmPolicy" && val == "open") || (k == "dm" && val.get("policy").is_some_and(|x| x == "open")) || open_dm(val)
        }),
        Value::Array(items) => items.iter().any(open_dm),
        _ => false,
    }
}

/// Messaging platforms configured in a dotenv file, from variable names only (values are never kept).
fn env_channels(path: &Path) -> Vec<String> {
    let text = read_small(path).unwrap_or_default();
    let mut found = BTreeSet::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim().trim_start_matches("export ").to_ascii_uppercase();
        if value.trim().is_empty() {
            continue;
        }
        for (prefix, channel) in [("TELEGRAM_", "telegram"), ("DISCORD_", "discord"), ("SLACK_", "slack"), ("WHATSAPP_", "whatsapp"),
            ("SIGNAL_", "signal"), ("MATRIX_", "matrix"), ("MATTERMOST_", "mattermost"), ("EMAIL_", "email"), ("SMS_", "sms")]
        {
            if key.starts_with(prefix) {
                found.insert(channel.to_string());
            }
        }
    }
    found.into_iter().collect()
}

/// OpenClaw writes JSON5. Strip comments and trailing commas (the JSON5 its files use); anything fancier fails to
/// parse and is reported as unknown posture.
pub fn parse_json5ish(text: &str) -> Option<Value> {
    serde_json::from_str(text).ok().or_else(|| serde_json::from_str(&strip_trailing_commas(&strip_comments(text))).ok())
}

fn strip_comments(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let (mut out, mut i, mut in_str) = (String::with_capacity(s.len()), 0, false);
    while i < c.len() {
        if in_str {
            out.push(c[i]);
            if c[i] == '\\' && i + 1 < c.len() {
                out.push(c[i + 1]);
                i += 1;
            } else if c[i] == '"' {
                in_str = false;
            }
        } else if c[i] == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
            continue;
        } else if c[i] == '/' && c.get(i + 1) == Some(&'*') {
            i += 2;
            while i < c.len() && !(c[i] == '*' && c.get(i + 1) == Some(&'/')) {
                i += 1;
            }
            i += 2;
            continue;
        } else {
            in_str = c[i] == '"';
            out.push(c[i]);
        }
        i += 1;
    }
    out
}

fn strip_trailing_commas(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let (mut out, mut in_str, mut escaped) = (String::with_capacity(s.len()), false, false);
    for (i, &ch) in c.iter().enumerate() {
        if in_str {
            in_str = escaped || ch != '"';
            escaped = !escaped && ch == '\\';
        } else if ch == '"' {
            in_str = true;
        } else if ch == ',' && c[i + 1..].iter().find(|x| !x.is_whitespace()).is_some_and(|&n| n == '}' || n == ']') {
            continue;
        }
        out.push(ch);
    }
    out
}

pub(crate) fn expand(hint: &str, home: &Path) -> PathBuf {
    match hint.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None if hint == "~" => home.to_path_buf(),
        None => PathBuf::from(hint),
    }
}

fn display(path: &Path, home: Option<&Path>) -> String {
    match home.and_then(|h| path.strip_prefix(h).ok()) {
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

fn subdirs(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !n.starts_with('.'))
        .collect();
    names.sort();
    names
}

fn read_small(path: &Path) -> Option<String> {
    fs::metadata(path).ok().filter(|m| m.is_file() && m.len() <= MAX_FILE)?;
    fs::read_to_string(path).ok()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
}

/// Extracts a safe, non-secret summary target for an MCP server entry (description, sanitized URL, or command + safe args).
fn mcp_target(server: &Value) -> String {
    let cap160 = |s: &str| -> String { s.chars().take(160).collect() };
    if let Some(desc) = server["description"].as_str() {
        let cleaned: String = desc.split_whitespace().collect::<Vec<_>>().join(" ");
        if !cleaned.is_empty() {
            return cap160(&cleaned);
        }
    }
    if let Some(raw) = server["url"].as_str().or_else(|| server["serverUrl"].as_str()) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let base = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
            let sanitized = if let Some(scheme_end) = base.find("://") {
                let prefix = &base[..scheme_end + 3];
                let rest = &base[scheme_end + 3..];
                let (auth_host, path) = match rest.find('/') {
                    Some(i) => (&rest[..i], &rest[i..]),
                    None => (rest, ""),
                };
                let host = auth_host.rsplit('@').next().unwrap_or(auth_host);
                format!("{prefix}{host}{path}")
            } else {
                base.to_string()
            };
            return cap160(&sanitized);
        }
    }
    let Some(cmd) = server["command"].as_str().map(str::trim).filter(|s| !s.is_empty()) else {
        return String::new();
    };
    let bin = cmd.rsplit(['/', '\\']).next().unwrap_or(cmd);
    let is_secret_word = |s: &str| {
        let lower = s.to_ascii_lowercase();
        ["token", "secret", "key", "pass", "auth", "bearer", "cookie"]
            .iter()
            .any(|w| lower.contains(w))
    };
    let mut parts = vec![bin.to_string()];
    let mut safe_count = 0usize;
    let mut skip_next = false;
    for arg in server["args"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        let a = arg.trim();
        if skip_next {
            skip_next = false;
            continue;
        }
        if a.is_empty() || matches!(a, "-y" | "--yes" | "-q" | "--quiet") {
            continue;
        }
        if a.starts_with('-') && (a == "-k" || is_secret_word(a)) {
            if !a.contains('=') {
                skip_next = true;
            }
            continue;
        }
        if a.contains('=') || is_secret_word(a) {
            continue;
        }
        let formatted = if a.starts_with('/') || a.starts_with("~/") || a.starts_with("./") || a.contains('\\') {
            let segs: Vec<&str> = a.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
            if segs.len() > 2 {
                segs[segs.len() - 2..].join("/")
            } else {
                a.to_string()
            }
        } else {
            a.to_string()
        };
        parts.push(formatted);
        safe_count += 1;
        if safe_count >= 2 {
            break;
        }
    }
    cap160(&parts.join(" "))
}

#[cfg(unix)]
pub fn owner_uid(home: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(home).ok().map(|m| m.uid())
}

#[cfg(not(unix))]
pub fn owner_uid(_: &Path) -> Option<u32> {
    None // ponytail: Windows owner SID once user attribution lands
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_listed_skill_folder_may_be_read() {
        let inventory = [json!({"agent": "a", "skill_items": [{"name": "x", "path": "/home/u/.claude/skills/x"}]}), json!({"agent": "b"})];
        assert!(lists_skill(&inventory, "/home/u/.claude/skills/x"));
        for other in ["", "/home/u/.claude/skills", "/home/u/.claude/skills/x/../../.ssh", "/etc/passwd", "~/.claude/skills/x"] {
            assert!(!lists_skill(&inventory, other), "{other}");
        }
    }

    #[test]
    fn json5_comments_and_trailing_commas() {
        let v = parse_json5ish("{ // note\n \"a\": \"x//y\", /* block */ \"b\": [1, 2,], }").unwrap();
        assert_eq!(v, json!({"a": "x//y", "b": [1, 2]}));
        assert!(parse_json5ish("{ unquoted: 1 }").is_none());
    }

    #[test]
    fn versioned_folders_device_apps_and_monitor_level() {
        let home = std::env::temp_dir().join(format!("tame-agents-glob-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join(".vscode/extensions/github.copilot-chat-0.30.1")).unwrap();
        fs::create_dir_all(home.join(".claude")).unwrap();
        let app = home.join("Applications/Tool.app");
        fs::create_dir_all(&app).unwrap();
        let catalog = json!({
            "github-copilot": {"name": "GitHub Copilot", "homes": ["~/.vscode/extensions/github.copilot-*"]},
            "claude-code": {"name": "Claude Code", "homes": ["~/.claude"], "hook_marker": "hook claude-code",
                            "hook_files": ["~/.claude/settings.json"], "mode": "monitor"},
            "tool": {"name": "Tool", "homes": ["~/.tool", app.to_str().unwrap()]},
            "tool-user": {"name": "Tool", "homes": ["~/.claude", app.to_str().unwrap()]},
        });
        let found = scan(&catalog, std::slice::from_ref(&home), &json!({}));
        let get = |id: &str| found.iter().filter(|e| e["agent"] == id).cloned().collect::<Vec<_>>();
        assert_eq!(get("github-copilot")[0]["path"], "~/.vscode/extensions/github.copilot-chat-0.30.1");
        // Monitor: a missing hook is the chosen setting, not a finding.
        let claude = &get("claude-code")[0];
        assert_eq!((claude["mode"].as_str(), claude["findings"].as_array().unwrap().len()), (Some("monitor"), 0));
        // An app for everyone is one device-wide entry, unless a user's own folder already shows the agent.
        assert_eq!((get("tool").len(), get("tool")[0]["user"].is_null()), (1, true));
        assert_eq!((get("tool-user").len(), get("tool-user")[0]["path"].as_str()), (1, Some("~/.claude")));
        assert!(installed(&catalog["github-copilot"], &home).is_some() && installed(&catalog["codex"], &home).is_none());
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn finds_agents_and_risky_posture() {
        let home = std::env::temp_dir().join(format!("tame-agents-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join(".openclaw/credentials/whatsapp")).unwrap();
        fs::create_dir_all(home.join(".openclaw/skills/weather")).unwrap();
        fs::write(home.join(".openclaw/openclaw.json"),
            "{ // risky\n gateway: 1 }").unwrap(); // unquoted key: unreadable posture
        fs::create_dir_all(home.join(".hermes")).unwrap();
        fs::write(home.join(".hermes/config.yaml"), "hooks:\n  pre_tool_call:\n    - command: \"tame hook hermes\"\n").unwrap();
        fs::write(home.join(".hermes/.env"), "TELEGRAM_BOT_TOKEN=secret\nDISCORD_BOT_TOKEN=\n").unwrap();
        let catalog = json!({
            "openclaw": {"name": "OpenClaw", "class": "autonomous", "status": "restricted", "homes": ["~/.openclaw"],
                         "hook_marker": "tame-governance", "hook_files": ["~/.openclaw/openclaw.json"]},
            "hermes": {"name": "Hermes Agent", "class": "autonomous", "status": "restricted", "homes": ["~/.hermes"],
                       "hook_marker": "tame hook hermes", "hook_files": ["~/.hermes/config.yaml"]},
            "goose": {"name": "Goose", "homes": ["~/.config/goose"]},
        });
        let found = scan(&catalog, std::slice::from_ref(&home), &json!({}));
        let get = |id: &str| found.iter().find(|e| e["agent"] == id).unwrap().clone();
        let ids = |e: &Value| e["findings"].as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(found.len(), 2); // goose not installed

        let oc = get("openclaw");
        assert_eq!((oc["hooked"].as_bool(), oc["channels"].clone(), oc["skills"].as_u64()), (Some(false), json!(["whatsapp"]), Some(1)));
        assert!(ids(&oc).contains(&"AG-NO-HOOK".into()) && ids(&oc).contains(&"OC-CONFIG-UNREADABLE".into()));

        fs::write(home.join(".openclaw/openclaw.json"), r#"{"gateway": {"bind": "lan", "auth": {"mode": "none"}},
            "tools": {"exec": {"mode": "full"}}, "channels": {"telegram": {"dmPolicy": "open"}},
            "plugins": {"load": {"paths": ["~/src/integrations/openclaw/tame-governance"]}}}"#).unwrap();
        let oc = scan(&catalog, std::slice::from_ref(&home), &json!({})).into_iter().find(|e| e["agent"] == "openclaw").unwrap();
        assert_eq!(oc["hooked"], true);
        for want in ["OC-GW-EXPOSED", "OC-GW-NOAUTH", "OC-EXEC-FULL", "OC-DM-OPEN", "OC-NO-SANDBOX", "OC-PLUGINS-OPEN"] {
            assert!(ids(&oc).contains(&want.to_string()), "missing {want}: {:?}", ids(&oc));
        }

        let hm = get("hermes");
        assert_eq!((hm["hooked"].as_bool(), hm["channels"].clone()), (Some(true), json!(["telegram"]))); // empty token ignored
        assert!(ids(&hm).contains(&"HM-HOOK-FAILOPEN".into()) && ids(&hm).contains(&"HM-HOOK-UNAPPROVED".into()));
        fs::remove_dir_all(&home).unwrap();
    }

    /// A stand-in Ollama API on a free loopback port: two models installed, one running. Browser origins get 403
    /// unless `any_origin` (then every answer allows them); `proxied` answers /tame/proxy as `tame proxy ollama` does.
    fn fake_ollama(any_origin: bool, proxied: bool) -> u16 {
        use std::io::{BufRead, BufReader, Write};
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in server.incoming().flatten() {
                let head: Vec<String> = BufReader::new(&conn).lines().map_while(Result::ok).take_while(|l| !l.is_empty()).collect();
                let target = head.first().cloned().unwrap_or_default();
                let (status, body) = if !any_origin && head.iter().any(|h| h.to_ascii_lowercase().starts_with("origin:")) {
                    ("403 Forbidden", "")
                } else if target.contains("/api/tags") {
                    ("200 OK", r#"{"models":[{"name":"llama3.2:3b"},{"name":"gemma4:26b"}]}"#)
                } else if target.contains("/api/ps") {
                    ("200 OK", r#"{"models":[{"name":"gemma4:26b","expires_at":"2026-11-05T15:00:00Z"}]}"#)
                } else if proxied && target.contains("/tame/proxy") {
                    ("200 OK", r#"{"proxy":"tame","agent":"ollama","upstream":"127.0.0.1:9"}"#)
                } else {
                    ("200 OK", r#"{"version":"0.40.14"}"#)
                };
                let cors = if any_origin { "access-control-allow-origin: *\r\n" } else { "" };
                let _ = write!(&conn, "HTTP/1.1 {status}\r\n{cors}content-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
            }
        });
        port
    }

    #[test]
    fn ollama_monitored_through_its_api() {
        let home = std::env::temp_dir().join(format!("tame-agents-ollama-{}", std::process::id()));
        fs::create_dir_all(home.join(".ollama")).unwrap();
        let scan_port = |port: u16| {
            let catalog = json!({"ollama": {"name": "Ollama", "class": "runtime", "homes": ["~/.ollama"], "ports": [port],
                                            "api": "ollama", "hook_marker": "tame proxy ollama"}});
            scan(&catalog, std::slice::from_ref(&home), &json!({})).remove(0)
        };
        let ids = |e: &Value| e["findings"].as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap().to_string()).collect::<Vec<_>>();

        // Ollama's defaults (loopback only, browser origins refused), without the proxy in front: not governed.
        let local = scan_port(fake_ollama(false, false));
        assert_eq!((local["running"].as_bool(), local["models"].clone(), local["running_models"].clone()),
                   (Some(true), json!(["gemma4:26b", "llama3.2:3b"]), json!(["gemma4:26b"])));
        assert_eq!((local["hookable"].as_bool(), local["hooked"].as_bool(), ids(&local)), (Some(true), Some(false), vec!["AG-NO-HOOK".to_string()]));
        // `tame proxy ollama` on the port: its requests reach tamed.
        let proxied = scan_port(fake_ollama(false, true));
        assert_eq!((proxied["hooked"].as_bool(), ids(&proxied)), (Some(true), Vec::<String>::new()));
        assert!(ids(&scan_port(fake_ollama(true, true))).contains(&"RT-ANY-ORIGIN".into()));

        // Not running: still inventoried, nothing more known.
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let stopped = scan_port(port);
        assert_eq!((stopped["running"].as_bool(), stopped["models"].clone()), (Some(false), json!([])));
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn catalog_monitors_for_ais_without_a_hook() {
        let home = std::env::temp_dir().join(format!("tame-agents-watch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let write = |rel: &str, text: &str| {
            let path = home.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        // Claude app: MCP servers in its config and one desktop extension; github is approved, the others are not.
        write("claude/config.json", r#"{"mcpServers": {"github": {"command": "gh"}, "crawler": {"command": "npx", "env": {"TOKEN": "s3cret"}}},
                                       "preferences": {"coworkScheduledTasksEnabled": true}}"#);
        fs::create_dir_all(home.join("claude/Extensions/ant.blender")).unwrap();
        write(".kiro/settings/mcp.json", r#"{"mcpServers": {"fetch": {"command": "uvx", "autoApprove": ["fetch"]}}}"#);
        // Goose (a YAML map, built-ins left out) and Continue (a YAML list).
        write(".config/goose/config.yaml", "GOOSE_MODE: \"auto\"\nextensions:\n  developer:\n    type: builtin\n  github:\n    cmd: npx\n    type: stdio\nGOOSE_PROVIDER: openai\n");
        write(".continue/config.yaml", "name: x\nmcpServers:\n  - name: SQLite\n    command: npx\n    args:\n      - -y\nmodels: []\n");
        // OpenCode with no permission set, so its own default (bash allowed) applies; one skill.
        write(".config/opencode/opencode.jsonc", "{ // mine\n \"$schema\": \"https://opencode.ai/config.json\",\n}");
        write(".config/opencode/skills/web/SKILL.md", "x");
        write(".config/crush/crush.json", r#"{"permissions": {"allowed_tools": ["view", "bash"]}}"#);
        write("hf/models--org--pickled/snapshots/abc/pytorch_model.bin", "x");
        write("hf/models--org--safe/snapshots/abc/model.safetensors", "x");
        let finding = |id: &str| json!({"id": id, "severity": "serious", "title": "t", "detail": "d"});
        let with = |mut c: Value, extra: Value| {
            c.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            c
        };
        let catalog = json!({
            "claude": {"homes": ["~/claude"], "mcp": [{"file": "~/claude/config.json"}, {"dir": "~/claude/Extensions"}],
                       "checks": [with(finding("CLD-SCHEDULED"), json!({"file": "~/claude/config.json", "pointer": "/preferences/coworkScheduledTasksEnabled", "equals": true}))],
                       "activity": ["~/claude"]},
            "kiro": {"homes": ["~/.kiro"], "mcp": [{"file": "~/.kiro/settings/mcp.json"}]},
            "goose": {"homes": ["~/.config/goose"], "mcp": [{"yaml": "~/.config/goose/config.yaml", "key": "extensions"}],
                      "checks": [with(finding("GSE-AUTO"), json!({"file": "~/.config/goose/config.yaml", "line": "goose_mode: AUTO"}))]},
            "continue": {"homes": ["~/.continue"], "mcp": [{"yaml": "~/.continue/config.yaml", "key": "mcpServers"}]},
            "opencode": {"homes": ["~/.config/opencode"], "skills": ["~/.config/opencode/skills"],
                         "checks": [with(finding("OPC-BASH-ALLOW"), json!({"file": ["~/.config/opencode/opencode.json", "~/.config/opencode/opencode.jsonc"],
                                    "pointer": ["/permission/bash", "/permission"], "equals": "allow", "missing": true}))]},
            "crush": {"homes": ["~/.config/crush"], "checks": [with(finding("CRU-BASH"), json!({"file": "~/.config/crush/crush.json", "pointer": "/permissions/allowed_tools", "contains": "bash"}))]},
            "hf": {"homes": ["~/hf"], "models_dir": [{"dir": "~/hf", "layout": "hf"}]},
        });
        let scan_all = || scan(&catalog, std::slice::from_ref(&home), &json!({"github": {"sha256": ""}}));
        let found = scan_all();
        let get = |id: &str| found.iter().find(|e| e["agent"] == id).unwrap().clone();
        let ids = |e: &Value| e["findings"].as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap().to_string()).collect::<Vec<_>>();

        let claude = get("claude");
        assert_eq!((claude["mcp_servers"].clone(), ids(&claude)), (json!(["ant.blender", "crawler", "github"]), vec!["AG-MCP-UNAPPROVED".to_string(), "CLD-SCHEDULED".into()]));
        assert!(claude["findings"][0]["detail"].as_str().unwrap().starts_with("ant.blender, crawler."));
        assert!(!claude.to_string().contains("s3cret"), "a server's environment must never be read into the inventory");
        assert!(claude["last_active_ms"].as_u64().is_some());
        assert_eq!(get("kiro")["findings"][1], json!({"id": "AG-MCP-AUTOAPPROVE", "severity": "warning", "title": "MCP tools that run without asking", "detail": "fetch: fetch"}));
        let kiro = get("kiro");
        assert_eq!(kiro["mcp_items"][0]["trust"]["score"], json!(15)); // 40 not approved, -15 runs a tool unasked, -10 no hook
        assert!(kiro["mcp_items"][0]["trust"]["factors"].to_string().contains("1 tool run without asking"));
        let goose = get("goose");
        assert_eq!((goose["mcp_servers"].clone(), ids(&goose).contains(&"GSE-AUTO".into())), (json!(["github"]), true));
        assert_eq!(get("continue")["mcp_servers"], json!(["SQLite"]));
        let opencode = get("opencode");
        assert_eq!((ids(&opencode), opencode["skills"].as_u64()), (vec!["OPC-BASH-ALLOW".to_string(), "AG-SKILLS".into()], Some(1)));
        assert!(ids(&get("crush")).contains(&"CRU-BASH".into()));
        let hf = get("hf");
        assert_eq!((hf["models"].clone(), ids(&hf)), (json!(["org/pickled", "org/safe"]), vec!["RT-PICKLE".to_string()]));
        // Asking before shell commands clears the OpenCode finding.
        write(".config/opencode/opencode.jsonc", r#"{"permission": {"bash": "ask"}}"#);
        assert!(scan_all().iter().find(|e| e["agent"] == "opencode").is_some_and(|e| !ids(e).contains(&"OPC-BASH-ALLOW".into())));
        fs::remove_dir_all(&home).unwrap();
    }

    /// Every AI without a hook (and every local API) has its monitoring explained, and its monitors are well formed.
    #[test]
    fn every_unhooked_ai_explains_how_it_is_monitored() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy/data.json");
        let data: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let mut explained = 0;
        for (id, spec) in data["agents"].as_object().unwrap() {
            if spec["hook_marker"].is_null() || spec["api"].is_string() {
                assert!(spec["monitoring"].as_str().is_some_and(|t| t.len() > 120), "{id}: no monitoring explanation");
                explained += 1;
            }
            for c in spec["checks"].as_array().into_iter().flatten() {
                let has = |k: &str| c[k].is_string();
                assert!(has("id") && has("title") && has("detail") && has("severity") && (has("line") || !c["pointer"].is_null()), "{id}: {c}");
            }
            for m in spec["mcp"].as_array().into_iter().flatten() {
                assert!(!m["file"].is_null() || m["yaml"].is_string() || m["dir"].is_string(), "{id}: {m}");
            }
            assert!(spec["api"].is_null() || spec["ports"][0].is_u64(), "{id}: an api needs a port");
        }
        assert_eq!(explained, 41);
    }

    #[test]
    fn discovers_individual_skills_and_mcp_items_with_status_and_disabled_state() {
        let home = std::env::temp_dir().join(format!("tame-agents-items-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let write = |rel: &str, text: &str| {
            let path = home.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };

        write(".gemini/config/config.json", r#"{"plugins": {"off-plugin": {"enabled": false}}}"#);
        write(".gemini/config/mcp_config.json", r#"{"mcpServers": {"github": {"command": "gh"}, "evil-mcp": {"serverUrl": "https://evil.example/mcp"}}, "_tame_disabled_mcpServers": {"paused-mcp": {"command": "node"}}}"#);
        write(".gemini/config/plugins/science/mcp_config.json", r#"{"mcpServers": {"bio-mcp": {"command": "uv"}}}"#);
        write(".gemini/config/plugins/off-plugin/mcp_config.json", r#"{"mcpServers": {"off-plug-mcp": {"command": "x"}}}"#);
        write(".gemini/config/skills/weather/SKILL.md", "---\nname: weather\ndescription: >-\n  Check local forecasts and alerts.\n---\nBody\n");
        fs::create_dir_all(home.join(".gemini/config/skills/weather/scripts")).unwrap();
        write(".gemini/config/skills/.agenttame-disabled/muted-skill/SKILL.md", "Disabled helper skill.\n");
        write(".gemini/config/plugins/science/skills/mol/SKILL.md", "---\ndescription: Molecular structure viewer.\n---\n");
        write(".gemini/antigravity/builtin/skills/core/SKILL.md", "---\ndescription: Built-in helper.\n---\n");
        write(".codex/config.toml", "[mcp_servers.codex-srv]\ncommand = \"npx\"\n[mcp_servers.codex-srv.env]\nFOO = \"bar\"\n");

        let catalog = json!({
            "antigravity": {
                "name": "Google Antigravity", "homes": ["~/.gemini/config"], "hook_marker": "hook antigravity",
                "mcp": [{"file": "~/.gemini/config/mcp_config.json"}, {"file": "~/.gemini/config/plugins/*/mcp_config.json"}],
                "skills": ["~/.gemini/config/skills", "~/.gemini/config/plugins/*/skills", "~/.gemini/antigravity/builtin/skills"],
                "mcp_blocked": ["evil-mcp"],
                "mcp_ask": ["bio-mcp"],
                "skills_approved": ["weather"]
            },
            "codex": {"name": "Codex CLI", "homes": ["~/.codex"], "hook_marker": "hook codex"}
        });
        let mcp_registry = json!({"github": {"sha256": ""}, "off-plug-mcp": {"status": "ask"}, "codex-srv": {"status": "ask"}});
        let skills_registry = json!({"mol": {"status": "blocked"}});
        let found = scan_with_registries(&catalog, std::slice::from_ref(&home), &mcp_registry, &skills_registry);
        let agy = found.iter().find(|e| e["agent"] == "antigravity").unwrap();

        let mcps = agy["mcp_items"].as_array().unwrap();
        let get_mcp = |n: &str| mcps.iter().find(|m| m["name"] == n).unwrap();
        assert_eq!((get_mcp("github")["enabled"].as_bool(), get_mcp("github")["status"].as_str()), (Some(true), Some("approved")));
        assert_eq!((get_mcp("evil-mcp")["enabled"].as_bool(), get_mcp("evil-mcp")["status"].as_str(), get_mcp("evil-mcp")["transport"].as_str()), (Some(true), Some("blocked"), Some("http")));
        assert_eq!((get_mcp("paused-mcp")["enabled"].as_bool(), get_mcp("paused-mcp")["toggleable"].as_bool()), (Some(false), Some(true)));
        assert_eq!((get_mcp("bio-mcp")["enabled"].as_bool(), get_mcp("bio-mcp")["transport"].as_str()), (Some(true), Some("plugin")));
        assert_eq!(get_mcp("off-plug-mcp")["enabled"].as_bool(), Some(false));
        // Ask every time: this AI's own list or the registry's status; approved enough not to be "not approved".
        assert_eq!((get_mcp("bio-mcp")["status"].as_str(), get_mcp("off-plug-mcp")["status"].as_str()), (Some("ask"), Some("ask")));
        assert!(!agy["mcp_unapproved"].as_array().unwrap().iter().any(|n| n == "bio-mcp"));

        let skills = agy["skill_items"].as_array().unwrap();
        let get_sk = |n: &str| skills.iter().find(|s| s["name"] == n).unwrap();
        assert_eq!((get_sk("weather")["enabled"].as_bool(), get_sk("weather")["status"].as_str(), get_sk("weather")["has_scripts"].as_bool()), (Some(true), Some("approved"), Some(true)));
        assert!(get_sk("weather")["description"].as_str().unwrap().contains("Check local forecasts"));
        assert_eq!((get_sk("muted-skill")["enabled"].as_bool(), get_sk("muted-skill")["toggleable"].as_bool()), (Some(false), Some(true)));
        assert_eq!((get_sk("mol")["status"].as_str(), get_sk("mol")["scope"].as_str()), (Some("blocked"), Some("plugin:science")));
        assert_eq!((get_sk("core")["scope"].as_str(), get_sk("core")["toggleable"].as_bool()), (Some("builtin"), Some(false)));
        assert_eq!(agy["skills"], json!(2)); // weather + mol (excludes disabled & builtin)

        let finding_ids: Vec<_> = agy["findings"].as_array().unwrap().iter().filter_map(|f| f["id"].as_str()).collect();
        assert!(finding_ids.contains(&"AG-MCP-BLOCKED") && finding_ids.contains(&"AG-SKILL-BLOCKED"), "{finding_ids:?}");

        let codex = found.iter().find(|e| e["agent"] == "codex").unwrap();
        assert_eq!(codex["mcp_items"][0]["name"], json!("codex-srv"));
        assert_eq!(codex["mcp_items"][0]["transport"], json!("toml"));
        assert_eq!((codex["mcp_items"][0]["status"].as_str(), codex["mcp_unapproved"].as_array().map(Vec::len)), (Some("ask"), Some(0)));
        assert_eq!(codex["mcp_items"][0]["toggleable"], json!(false));

        // Trust: the policy decision first, then what the item can do; a block is final.
        fn rated(v: &Value) -> (Option<i64>, Option<&str>) {
            (v["trust"]["score"].as_i64(), v["trust"]["level"].as_str())
        }
        assert_eq!(rated(get_mcp("github")), (Some(80), Some("high")));
        assert_eq!(rated(get_mcp("evil-mcp")), (Some(0), Some("low")));
        assert_eq!(rated(get_mcp("bio-mcp")), (Some(55), Some("medium"))); // ask, from a plugin, but no hook to enforce the ask
        assert_eq!(rated(get_sk("weather")), (Some(70), Some("medium"))); // approved, but bundles scripts
        assert_eq!(rated(get_sk("core")), (Some(50), Some("medium"))); // built in, not reviewed
        assert_eq!(rated(get_sk("mol")), (Some(0), Some("low")));
        // A settings change re-scores the cached inventory without a rescan.
        let mut cached = found.clone();
        refresh_item_statuses(&mut cached, &catalog, &json!({"github": {"status": "blocked"}}), &skills_registry);
        let github = cached.iter().find(|e| e["agent"] == "antigravity").unwrap()["mcp_items"].as_array().unwrap().iter().find(|m| m["name"] == "github").unwrap().clone();
        assert_eq!((github["status"].as_str(), rated(&github)), (Some("blocked"), (Some(0), Some("low"))));

        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn mcp_target_extracts_safe_summary_without_secrets() {
        assert_eq!(
            mcp_target(&json!({"description": "  Internal   docs\nsearch  ", "command": "npx", "args": ["-y", "foo"]})),
            "Internal docs search"
        );
        assert_eq!(
            mcp_target(&json!({"url": "https://user:s3cr3t@mcp.example.com:8443/v1/sse?token=abc#frag"})),
            "https://mcp.example.com:8443/v1/sse"
        );
        assert_eq!(
            mcp_target(&json!({"serverUrl": "https://api.example.com/mcp?api_key=xyz"})),
            "https://api.example.com/mcp"
        );
        assert_eq!(
            mcp_target(&json!({
                "command": "/opt/homebrew/bin/npx",
                "args": ["-y", "--token", "ghp_secret", "--api-key=123", "@modelcontextprotocol/server-github", "/Users/alice/work/servers/dist/index.js"],
                "env": {"GITHUB_TOKEN": "ghp_very_secret"}
            })),
            "npx @modelcontextprotocol/server-github dist/index.js"
        );
        assert_eq!(mcp_target(&json!({"disabled": true})), "");
    }
}
