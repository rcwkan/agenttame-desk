//! `tame setup` and the Connect buttons: puts each AI under the governance the catalog tailors for it.
//! - A hook (`setup.file`): the hook entries to merge into that JSON file (`"{command}"` stands for the hook command).
//!   Only entries that run tame are added or removed; everything else in the file stays as it was.
//! - Ollama (`setup.service`): moves Ollama to a private port and keeps `tame proxy ollama` running on its own.
//! - Any other AI: its risky settings back to safe values, the `fix` of each catalog check that matches now.
//!
//! The first change to a file keeps the original as `<file>.tame-backup`.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// What one setup did: the file it wrote, if any, and a sentence for the person.
type Done = (Option<PathBuf>, String);

/// This user's home folder.
pub fn home() -> PathBuf {
    std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from).unwrap_or_default()
}

pub fn builtin_catalog() -> Value {
    let data_str = crate::DEFAULT_POLICY.iter().find(|(name, _)| *name == "data.json").map(|(_, d)| *d).unwrap_or("{}");
    let data: Value = serde_json::from_str(data_str).unwrap_or_default();
    data.get("agents").cloned().unwrap_or(json!({}))
}

pub fn catalog_for_cleanup() -> Value {
    match crate::request_within(crate::ui::STATUS.into(), 1000)
        .and_then(|line| serde_json::from_str::<Value>(&line).map_err(|e| e.to_string()))
    {
        Ok(status) if status.get("catalog").is_some_and(Value::is_object) => status["catalog"].clone(),
        _ => builtin_catalog(),
    }
}

fn load_catalog() -> Result<(Value, bool), String> {
    let (catalog_val, from_daemon) = match crate::request_within(crate::ui::STATUS.into(), 3000)
        .and_then(|line| serde_json::from_str::<Value>(&line).map_err(|e| e.to_string()))
    {
        Ok(status) => (status.get("catalog").cloned().unwrap_or(json!({})), true),
        Err(_) => (builtin_catalog(), false),
    };
    if !catalog_val.is_object() {
        return Err("the agent catalog is unavailable".into());
    }
    Ok((catalog_val, from_daemon))
}

/// Connects (or disconnects) this user's agents: the ids in `only`, or else every installed agent whose hook tame writes
/// by itself (for connecting, those not set to monitor; Ollama and safe settings only when named). The catalog and
/// levels come from tamed, which then rescans. One result per agent: `{agent, name, ok, changed, file, note}` or
/// `{agent, name, ok: false, error}`.
/// The agents whose hook this process connected (and has not disconnected since). The desktop app disconnects exactly
/// these when it closes and stops the daemon it started, and leaves hooks it did not add alone.
pub static CONNECTED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

pub fn apply(home: &Path, only: &[String], connect_them: bool) -> Result<Vec<Value>, String> {
    let (catalog_val, from_daemon) = load_catalog()?;
    let catalog = catalog_val.as_object().ok_or("the agent catalog is unavailable")?;
    let tame = wg_binary().ok();
    if connect_them && tame.is_none() {
        return Err("tame binary is not available to configure hooks".into());
    }
    let wg_ref = tame.as_deref().unwrap_or(Path::new("tame"));
    let mut results = Vec::new();
    for (id, spec) in catalog {
        let marker = spec["hook_marker"].as_str().unwrap_or_default();
        if only.is_empty() {
            if !spec["setup"]["file"].is_string() || crate::agents::installed(spec, home).is_none() {
                continue;
            }
            if connect_them && (spec["mode"] == "monitor" || spec["enabled"] == false) {
                if let Ok(Some(file)) = disconnect(&spec["setup"], marker, home) {
                    results.push(json!({"agent": id, "name": spec["name"], "ok": true, "changed": true, "file": file, "note": format!("disconnected ({})", file.display())}));
                }
                continue;
            }
        } else if !only.contains(id) {
            continue;
        }
        let fixable = spec["checks"].as_array().is_some_and(|c| c.iter().any(|c| !c["fix"].is_null()));
        let result = match (&spec["setup"], spec["connect"].as_str()) {
            (s, _) if s["service"] == "ollama" => ollama(connect_them, wg_ref, spec, home),
            (Value::Object(_), _) if connect_them => connect(&spec["setup"], marker, &hook_command(wg_ref, id), home).map(|f| (f, String::new())),
            (Value::Object(_), _) => disconnect(&spec["setup"], marker, home).map(|f| (f, String::new())),
            _ if fixable && connect_them && crate::agents::installed(spec, home).is_none() => Err("it is not installed for you".into()),
            _ if fixable && connect_them => fix_settings(spec, home),
            _ if fixable => Err("tame changed only settings here; restore the .tame-backup copy next to the file to undo".into()),
            (_, Some(how)) if !how.is_empty() => Err(format!("connect it by hand: {how}")),
            _ => Err("this agent has no governance hook".into()),
        };
        if spec["setup"].is_object() && spec["setup"]["service"].is_null() && result.is_ok() {
            let mut mine = CONNECTED.lock().unwrap_or_else(|e| e.into_inner());
            mine.retain(|a| a != id);
            if connect_them && matches!(result, Ok((Some(_), _))) {
                mine.push(id.clone());
            }
        }
        results.push(match result {
            Ok((file, note)) => json!({"agent": id, "name": spec["name"], "ok": true, "changed": file.is_some(), "file": file, "note": note}),
            Err(e) => json!({"agent": id, "name": spec["name"], "ok": false, "error": e}),
        });
    }
    for id in only.iter().filter(|id| !catalog.contains_key(id.as_str())) {
        results.push(json!({"agent": id, "name": id, "ok": false, "error": "not in the agent catalog"}));
    }
    if from_daemon {
        let _ = crate::request_within(r#"{"op":"rescan"}"#.into(), 3000);
    }
    Ok(results)
}

/// Locally enables or disables an individual skill (`.agenttame-disabled` subfolder) or MCP server (`/_tame_disabled_mcpServers`
/// in JSON configs, or `.agenttame-disabled` in extension folders) for `agent` in this user's `home`.
pub fn toggle_item(home: &Path, body: &Value) -> Result<Value, String> {
    let (catalog, from_daemon) = load_catalog()?;
    let res = toggle_item_in(home, &catalog, body)?;
    if from_daemon {
        let _ = crate::request_within(r#"{"op":"rescan"}"#.into(), 3000);
    }
    Ok(res)
}

fn toggle_item_in(home: &Path, catalog: &Value, body: &Value) -> Result<Value, String> {
    let agent = body["agent"].as_str().ok_or("missing agent")?;
    let kind = body["kind"].as_str().ok_or("kind must be skill or mcp")?;
    let name = body["name"].as_str().ok_or("missing item name")?;
    let enabled = body["enabled"].as_bool().ok_or("enabled must be true or false")?;
    let source = body["source"].as_str().map(str::trim).filter(|s| !s.is_empty());
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err("invalid item name".into());
    }
    let spec = catalog.get(agent).ok_or_else(|| format!("{agent}: not in the agent catalog"))?;
    let wanted_src = source.map(|s| crate::agents::expand(s, home));

    let changed = match kind {
        "skill" => toggle_skill(home, agent, spec, name, enabled, wanted_src.as_deref())?,
        "mcp" => toggle_mcp(home, spec, name, enabled, wanted_src.as_deref())?,
        _ => return Err("kind must be skill or mcp".into()),
    };

    Ok(json!({"ok": true, "changed": changed, "agent": agent, "kind": kind, "name": name, "enabled": enabled}))
}

/// Removes an individual MCP server from `agent`'s local configuration (JSON server maps or extension folders)
/// in this user's `home`, preserving `.tame-backup`.
pub fn remove_mcp_item(home: &Path, body: &Value) -> Result<Value, String> {
    let (catalog, from_daemon) = load_catalog()?;
    let res = remove_mcp_item_in(home, &catalog, body)?;
    if from_daemon {
        let _ = crate::request_within(r#"{"op":"rescan"}"#.into(), 3000);
    }
    Ok(res)
}

fn remove_mcp_item_in(home: &Path, catalog: &Value, body: &Value) -> Result<Value, String> {
    let agent = body["agent"].as_str().ok_or("missing agent")?;
    let name = body["name"].as_str().ok_or("missing MCP server name")?;
    let source = body["source"].as_str().map(str::trim).filter(|s| !s.is_empty());
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err("invalid MCP server name".into());
    }
    let spec = catalog.get(agent).ok_or_else(|| format!("{agent}: not in the agent catalog"))?;
    let wanted_src = source.map(|s| crate::agents::expand(s, home));

    for src in spec["mcp"].as_array().into_iter().flatten() {
        let key = src["key"].as_str().unwrap_or("/mcpServers");
        if let Some(dir_pat) = src["dir"].as_str() {
            for dir in crate::agents::expand_glob(dir_pat, home) {
                if wanted_src.as_deref().is_some_and(|w| w != dir) {
                    continue;
                }
                for candidate in [dir.join(name), dir.join(".agenttame-disabled").join(name)] {
                    if let Ok(meta) = fs::symlink_metadata(&candidate) {
                        if meta.is_dir() && !meta.file_type().is_symlink() {
                            fs::remove_dir_all(&candidate).map_err(|e| format!("cannot remove {name}: {e}"))?;
                        } else {
                            fs::remove_file(&candidate).map_err(|e| format!("cannot remove {name}: {e}"))?;
                        }
                        return Ok(json!({"ok": true, "removed": true, "agent": agent, "name": name}));
                    }
                }
            }
            continue;
        }
        let files: Vec<String> = match &src["file"] {
            Value::String(s) => vec![s.clone()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
            _ => Vec::new(),
        };
        for pat in files {
            for file in crate::agents::expand_glob(&pat, home) {
                if wanted_src.as_deref().is_some_and(|w| w != file) || !file.is_file() {
                    continue;
                }
                let Ok(text) = fs::read_to_string(&file) else { continue };
                let Ok(doc) = serde_json::from_str::<Value>(&text) else { continue };
                let in_active = doc.pointer(key).and_then(Value::as_object).is_some_and(|m| m.contains_key(name));
                let in_disabled = doc.pointer("/_tame_disabled_mcpServers").and_then(Value::as_object).is_some_and(|m| m.contains_key(name));
                if !in_active && !in_disabled {
                    continue;
                }
                let wrote = edit_json(&file, |d| {
                    if let Some(map) = d.pointer_mut(key).and_then(Value::as_object_mut) {
                        map.remove(name);
                    }
                    if let Some(map) = d.pointer_mut("/_tame_disabled_mcpServers").and_then(Value::as_object_mut) {
                        map.remove(name);
                    }
                    if d.pointer("/_tame_disabled_mcpServers").and_then(Value::as_object).is_some_and(|m| m.is_empty())
                        && let Some(root) = d.as_object_mut()
                    {
                        root.remove("_tame_disabled_mcpServers");
                    }
                    Ok(())
                })?;
                if wrote.is_some() {
                    return Ok(json!({"ok": true, "removed": true, "agent": agent, "name": name, "file": file}));
                }
            }
        }
    }
    Err(format!("{name}: MCP server not found in a removable config for {agent}"))
}

/// Resolves a verified MCP config file or extension directory from `agent` + `source` for revealing in the file manager.
pub fn resolve_mcp_source(home: &Path, body: &Value) -> Result<PathBuf, String> {
    let (catalog, _) = load_catalog()?;
    resolve_mcp_source_in(home, &catalog, body)
}

fn resolve_mcp_source_in(home: &Path, catalog: &Value, body: &Value) -> Result<PathBuf, String> {
    let agent = body["agent"].as_str().ok_or("missing agent")?;
    let source = body["source"].as_str().map(str::trim).filter(|s| !s.is_empty()).ok_or("missing source")?;
    let spec = catalog.get(agent).ok_or_else(|| format!("{agent}: not in the agent catalog"))?;
    let wanted = crate::agents::expand(source, home);
    for src in spec["mcp"].as_array().into_iter().flatten() {
        if let Some(dir_pat) = src["dir"].as_str() {
            for dir in crate::agents::expand_glob(dir_pat, home) {
                if dir == wanted && dir.exists() {
                    return Ok(dir);
                }
            }
        }
        if let Some(yaml_pat) = src["yaml"].as_str() {
            for file in crate::agents::expand_glob(yaml_pat, home) {
                if file == wanted && file.exists() {
                    return Ok(file);
                }
            }
        }
        let files: Vec<String> = match &src["file"] {
            Value::String(s) => vec![s.clone()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
            _ => Vec::new(),
        };
        for pat in files {
            for file in crate::agents::expand_glob(&pat, home) {
                if file == wanted && file.exists() {
                    return Ok(file);
                }
            }
        }
    }
    if agent == "codex" {
        let toml = home.join(".codex/config.toml");
        if toml == wanted && toml.exists() {
            return Ok(toml);
        }
    }
    Err(format!("{source} is not a scanned MCP config for {agent}"))
}

/// Disconnects hooks for every catalog agent that defines `setup.file`, even if the agent binary/dir
/// is no longer present, so orphaned hook entries are also cleaned up during uninstall.
pub fn disconnect_all_hooks(home: &Path) -> Vec<Value> {
    let catalog = catalog_for_cleanup();
    let res = disconnect_all_hooks_in(home, &catalog);
    let _ = crate::request_within(r#"{"op":"rescan"}"#.into(), 3000);
    res
}

pub fn disconnect_all_hooks_in(home: &Path, catalog_val: &Value) -> Vec<Value> {
    let Some(catalog) = catalog_val.as_object() else { return Vec::new(); };
    let mut results = Vec::new();
    for (id, spec) in catalog {
        if !spec["setup"]["file"].is_string() || spec["setup"]["service"].is_string() {
            continue;
        }
        let marker = spec["hook_marker"].as_str().unwrap_or_default();
        match disconnect(&spec["setup"], marker, home) {
            Ok(Some(file)) => {
                if let Ok(mut mine) = CONNECTED.lock() {
                    mine.retain(|a| a != id);
                }
                results.push(json!({"agent": id, "name": spec["name"], "ok": true, "changed": true, "file": file}));
            }
            Ok(None) => {
                if let Ok(mut mine) = CONNECTED.lock() {
                    mine.retain(|a| a != id);
                }
            }
            Err(e) => results.push(json!({"agent": id, "name": spec["name"], "ok": false, "error": e})),
        }
    }
    results
}

fn agent_skill_dirs(home: &Path, agent: &str, spec: &Value) -> Vec<PathBuf> {
    let mut patterns: Vec<String> = spec["skills"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
    match agent {
        "openclaw" => patterns.extend(["~/.openclaw/skills".into(), "~/.openclaw/workspace/skills".into()]),
        "hermes" => patterns.push("~/.hermes/skills".into()),
        _ => {}
    }
    let mut dirs = Vec::new();
    for pat in &patterns {
        for d in crate::agents::expand_glob(pat, home) {
            if !d.components().any(|c| c.as_os_str() == "builtin") && !dirs.contains(&d) {
                dirs.push(d);
            }
        }
    }
    dirs
}

fn agent_mcp_files(home: &Path, spec: &Value) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    for src in spec["mcp"].as_array().into_iter().flatten() {
        let key = src["key"].as_str().unwrap_or("/mcpServers").to_string();
        let files: Vec<String> = match &src["file"] {
            Value::String(s) => vec![s.clone()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
            _ => Vec::new(),
        };
        for pat in files {
            for file in crate::agents::expand_glob(&pat, home) {
                if file.is_file() {
                    out.push((key.clone(), file));
                }
            }
        }
    }
    out
}

fn disabled_dir_entries(disabled_dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(disabled_dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !n.starts_with('.'))
        .collect();
    names.sort();
    names
}

/// Scans `.agenttame-disabled` folders and `/_tame_disabled_mcpServers` entries without modifying disk.
pub fn scan_disabled_items(home: &Path) -> Vec<Value> {
    scan_disabled_items_in(home, &catalog_for_cleanup())
}

pub fn scan_disabled_items_in(home: &Path, catalog_val: &Value) -> Vec<Value> {
    let Some(catalog) = catalog_val.as_object() else { return Vec::new(); };
    let mut items = Vec::new();
    for (agent, spec) in catalog {
        for dir in agent_skill_dirs(home, agent, spec) {
            let disabled = dir.join(".agenttame-disabled");
            for name in disabled_dir_entries(&disabled) {
                items.push(json!({"kind": "skill", "agent": agent, "name": name, "path": disabled.join(&name)}));
            }
        }
        for src in spec["mcp"].as_array().into_iter().flatten() {
            if let Some(dir_pat) = src["dir"].as_str() {
                for dir in crate::agents::expand_glob(dir_pat, home) {
                    let disabled = dir.join(".agenttame-disabled");
                    for name in disabled_dir_entries(&disabled) {
                        items.push(json!({"kind": "mcp", "agent": agent, "name": name, "path": disabled.join(&name)}));
                    }
                }
            }
        }
        for (_, file) in agent_mcp_files(home, spec) {
            let Ok(text) = fs::read_to_string(&file) else { continue };
            let Ok(doc) = serde_json::from_str::<Value>(&text) else { continue };
            if let Some(map) = doc.pointer("/_tame_disabled_mcpServers").and_then(Value::as_object) {
                for name in map.keys() {
                    items.push(json!({"kind": "mcp", "agent": agent, "name": name, "path": file}));
                }
            }
        }
    }
    items
}

/// Restores all skills and MCP servers disabled by AgentTame back to their active locations.
pub fn restore_disabled_items(home: &Path) -> Vec<Value> {
    restore_disabled_items_in(home, &catalog_for_cleanup())
}

pub fn restore_disabled_items_in(home: &Path, catalog_val: &Value) -> Vec<Value> {
    let Some(catalog) = catalog_val.as_object() else { return Vec::new(); };
    let mut results = Vec::new();
    for (agent, spec) in catalog {
        for dir in agent_skill_dirs(home, agent, spec) {
            let disabled = dir.join(".agenttame-disabled");
            for name in disabled_dir_entries(&disabled) {
                let target = dir.join(&name);
                if target.exists() {
                    results.push(json!({"kind": "skill", "agent": agent, "name": name, "ok": false, "error": format!("{} already exists", target.display())}));
                    continue;
                }
                match toggle_dir_entry(&dir, &name, true) {
                    Ok(changed) if changed => results.push(json!({"kind": "skill", "agent": agent, "name": name, "ok": true, "restored": true, "path": target})),
                    Ok(_) => {}
                    Err(e) => results.push(json!({"kind": "skill", "agent": agent, "name": name, "ok": false, "error": e})),
                }
            }
        }
        for src in spec["mcp"].as_array().into_iter().flatten() {
            if let Some(dir_pat) = src["dir"].as_str() {
                for dir in crate::agents::expand_glob(dir_pat, home) {
                    let disabled = dir.join(".agenttame-disabled");
                    for name in disabled_dir_entries(&disabled) {
                        let target = dir.join(&name);
                        if target.exists() {
                            results.push(json!({"kind": "mcp", "agent": agent, "name": name, "ok": false, "error": format!("{} already exists", target.display())}));
                            continue;
                        }
                        match toggle_dir_entry(&dir, &name, true) {
                            Ok(changed) if changed => results.push(json!({"kind": "mcp", "agent": agent, "name": name, "ok": true, "restored": true, "path": target})),
                            Ok(_) => {}
                            Err(e) => results.push(json!({"kind": "mcp", "agent": agent, "name": name, "ok": false, "error": e})),
                        }
                    }
                }
            }
        }
        for (key, file) in agent_mcp_files(home, spec) {
            let mut restored_names = Vec::new();
            let mut skipped_names = Vec::new();
            let res = edit_json(&file, |d| {
                let Some(disabled_map) = d.pointer("/_tame_disabled_mcpServers").and_then(Value::as_object).cloned() else {
                    return Ok(());
                };
                for (name, mut srv) in disabled_map {
                    let exists = d.pointer(&key).and_then(Value::as_object).is_some_and(|m| m.contains_key(&name));
                    if exists {
                        skipped_names.push(name);
                        continue;
                    }
                    if let Some(obj) = srv.as_object_mut() {
                        obj.remove("disabled");
                    }
                    ensure_object_at_ptr(d, &key)?.insert(name.clone(), srv);
                    if let Some(dis) = d.pointer_mut("/_tame_disabled_mcpServers").and_then(Value::as_object_mut) {
                        dis.remove(&name);
                    }
                    restored_names.push(name);
                }
                if d.pointer("/_tame_disabled_mcpServers").and_then(Value::as_object).is_some_and(|m| m.is_empty())
                    && let Some(root) = d.as_object_mut()
                {
                    root.remove("_tame_disabled_mcpServers");
                }
                Ok(())
            });
            match res {
                Ok(_) => {
                    for name in restored_names {
                        results.push(json!({"kind": "mcp", "agent": agent, "name": name, "ok": true, "restored": true, "path": file}));
                    }
                    for name in skipped_names {
                        results.push(json!({"kind": "mcp", "agent": agent, "name": name, "ok": false, "error": format!("{name} already exists in {}", file.display())}));
                    }
                }
                Err(e) => results.push(json!({"kind": "mcp", "agent": agent, "ok": false, "error": e, "path": file})),
            }
        }
    }
    results
}

/// Wraps (or unwraps) stdio MCP server commands in agent JSON configurations so they route through `tame mcp-shim`.
pub fn wrap_mcp(home: &Path, only: &[String], wrap: bool) -> Result<Vec<Value>, String> {
    let (catalog_val, _) = load_catalog()?;
    wrap_mcp_in(home, &catalog_val, only, wrap)
}

pub fn wrap_mcp_in(home: &Path, catalog_val: &Value, only: &[String], wrap: bool) -> Result<Vec<Value>, String> {
    let catalog = catalog_val.as_object().ok_or("the agent catalog is unavailable")?;
    let wg_str = if wrap {
        wg_binary()?.to_string_lossy().into_owned()
    } else {
        String::new()
    };
    let mut results = Vec::new();
    for (id, spec) in catalog {
        if !only.is_empty() && !only.contains(id) {
            continue;
        }
        for src in spec["mcp"].as_array().into_iter().flatten() {
            let key = src["key"].as_str().unwrap_or("/mcpServers");
            for pat in match &src["file"] {
                Value::String(s) => vec![s.clone()],
                Value::Array(a) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
                _ => Vec::new(),
            } {
                for file in crate::agents::expand_glob(&pat, home) {
                    if !file.is_file() {
                        continue;
                    }
                    let res = edit_json(&file, |doc| {
                        let Some(servers) = doc.pointer_mut(key).and_then(Value::as_object_mut) else {
                            return Ok(());
                        };
                        for (srv_name, srv) in servers.iter_mut() {
                            let Some(obj) = srv.as_object_mut() else { continue };
                            if wrap {
                                let cmd = obj.get("command").and_then(Value::as_str).map(str::to_string);
                                if let Some(cmd) = cmd
                                    && !cmd.contains("tame")
                                    && !obj.contains_key("_tame_unwrapped")
                                {
                                    let orig_args = obj.get("args").cloned().unwrap_or(json!([]));
                                    obj.insert("_tame_unwrapped".into(), json!({"command": cmd, "args": orig_args}));
                                    let mut new_args = vec![
                                        json!("mcp-shim"),
                                        json!("--server"),
                                        json!(srv_name),
                                        json!("--agent"),
                                        json!(id),
                                        json!("--"),
                                        json!(cmd),
                                    ];
                                    if let Some(arr) = orig_args.as_array() {
                                        new_args.extend(arr.iter().cloned());
                                    }
                                    obj.insert("command".into(), json!(wg_str));
                                    obj.insert("args".into(), Value::Array(new_args));
                                }
                            } else if let Some(orig) = obj.remove("_tame_unwrapped") {
                                if let Some(c) = orig.get("command") {
                                    obj.insert("command".into(), c.clone());
                                }
                                if let Some(a) = orig.get("args") {
                                    obj.insert("args".into(), a.clone());
                                }
                            }
                        }
                        Ok(())
                    });
                    match res {
                        Ok(Some(p)) => results.push(json!({"agent": id, "ok": true, "changed": true, "file": p})),
                        Ok(None) => {}
                        Err(e) => results.push(json!({"agent": id, "ok": false, "error": e})),
                    }
                }
            }
        }
    }
    Ok(results)
}

fn toggle_dir_entry(dir: &Path, name: &str, enabled: bool) -> Result<bool, String> {
    let active = dir.join(name);
    let disabled_dir = dir.join(".agenttame-disabled");
    let disabled = disabled_dir.join(name);
    if enabled {
        if active.exists() && !disabled.exists() {
            return Ok(false);
        }
        if !disabled.exists() {
            return Err(format!("{name} is not disabled in {}", dir.display()));
        }
        fs::rename(&disabled, &active).map_err(|e| format!("cannot enable {name}: {e}"))?;
        let _ = fs::remove_dir(&disabled_dir);
        Ok(true)
    } else {
        if disabled.exists() && !active.exists() {
            return Ok(false);
        }
        if !active.exists() {
            return Err(format!("{name} was not found in {}", dir.display()));
        }
        fs::create_dir_all(&disabled_dir).map_err(|e| format!("{}: {e}", disabled_dir.display()))?;
        fs::rename(&active, &disabled).map_err(|e| format!("cannot disable {name}: {e}"))?;
        Ok(true)
    }
}

fn toggle_skill(home: &Path, agent: &str, spec: &Value, name: &str, enabled: bool, wanted_src: Option<&Path>) -> Result<bool, String> {
    let mut patterns: Vec<String> = spec["skills"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
    match agent {
        "openclaw" => patterns.extend(["~/.openclaw/skills".into(), "~/.openclaw/workspace/skills".into()]),
        "hermes" => patterns.push("~/.hermes/skills".into()),
        _ => {}
    }
    let mut dirs = Vec::new();
    for pat in &patterns {
        for d in crate::agents::expand_glob(pat, home) {
            if !d.components().any(|c| c.as_os_str() == "builtin") && !dirs.contains(&d) {
                dirs.push(d);
            }
        }
    }
    if let Some(target) = wanted_src {
        dirs.retain(|d| d == target);
        if dirs.is_empty() {
            return Err("skill source does not belong to this agent or cannot be toggled".into());
        }
    }
    for dir in &dirs {
        let probe = if enabled { dir.join(".agenttame-disabled").join(name) } else { dir.join(name) };
        let same_state = if enabled { dir.join(name) } else { dir.join(".agenttame-disabled").join(name) };
        if probe.exists() || same_state.exists() {
            return toggle_dir_entry(dir, name, enabled);
        }
    }
    Err(format!("{name}: skill not found for {agent}"))
}

fn ensure_object_at_ptr<'a>(doc: &'a mut Value, ptr: &str) -> Result<&'a mut serde_json::Map<String, Value>, String> {
    let mut at = doc;
    for k in ptr.split('/').skip(1).map(|k| k.replace("~1", "/").replace("~0", "~")) {
        at = at.as_object_mut()
            .ok_or_else(|| format!("{ptr} is inside a value that is not an object"))?
            .entry(k)
            .or_insert_with(|| json!({}));
    }
    at.as_object_mut().ok_or_else(|| format!("{ptr} is not an object"))
}

fn toggle_mcp(home: &Path, spec: &Value, name: &str, enabled: bool, wanted_src: Option<&Path>) -> Result<bool, String> {
    for src in spec["mcp"].as_array().into_iter().flatten() {
        let key = src["key"].as_str().unwrap_or("/mcpServers");
        if let Some(dir_pat) = src["dir"].as_str() {
            for dir in crate::agents::expand_glob(dir_pat, home) {
                if wanted_src.is_some_and(|w| w != dir) {
                    continue;
                }
                let probe = if enabled { dir.join(".agenttame-disabled").join(name) } else { dir.join(name) };
                let same = if enabled { dir.join(name) } else { dir.join(".agenttame-disabled").join(name) };
                if probe.exists() || same.exists() {
                    return toggle_dir_entry(&dir, name, enabled);
                }
            }
            continue;
        }
        let files: Vec<String> = match &src["file"] {
            Value::String(s) => vec![s.clone()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
            _ => Vec::new(),
        };
        for pat in files {
            for file in crate::agents::expand_glob(&pat, home) {
                if wanted_src.is_some_and(|w| w != file) || !file.is_file() {
                    continue;
                }
                let Ok(text) = fs::read_to_string(&file) else { continue };
                let Ok(doc) = serde_json::from_str::<Value>(&text) else { continue };
                let in_active = doc.pointer(key).and_then(Value::as_object).is_some_and(|m| m.contains_key(name));
                let in_disabled = doc.pointer("/_tame_disabled_mcpServers").and_then(Value::as_object).is_some_and(|m| m.contains_key(name));
                if !in_active && !in_disabled {
                    continue;
                }
                let wrote = edit_json(&file, |d| {
                    if enabled {
                        if let Some(mut srv) = d.pointer_mut("/_tame_disabled_mcpServers").and_then(Value::as_object_mut).and_then(|m| m.remove(name)) {
                            if let Some(obj) = srv.as_object_mut() {
                                obj.remove("disabled");
                            }
                            ensure_object_at_ptr(d, key)?.insert(name.to_string(), srv);
                        } else if let Some(srv) = d.pointer_mut(key).and_then(Value::as_object_mut).and_then(|m| m.get_mut(name))
                            && let Some(obj) = srv.as_object_mut()
                        {
                            obj.remove("disabled");
                        }
                        if d.pointer("/_tame_disabled_mcpServers").and_then(Value::as_object).is_some_and(|m| m.is_empty())
                            && let Some(root) = d.as_object_mut()
                        {
                            root.remove("_tame_disabled_mcpServers");
                        }
                    } else if let Some(srv) = d.pointer_mut(key).and_then(Value::as_object_mut).and_then(|m| m.remove(name)) {
                        ensure_object_at_ptr(d, "/_tame_disabled_mcpServers")?.insert(name.to_string(), srv);
                    }
                    Ok(())
                })?;
                return Ok(wrote.is_some());
            }
        }
    }
    Err(format!("{name}: MCP server not found in a toggleable config for this agent"))
}

/// The `tame` hooks should run: this program when it is tame, else the tame next to it (inside the desktop app).
fn wg_binary() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let tame = if exe.file_stem().is_some_and(|s| s == "tame") { exe.clone() } else { exe.with_file_name(if cfg!(windows) { "tame.exe" } else { "tame" }) };
    if tame.is_file() { Ok(tame) } else { Err(format!("tame is not installed next to {}", exe.display())) }
}

/// The command an agent runs for each tool call: this `tame`, quoted for the shell, and the daemon's socket when it is
/// not the default one.
pub fn hook_command(tame: &Path, agent: &str) -> String {
    let socket = crate::socket_path();
    let env = if cfg!(unix) && socket != crate::os::DEFAULT_SOCKET {
        let socket = std::path::absolute(&socket).unwrap_or_else(|_| socket.into());
        format!("TAME_SOCKET={} ", quote(&socket.to_string_lossy()))
    } else {
        String::new()
    };
    format!("{env}{} hook {agent}", quote(&tame.to_string_lossy()))
}

fn quote(s: &str) -> String {
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-+:@%".contains(&b)) {
        s.into()
    } else if cfg!(windows) {
        format!("\"{s}\"")
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// Puts the hook in place, replacing an older tame entry. Returns the file it wrote, or None if nothing changed.
pub fn connect(spec: &Value, marker: &str, command: &str, home: &Path) -> Result<Option<PathBuf>, String> {
    let patch = fill(&spec["merge"], command);
    edit(spec, marker, home, |doc| {
        unmerge(doc, marker);
        merge(doc, &patch);
    })
}

/// Removes every hook entry that runs tame. Returns the file it wrote, or None if there was nothing to remove.
pub fn disconnect(spec: &Value, marker: &str, home: &Path) -> Result<Option<PathBuf>, String> {
    edit(spec, marker, home, |doc| unmerge(doc, marker))
}

fn edit(spec: &Value, marker: &str, home: &Path, change: impl FnOnce(&mut Value)) -> Result<Option<PathBuf>, String> {
    let file = spec["file"].as_str().ok_or("the catalog has no setup file for this agent")?;
    if marker.is_empty() {
        return Err("the catalog has no hook marker for this agent".into());
    }
    edit_json(&crate::agents::expand(file, home), |doc| {
        change(doc);
        Ok(())
    })
    .map_err(|e| e.replace("change it by hand", "add the hook by hand"))
}

/// Rewrites a JSON file through `change`, which a missing file starts empty for. Returns the file, or None when
/// nothing changed.
fn edit_json(path: &Path, change: impl FnOnce(&mut Value) -> Result<(), String>) -> Result<Option<PathBuf>, String> {
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()); // edit through symlinks (dotfile managers)
    let original = match fs::read_to_string(&path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut doc = match original.as_deref().map(str::trim) {
        None | Some("") => json!({}),
        // Never rewrite what we cannot read back exactly: JSON with comments would lose them.
        Some(text) => serde_json::from_str::<Value>(text)
            .ok()
            .filter(Value::is_object)
            .ok_or_else(|| format!("{} is not a plain JSON object; change it by hand", path.display()))?,
    };
    let before = doc.clone();
    change(&mut doc)?;
    if doc == before {
        return Ok(None);
    }
    let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())? + "\n";
    write_backed_up(&path, original.is_some(), &text)
}

/// Rewrites an existing text file through `change`. Returns the file, or None when nothing changed.
fn edit_text(path: &Path, change: impl FnOnce(&str) -> String) -> Result<Option<PathBuf>, String> {
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let original = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let text = change(&original);
    if text == original { Ok(None) } else { write_backed_up(&path, true, &text) }
}

/// Writes `text` to `path` atomically; the first time tame changes an existing file, the original stays next to it as
/// `<file>.tame-backup`.
fn write_backed_up(path: &Path, existed: bool, text: &str) -> Result<Option<PathBuf>, String> {
    if existed {
        let backup = PathBuf::from(format!("{}.tame-backup", path.display()));
        if !backup.exists() {
            fs::copy(path, &backup).map_err(|e| format!("{}: {e}", backup.display()))?;
        }
    } else if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    crate::link::write_atomic(path, text.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Some(path.to_path_buf()))
}

// ---------------------------------------------------------------- safe settings

/// Puts the risky settings the catalog flags for this AI back to safe values: the `fix` of each check that matches
/// now, written where it matched (a replacement line, a value at the JSON pointer, or `true` to take the value out of
/// the list). Only those lines and keys change. A file tame cannot rewrite exactly (JSON with comments) is left alone,
/// and the check's own advice says what to set by hand.
fn fix_settings(spec: &Value, home: &Path) -> Result<Done, String> {
    let (mut last, mut fixed) = (None, Vec::new());
    for c in spec["checks"].as_array().into_iter().flatten().filter(|c| !c["fix"].is_null()) {
        let Some((path, pointer)) = crate::agents::matching(c, home) else { continue };
        let by_hand = |e: String| format!("{e}. {}", c["detail"].as_str().unwrap_or_default());
        let wrote = match (c["line"].as_str(), c["fix"].as_str(), pointer) {
            (Some(want), Some(line), _) => edit_text(&path, |text| replace_line(text, want, line)),
            (None, _, Some(ptr)) => edit_json(&path, |doc| set_safe(doc, &ptr, c)),
            _ => Err("the catalog's fix for this check is incomplete".into()),
        }
        .map_err(by_hand)?;
        if wrote.is_some() {
            fixed.push(c["title"].as_str().unwrap_or_default().to_lowercase());
            last = wrote;
        }
    }
    let note = match (&last, fixed.as_slice()) {
        (None, _) => "its settings were already safe".to_string(),
        (Some(file), fixed) => format!("fixed: {} ({})", fixed.join("; "), file.display()),
    };
    Ok((last, note))
}

/// Each line that reads `want` (in any case, with or without quotes) becomes `fix`, keeping its indentation.
fn replace_line(text: &str, want: &str, fix: &str) -> String {
    text.split_inclusive('\n')
        .map(|line| {
            let body = line.trim_end_matches(['\n', '\r']);
            if body.trim().replace(['"', '\''], "").eq_ignore_ascii_case(want) {
                format!("{}{fix}{}", &body[..body.len() - body.trim_start().len()], &line[body.len()..])
            } else {
                line.to_string()
            }
        })
        .collect()
}

/// The check's `fix` at `ptr`: takes the `contains` value out of the list there, or sets the safe value, creating the
/// objects above it. A value the person shaped themselves (an object or list) is left for them.
fn set_safe(doc: &mut Value, ptr: &str, c: &Value) -> Result<(), String> {
    if !c["contains"].is_null() {
        let list = doc.pointer_mut(ptr).and_then(Value::as_array_mut).ok_or_else(|| format!("{ptr} is not a list"))?;
        list.retain(|v| *v != c["contains"]);
        return Ok(());
    }
    if doc.pointer(ptr).is_some_and(|v| v.is_object() || v.is_array()) {
        return Err(format!("{ptr} holds settings of your own"));
    }
    let keys: Vec<String> = ptr.split('/').skip(1).map(|k| k.replace("~1", "/").replace("~0", "~")).collect();
    let (last, parents) = keys.split_last().ok_or("the catalog's pointer is empty")?;
    let mut at = doc;
    for k in parents {
        at = at.as_object_mut().ok_or_else(|| format!("{ptr} is inside a value that is not an object"))?.entry(k.clone()).or_insert_with(|| json!({}));
    }
    at.as_object_mut().ok_or_else(|| format!("{ptr} is inside a value that is not an object"))?.insert(last.clone(), c["fix"].clone());
    Ok(())
}

// ---------------------------------------------------------------- Ollama behind tame proxy ollama

/// The LaunchAgent that keeps `tame proxy ollama` running for this user.
pub const OLLAMA_AGENT: &str = "com.agenttame.ollama-proxy";
/// Loopback `.localhost` subdomain for Ollama when governed: Go skips `HTTP_PROXY` for `localhost` and IP
/// literals, so using `ollama.localhost` lets `Ollama.app` route through `HTTP_PROXY` (`tame proxy ollama`) while
/// `ollama serve` still binds IPv4 loopback.
pub const OLLAMA_APP_HOST: &str = "ollama.localhost";

fn stage_binary_to(src: &Path, dest: &Path) -> Result<bool, String> {
    let bytes = fs::read(src).map_err(|e| format!("{}: {e}", src.display()))?;
    if fs::read(dest).ok().as_deref() == Some(bytes.as_slice()) {
        return Ok(false);
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("tame");
    let tmp = dest.with_file_name(format!("{name}.tmp.{}", std::process::id()));
    if let Err(e) = fs::write(&tmp, &bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{}: {e}", tmp.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("{}: {e}", tmp.display()));
        }
    }
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{}: {e}", dest.display()));
    }
    Ok(true)
}

/// On macOS, launchd spawns agents running off external `/Volumes/` paths under TCC removable-volume checks,
/// which can block `tame proxy ollama` after a rebuild; stage a copy inside `~/.agenttame/bin/tame`.
fn stage_launch_agent_binary(tame: &Path, home: &Path) -> Result<(PathBuf, bool), String> {
    if cfg!(target_os = "macos") && tame.starts_with("/Volumes/") {
        let dest = home.join(".agenttame/bin/tame");
        let updated = stage_binary_to(tame, &dest)?;
        return Ok((dest, updated));
    }
    Ok((tame.to_path_buf(), false))
}

/// Connects (or disconnects) Ollama. Connecting stops Ollama, installs/restarts the LaunchAgent so `tame proxy ollama`
/// binds Ollama's port first, then launches the Ollama app with `OLLAMA_HOST=ollama.localhost:<private>` and
/// `HTTP_PROXY=http://127.0.0.1:<port>` so both API clients and the desktop app's chat window go through the proxy.
/// Disconnecting undoes both. Automatic on macOS with the Ollama app; elsewhere it says what to do by hand.
fn ollama(connect: bool, tame: &Path, spec: &Value, home: &Path) -> Result<Done, String> {
    let upstream = spec["setup"]["upstream"].as_str().unwrap_or("127.0.0.1:11435");
    let port = spec["ports"][0].as_u64().unwrap_or(11434) as u16;
    let private = upstream.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()).ok_or("the catalog's Ollama address has no port")?;
    let plist = home.join(format!("Library/LaunchAgents/{OLLAMA_AGENT}.plist"));
    if !cfg!(target_os = "macos") || !Path::new("/Applications/Ollama.app").exists() {
        return Err(format!("set it up by hand: start Ollama with OLLAMA_HOST={upstream}, then keep `tame proxy ollama` running"));
    }
    let domain = format!("gui/{}", uid());
    if !connect {
        let was = plist.exists() || proxy_answers(port);
        let _ = launchctl(&["bootout", &format!("{domain}/{OLLAMA_AGENT}")]);
        let _ = fs::remove_file(&plist);
        let _ = fs::remove_file(home.join(".agenttame/bin/tame"));
        let app_running = ollama_app_uses_proxy(private, port).is_some();
        let moved = launchctl(&["getenv", "OLLAMA_HOST"]).is_ok_and(|v| !v.trim().is_empty()) || listens(private) || app_running;
        let _ = ollama_env(upstream);
        if moved && (app_running || listens(private)) {
            stop_ollama()?;
            start_ollama(port, None)?;
        }
        return Ok(if was || moved { (Some(plist), format!("Ollama is back on 127.0.0.1:{port}, without the proxy")) } else { (None, "it was not set up".into()) });
    }
    let log = home.join("Library/Logs/tame-ollama-proxy.log");
    let socket = (crate::socket_path() != crate::os::DEFAULT_SOCKET)
        .then(|| std::path::absolute(crate::socket_path()).map_or_else(|_| crate::socket_path(), |p| p.to_string_lossy().into_owned()));
    let (agent_wg, binary_updated) = stage_launch_agent_binary(tame, home)?;
    let text = proxy_agent(&agent_wg, upstream, socket.as_deref(), &log);
    if !binary_updated
        && proxy_app_proxied(port)
        && ollama_app_uses_proxy(private, port) != Some(false)
        && fs::read_to_string(&plist).ok().as_deref() == Some(text.as_str())
    {
        return Ok((None, format!("Ollama and the Ollama app are already behind tame proxy ollama on port {port}")));
    }
    if !proxy_answers(port) && crate::agents::exposed(port) {
        return Err(format!("turn off \"Expose Ollama to the network\" in Ollama's settings first: with it on, the app listens on every \
            interface at port {port}, where nothing can stand in front of it"));
    }
    write_backed_up(&plist, plist.exists(), &text)?;
    let _ = launchctl(&["bootout", &format!("{domain}/{OLLAMA_AGENT}")]);
    if let Err(e) = stop_ollama() {
        let _ = fs::remove_file(&plist);
        return Err(e);
    }
    if let Err(e) = launchctl(&["bootstrap", &domain, &plist.to_string_lossy()]) {
        let _ = (fs::remove_file(&plist), start_ollama(port, None));
        return Err(e);
    }
    if !wait(Duration::from_secs(10), || proxy_answers(port)) {
        let _ = (launchctl(&["bootout", &format!("{domain}/{OLLAMA_AGENT}")]), fs::remove_file(&plist), start_ollama(port, None));
        return Err(format!("tame proxy ollama did not start; see {}", log.display()));
    }
    if let Err(e) = start_ollama(private, Some(port)) {
        let _ = (launchctl(&["bootout", &format!("{domain}/{OLLAMA_AGENT}")]), fs::remove_file(&plist), start_ollama(port, None));
        return Err(e);
    }
    Ok((Some(plist), format!("Ollama moved to {upstream}; tame proxy ollama now governs both API clients and the Ollama desktop app on 127.0.0.1:{port} and starts at every login")))
}

/// The LaunchAgent property list: `tame proxy ollama --manage` at login, started again if it fails, logging to `log`.
pub fn proxy_agent(tame: &Path, upstream: &str, socket: Option<&str>, log: &Path) -> String {
    let x = xml;
    let env = socket.map_or(String::new(), |s| format!("  <key>EnvironmentVariables</key>\n  <dict><key>TAME_SOCKET</key><string>{}</string></dict>\n", x(s)));
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n  <key>Label</key><string>{OLLAMA_AGENT}</string>\n  <key>ProgramArguments</key>\n  \
         <array><string>{}</string><string>proxy</string><string>ollama</string><string>--upstream</string><string>{}</string><string>--manage</string></array>\n\
         {env}  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n  \
         <key>StandardOutPath</key><string>{log}</string>\n  <key>StandardErrorPath</key><string>{log}</string>\n</dict>\n</plist>\n",
        x(&tame.to_string_lossy()),
        x(upstream),
        log = x(&log.to_string_lossy()),
    )
}

/// Keeps `launchd` `OLLAMA_HOST` and local `HTTP_PROXY` overrides unset so user shells hit `127.0.0.1:11434`
/// (`tame proxy ollama`) instead of bypassing it or inheriting stale proxy env.
pub fn ollama_env(_upstream: &str) -> Result<(), String> {
    if cfg!(target_os = "macos") {
        let _ = launchctl(&["unsetenv", "OLLAMA_HOST"]);
        for key in ["HTTP_PROXY", "http_proxy"] {
            if launchctl(&["getenv", key]).is_ok_and(|v| v.trim().starts_with("http://127.0.0.1:")) {
                let _ = launchctl(&["unsetenv", key]);
            }
        }
    }
    Ok(())
}

fn env_matches_proxy(ps_line: &str, upstream_port: u16, listen_port: u16) -> bool {
    let host_short = format!("OLLAMA_HOST={OLLAMA_APP_HOST}:{upstream_port}");
    let host_http = format!("OLLAMA_HOST=http://{OLLAMA_APP_HOST}:{upstream_port}");
    let http_proxy = format!("HTTP_PROXY=http://127.0.0.1:{listen_port}");
    let mut has_host = false;
    let mut has_proxy = false;
    for tok in ps_line.split_whitespace() {
        if tok == host_short || tok == host_http {
            has_host = true;
        } else if tok == http_proxy {
            has_proxy = true;
        }
    }
    has_host && has_proxy
}

/// Whether the running Ollama desktop app processes were started with `OLLAMA_HOST=ollama.localhost:<upstream_port>`
/// and `HTTP_PROXY=http://127.0.0.1:<listen_port>`. Returns `None` when the app is not running (or not on macOS).
pub fn ollama_app_uses_proxy(upstream_port: u16, listen_port: u16) -> Option<bool> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let out = std::process::Command::new("/usr/bin/pgrep").args(["-x", "Ollama"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let pids: Vec<&str> = std::str::from_utf8(&out.stdout).ok()?.lines().map(str::trim).filter(|s| !s.is_empty()).collect();
    if pids.is_empty() {
        return None;
    }
    let mut saw_live = false;
    for pid in pids {
        let Ok(ps) = std::process::Command::new("/bin/ps").args(["eww", "-p", pid, "-o", "command="]).output() else {
            return Some(false);
        };
        if !ps.status.success() {
            continue;
        }
        let line = String::from_utf8_lossy(&ps.stdout);
        if line.trim().is_empty() {
            continue;
        }
        saw_live = true;
        if !env_matches_proxy(&line, upstream_port, listen_port) {
            return Some(false);
        }
    }
    saw_live.then_some(true)
}

/// Quits the Ollama desktop app and its `ollama serve` child process, waiting until both are gone.
/// ponytail: SIGTERM, not Apple Events, so no automation prompt; the app's own quit if SIGTERM ever loses work.
pub fn stop_ollama() -> Result<(), String> {
    let pkill = |args: &[&str]| std::process::Command::new("/usr/bin/pkill").args(args).status();
    let (_, _) = (pkill(&["-TERM", "-x", "Ollama"]), pkill(&["-TERM", "-f", "Ollama.app/Contents/Resources/ollama serve"]));
    let gone = || {
        let app_gone = std::process::Command::new("/usr/bin/pgrep").args(["-x", "Ollama"]).output().is_ok_and(|o| !o.status.success());
        let srv_gone = std::process::Command::new("/usr/bin/pgrep").args(["-f", "Ollama.app/Contents/Resources/ollama serve"]).output().is_ok_and(|o| !o.status.success());
        app_gone && srv_gone
    };
    if !wait(Duration::from_secs(15), gone) {
        return Err("Ollama did not quit; quit it from its menu and Connect again".into());
    }
    Ok(())
}

/// Opens `/Applications/Ollama.app` (on `upstream_port`, routed through `proxy_port` via `HTTP_PROXY` when given)
/// and waits until Ollama listens on `upstream_port`.
pub fn start_ollama(upstream_port: u16, proxy_port: Option<u16>) -> Result<(), String> {
    if cfg!(target_os = "macos") {
        let _ = launchctl(&["unsetenv", "OLLAMA_HOST"]);
        if let Some(proxy) = proxy_port {
            let expected = format!("http://127.0.0.1:{proxy}");
            for key in ["HTTP_PROXY", "http_proxy"] {
                if launchctl(&["getenv", key]).is_ok_and(|v| v.trim() == expected) {
                    let _ = launchctl(&["unsetenv", key]);
                }
            }
        }
    }
    let mut cmd = std::process::Command::new("/usr/bin/open");
    cmd.args(["-g", "-a", "Ollama"]);
    if let Some(proxy) = proxy_port.filter(|&p| upstream_port != p) {
        cmd.args([
            "--env", &format!("OLLAMA_HOST={OLLAMA_APP_HOST}:{upstream_port}"),
            "--env", &format!("HTTP_PROXY=http://127.0.0.1:{proxy}"),
            "--env", &format!("http_proxy=http://127.0.0.1:{proxy}"),
            "--env", "NO_PROXY",
            "--env", "no_proxy",
        ]);
    }
    if !cmd.status().is_ok_and(|s| s.success()) {
        return Err("could not open the Ollama app again; open it yourself".into());
    }
    if wait(Duration::from_secs(40), || listens(upstream_port)) {
        Ok(())
    } else {
        Err(format!("Ollama did not come back on port {upstream_port}: if it still uses its usual port, it ignored OLLAMA_HOST"))
    }
}

/// Restarts the Ollama app onto `upstream_port` with `HTTP_PROXY=http://127.0.0.1:<proxy_port>`.
pub fn restart_ollama_for_proxy(upstream_port: u16, proxy_port: u16) -> Result<(), String> {
    stop_ollama()?;
    start_ollama(upstream_port, Some(proxy_port))
}

/// Quits the Ollama app and its server, opens the app again, and waits until something answers on `port`.
pub fn restart_ollama(port: u16) -> Result<(), String> {
    stop_ollama()?;
    start_ollama(port, (port != 11434).then_some(11434))
}

/// Queries `GET /tame/proxy` on `port` and returns its parsed JSON status when `tame proxy ollama` answers.
pub fn proxy_status(port: u16) -> Option<Value> {
    let mut conn = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_millis(300)).ok()?;
    let mut out = String::new();
    conn.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    conn.write_all(b"GET /tame/proxy HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").ok()?;
    conn.read_to_string(&mut out).ok()?;
    let (_, body) = out.split_once("\r\n\r\n")?;
    serde_json::from_str::<Value>(body).ok()
}

/// Whether `tame proxy ollama` answers on `port` (it answers GET /tame/proxy itself).
pub fn proxy_answers(port: u16) -> bool {
    proxy_status(port).is_some_and(|v| v["proxy"] == "tame")
}

/// Whether `tame proxy ollama` on `port` has observed proxied traffic from the Ollama desktop app.
pub fn proxy_app_proxied(port: u16) -> bool {
    proxy_status(port).is_some_and(|v| v["proxy"] == "tame" && v["app_proxied"] == true)
}

/// Text safe inside a property list's elements.
pub(crate) fn xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn listens(port: u16) -> bool {
    TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_millis(300)).is_ok()
}

pub(crate) fn wait(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    loop {
        if done() {
            return true;
        }
        if start.elapsed() > limit {
            return false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

pub(crate) fn launchctl(args: &[&str]) -> Result<String, String> {
    let out = std::process::Command::new("/bin/launchctl").args(args).output().map_err(|e| format!("launchctl: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!("launchctl {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

#[cfg(unix)]
pub(crate) fn uid() -> u32 {
    crate::os::euid()
}

#[cfg(not(unix))]
pub(crate) fn uid() -> u32 {
    0 // ponytail: only macOS sets Ollama up by itself
}

fn fill(v: &Value, command: &str) -> Value {
    match v {
        Value::String(s) if s == "{command}" => json!(command),
        Value::Array(items) => items.iter().map(|x| fill(x, command)).collect(),
        Value::Object(map) => Value::Object(map.iter().map(|(k, x)| (k.clone(), fill(x, command))).collect()),
        other => other.clone(),
    }
}

/// Objects merge key by key and arrays gain the patch's items; the file's own values win everywhere else.
fn merge(doc: &mut Value, patch: &Value) {
    match (doc, patch) {
        (Value::Object(d), Value::Object(p)) => {
            for (k, v) in p {
                match d.get_mut(k) {
                    Some(existing) => merge(existing, v),
                    None => {
                        d.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (Value::Array(d), Value::Array(p)) => d.extend(p.iter().cloned()),
        _ => {}
    }
}

/// Removes tame's hook entries, then the event lists and named hooks they leave empty, so a file goes back to exactly
/// what it was before tame was connected.
fn unmerge(doc: &mut Value, marker: &str) {
    let before = doc.clone();
    drop_ours(doc, marker);
    prune(doc, &before, marker);
}

/// Drops every array item that runs tame, and hook groups (`{"matcher", "hooks": [...]}`) left with no hooks.
fn drop_ours(v: &mut Value, marker: &str) {
    match v {
        Value::Array(items) => items.retain_mut(|item| {
            let ours = item.to_string().contains(marker);
            drop_ours(item, marker);
            let emptied = item.get("hooks").and_then(Value::as_array).is_some_and(Vec::is_empty);
            !(ours && (emptied || item.to_string().contains(marker)))
        }),
        Value::Object(map) => map.values_mut().for_each(|x| drop_ours(x, marker)),
        _ => {}
    }
}

/// Removes object entries that are empty now and held tame's hooks before.
fn prune(v: &mut Value, before: &Value, marker: &str) {
    if let Value::Object(map) = v {
        map.retain(|k, x| {
            prune(x, &before[k.as_str()], marker);
            let empty = x.as_array().is_some_and(Vec::is_empty) || x.as_object().is_some_and(|o| o.is_empty());
            !(empty && before[k.as_str()].to_string().contains(marker))
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> Value {
        let data = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../shared/policy/data.json")).unwrap();
        serde_json::from_str::<Value>(&data).unwrap()["agents"].clone()
    }

    #[test]
    fn connects_and_disconnects_without_touching_the_rest() {
        let home = std::env::temp_dir().join(format!("tame-setup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join(".claude")).unwrap();
        let mine = json!({"model": "opus", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "lint.sh"}]}]}});
        fs::write(home.join(".claude/settings.json"), mine.to_string()).unwrap();
        let cat = catalog();
        let (claude, marker) = (&cat["claude-code"]["setup"], cat["claude-code"]["hook_marker"].as_str().unwrap());
        let cmd = hook_command(Path::new("/opt/My Tools/tame"), "claude-code");
        assert!(cmd.ends_with("'/opt/My Tools/tame' hook claude-code") && cmd.contains(marker), "{cmd}");

        assert!(connect(claude, marker, &cmd, &home).unwrap().is_some());
        assert_eq!(connect(claude, marker, &cmd, &home).unwrap(), None); // idempotent
        let doc: Value = serde_json::from_str(&fs::read_to_string(home.join(".claude/settings.json")).unwrap()).unwrap();
        assert_eq!(doc["model"], "opus");
        assert_eq!(doc["hooks"]["PreToolUse"].as_array().unwrap().len(), 2); // theirs, then ours
        assert_eq!(doc["hooks"]["PreToolUse"][1]["hooks"][0]["command"], cmd);
        assert!(doc["hooks"]["UserPromptSubmit"][0].to_string().contains(marker));
        assert!(doc["hooks"]["Stop"][0].to_string().contains(marker)); // the answer text (see `record_chat_text`)
        assert!(home.join(".claude/settings.json.tame-backup").exists());

        // A moved tame binary: connecting again replaces the old entry instead of adding a second one.
        let moved = hook_command(Path::new("/usr/local/bin/tame"), "claude-code");
        connect(claude, marker, &moved, &home).unwrap();
        let doc: Value = serde_json::from_str(&fs::read_to_string(home.join(".claude/settings.json")).unwrap()).unwrap();
        assert_eq!(doc["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);
        assert!(!doc.to_string().contains("My Tools"));

        // Disconnect leaves exactly the user's own settings.
        assert!(disconnect(claude, marker, &home).unwrap().is_some());
        let doc: Value = serde_json::from_str(&fs::read_to_string(home.join(".claude/settings.json")).unwrap()).unwrap();
        assert_eq!(doc, mine);
        assert_eq!(disconnect(claude, marker, &home).unwrap(), None);

        // A missing file is created; named hooks (Antigravity) and flat lists (Cursor) work the same way.
        for id in ["antigravity", "cursor", "windsurf", "gemini"] {
            let (spec, marker) = (&cat[id]["setup"], cat[id]["hook_marker"].as_str().unwrap());
            let path = connect(spec, marker, &hook_command(Path::new("/usr/local/bin/tame"), id), &home).unwrap().unwrap();
            assert!(fs::read_to_string(&path).unwrap().contains(marker), "{id}");
        }
        let agy: Value = serde_json::from_str(&fs::read_to_string(home.join(".gemini/config/hooks.json")).unwrap()).unwrap();
        assert_eq!(agy["tame-governance"]["PreToolUse"][0]["matcher"], "*");
        let cursor: Value = serde_json::from_str(&fs::read_to_string(home.join(".cursor/hooks.json")).unwrap()).unwrap();
        assert_eq!(cursor["version"], 1);
        assert!(cursor["hooks"]["afterAgentResponse"][0].to_string().contains("hook cursor"));
        disconnect(&cat["antigravity"]["setup"], "hook antigravity", &home).unwrap();
        assert_eq!(fs::read_to_string(home.join(".gemini/config/hooks.json")).unwrap().trim(), "{}"); // nothing of ours left

        // JSON with comments is never rewritten.
        fs::write(home.join(".claude/settings.json"), "{ // mine\n}").unwrap();
        assert!(connect(claude, marker, &cmd, &home).unwrap_err().contains("by hand"));
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn connect_puts_risky_settings_back_to_safe_values() {
        let home = std::env::temp_dir().join(format!("tame-setup-fix-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let write = |rel: &str, text: &str| {
            let path = home.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        let read = |rel: &str| fs::read_to_string(home.join(rel)).unwrap();
        let json_at = |rel: &str| serde_json::from_str::<Value>(&read(rel)).unwrap();
        let cat = catalog();
        let still_flagged = |id: &str| cat[id]["checks"].as_array().unwrap().iter().any(|c| crate::agents::matching(c, &home).is_some());

        // OpenCode with no config at all: its default lets bash run, so Connect writes the setting.
        assert!(still_flagged("opencode"));
        let (file, note) = fix_settings(&cat["opencode"], &home).unwrap();
        assert!(file.unwrap().ends_with(".config/opencode/opencode.json") && note.starts_with("fixed: runs shell commands"), "{note}");
        assert_eq!(json_at(".config/opencode/opencode.json"), json!({"permission": {"bash": "ask"}}));
        assert!(!still_flagged("opencode"));
        assert_eq!(fix_settings(&cat["opencode"], &home).unwrap(), (None, "its settings were already safe".into()));
        // Patterns of its own stay; only the catch-all changes.
        write(".config/opencode/opencode.json", r#"{"permission": {"bash": {"*": "allow", "git *": "allow"}}, "theme": "dark"}"#);
        fix_settings(&cat["opencode"], &home).unwrap();
        assert_eq!(json_at(".config/opencode/opencode.json"), json!({"permission": {"bash": {"*": "ask", "git *": "allow"}}, "theme": "dark"}));
        assert!(home.join(".config/opencode/opencode.json.tame-backup").exists());

        // YAML lines are replaced in place, indentation and the rest of the file kept.
        write(".aider.conf.yml", "model: sonnet\nyes-always: true\n# mine\n");
        fix_settings(&cat["aider"], &home).unwrap();
        assert_eq!(read(".aider.conf.yml"), "model: sonnet\nyes-always: false\n# mine\n");
        write(".config/goose/config.yaml", "GOOSE_PROVIDER: openai\nGOOSE_MODE: \"auto\"\nextensions: {}\n");
        fix_settings(&cat["goose"], &home).unwrap();
        assert_eq!(read(".config/goose/config.yaml"), "GOOSE_PROVIDER: openai\nGOOSE_MODE: smart_approve\nextensions: {}\n");

        // A tool comes out of a list; everything else stays.
        write(".config/crush/crush.json", r#"{"permissions": {"allowed_tools": ["view", "bash", "ls"]}, "mcp": {}}"#);
        fix_settings(&cat["crush"], &home).unwrap();
        assert_eq!(json_at(".config/crush/crush.json"), json!({"permissions": {"allowed_tools": ["view", "ls"]}, "mcp": {}}));

        // A file tame cannot rewrite exactly is left alone, with the check's own advice.
        write(".qwen/settings.json", "{ // mine\n \"permissions\": {\"defaultMode\": \"yolo\"} }");
        let err = fix_settings(&cat["qwen-code"], &home).unwrap_err();
        assert!(err.contains("by hand") && err.contains("yolo"), "{err}");
        assert!(read(".qwen/settings.json").contains("// mine"));
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn ollama_login_item() {
        let plist = proxy_agent(Path::new("/Applications/W & G.app/Contents/MacOS/tame"), "127.0.0.1:11435", Some("/tmp/tamed.sock"), Path::new("/Users/a/Library/Logs/tame-ollama-proxy.log"));
        for want in ["<string>com.agenttame.ollama-proxy</string>", "<string>/Applications/W &amp; G.app/Contents/MacOS/tame</string><string>proxy</string><string>ollama</string>",
                     "<string>127.0.0.1:11435</string><string>--manage</string>", "<key>TAME_SOCKET</key><string>/tmp/tamed.sock</string>",
                     "<key>SuccessfulExit</key><false/>", "<key>RunAtLoad</key><true/>"] {
            assert!(plist.contains(want), "missing {want} in\n{plist}");
        }
        assert!(!proxy_agent(Path::new("/usr/local/bin/tame"), "127.0.0.1:11435", None, Path::new("/l")).contains("TAME_SOCKET"));
        assert!(!proxy_answers(9)); // nothing on the discard port
        assert!(!proxy_app_proxied(9));

        assert!(env_matches_proxy("/Applications/Ollama.app/Contents/MacOS/Ollama OLLAMA_HOST=ollama.localhost:11435 HTTP_PROXY=http://127.0.0.1:11434", 11435, 11434));
        assert!(env_matches_proxy("/Applications/Ollama.app/Contents/MacOS/Ollama OLLAMA_HOST=http://ollama.localhost:11435 HTTP_PROXY=http://127.0.0.1:11434", 11435, 11434));
        assert!(!env_matches_proxy("/Applications/Ollama.app/Contents/MacOS/Ollama OLLAMA_HOST=127.0.0.1:11435", 11435, 11434));
        assert!(!env_matches_proxy("/Applications/Ollama.app/Contents/MacOS/Ollama OLLAMA_HOST=ollama.localhost:11435", 11435, 11434));

        // proxy_status / proxy_answers / proxy_app_proxied parse /tame/proxy JSON.
        let srv = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for (idx, mut conn) in srv.incoming().flatten().take(3).enumerate() {
                let mut buf = [0u8; 512];
                let _ = conn.read(&mut buf);
                let body = if idx < 2 {
                    r#"{"proxy":"tame","agent":"ollama","upstream":"127.0.0.1:11435","app_proxied":false}"#
                } else {
                    r#"{"proxy":"tame","agent":"ollama","upstream":"127.0.0.1:11435","app_proxied":true}"#
                };
                let _ = write!(conn, "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
            }
        });
        assert!(proxy_answers(port));
        assert!(!proxy_app_proxied(port));
        assert!(proxy_app_proxied(port));
        handle.join().unwrap();

        // stage_binary_to copies cleanly, sets executable permissions, is idempotent, and updates on change.
        let stage_dir = std::env::temp_dir().join(format!("tame-stage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&stage_dir);
        fs::create_dir_all(&stage_dir).unwrap();
        let src = stage_dir.join("src-tame");
        let dest = stage_dir.join(".agenttame/bin/tame");
        fs::write(&src, b"bin-v1").unwrap();
        assert_eq!(stage_binary_to(&src, &dest), Ok(true));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&dest).unwrap().permissions().mode() & 0o777, 0o755);
        }
        assert_eq!(stage_binary_to(&src, &dest), Ok(false));
        fs::write(&src, b"bin-v2").unwrap();
        assert_eq!(stage_binary_to(&src, &dest), Ok(true));
        assert_eq!(fs::read(&dest).unwrap(), b"bin-v2");
        assert_eq!(stage_launch_agent_binary(Path::new("/usr/local/bin/tame"), &stage_dir), Ok((PathBuf::from("/usr/local/bin/tame"), false)));
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[test]
    fn toggles_individual_skills_and_mcp_servers_reversibly() {
        let home = std::env::temp_dir().join(format!("tame-setup-items-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join(".gemini/config/skills/weather")).unwrap();
        fs::write(home.join(".gemini/config/skills/weather/SKILL.md"), "desc").unwrap();
        fs::create_dir_all(home.join("claude/Claude Extensions/ant.blender")).unwrap();
        let mcp_file = home.join(".gemini/config/mcp_config.json");
        fs::write(&mcp_file, r#"{"mcpServers": {"github": {"command": "gh"}, "optixel": {"serverUrl": "https://x", "disabled": true}}}"#).unwrap();

        let cat = json!({
            "antigravity": {
                "mcp": [{"file": "~/.gemini/config/mcp_config.json", "key": "/mcpServers"}],
                "skills": ["~/.gemini/config/skills", "~/.gemini/antigravity/builtin/skills"]
            },
            "claude-desktop": {
                "mcp": [{"dir": "~/claude/Claude Extensions"}]
            }
        });

        // Skill toggle off -> .agenttame-disabled, then back on -> restored and empty .agenttame-disabled removed
        let off = toggle_item_in(&home, &cat, &json!({"agent": "antigravity", "kind": "skill", "name": "weather", "source": "~/.gemini/config/skills", "enabled": false})).unwrap();
        assert_eq!(off["changed"], true);
        assert!(home.join(".gemini/config/skills/.agenttame-disabled/weather/SKILL.md").exists());
        assert!(!home.join(".gemini/config/skills/weather").exists());
        let on = toggle_item_in(&home, &cat, &json!({"agent": "antigravity", "kind": "skill", "name": "weather", "source": "~/.gemini/config/skills", "enabled": true})).unwrap();
        assert_eq!(on["changed"], true);
        assert!(home.join(".gemini/config/skills/weather/SKILL.md").exists());
        assert!(!home.join(".gemini/config/skills/.agenttame-disabled").exists());

        // MCP JSON toggle off -> _tame_disabled_mcpServers, then back on -> restored and backup created
        toggle_item_in(&home, &cat, &json!({"agent": "antigravity", "kind": "mcp", "name": "github", "source": "~/.gemini/config/mcp_config.json", "enabled": false})).unwrap();
        let doc: Value = serde_json::from_str(&fs::read_to_string(&mcp_file).unwrap()).unwrap();
        assert!(doc["mcpServers"].get("github").is_none());
        assert_eq!(doc["_tame_disabled_mcpServers"]["github"]["command"], "gh");
        assert!(home.join(".gemini/config/mcp_config.json.tame-backup").exists());

        toggle_item_in(&home, &cat, &json!({"agent": "antigravity", "kind": "mcp", "name": "github", "source": "~/.gemini/config/mcp_config.json", "enabled": true})).unwrap();
        // Enabling natively disabled MCP removes `"disabled": true`
        toggle_item_in(&home, &cat, &json!({"agent": "antigravity", "kind": "mcp", "name": "optixel", "enabled": true})).unwrap();
        let doc: Value = serde_json::from_str(&fs::read_to_string(&mcp_file).unwrap()).unwrap();
        assert_eq!(doc["mcpServers"]["github"]["command"], "gh");
        assert!(doc["mcpServers"]["optixel"].get("disabled").is_none());
        assert!(doc.get("_tame_disabled_mcpServers").is_none());

        // Directory-based MCP extension toggle
        toggle_item_in(&home, &cat, &json!({"agent": "claude-desktop", "kind": "mcp", "name": "ant.blender", "enabled": false})).unwrap();
        assert!(home.join("claude/Claude Extensions/.agenttame-disabled/ant.blender").exists());
        toggle_item_in(&home, &cat, &json!({"agent": "claude-desktop", "kind": "mcp", "name": "ant.blender", "enabled": true})).unwrap();
        assert!(home.join("claude/Claude Extensions/ant.blender").exists());

        // Path traversal / invalid name refused
        assert!(toggle_item_in(&home, &cat, &json!({"agent": "antigravity", "kind": "skill", "name": "../etc", "enabled": false})).is_err());

        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn removes_mcp_items_and_resolves_verified_mcp_sources() {
        let home = std::env::temp_dir().join(format!("tame-setup-mcp-rm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join(".gemini/config")).unwrap();
        let mcp_file = home.join(".gemini/config/mcp_config.json");
        fs::write(&mcp_file, r#"{"mcpServers":{"github":{"command":"gh"},"keep":{"command":"npx"}},"_tame_disabled_mcpServers":{"paused":{"command":"node"}}}"#).unwrap();

        let cat = json!({
            "antigravity": {
                "mcp": [{"file": "~/.gemini/config/mcp_config.json", "key": "/mcpServers"}]
            }
        });

        let resolved = resolve_mcp_source_in(&home, &cat, &json!({"agent": "antigravity", "source": "~/.gemini/config/mcp_config.json"})).unwrap();
        assert_eq!(resolved, mcp_file);
        assert!(resolve_mcp_source_in(&home, &cat, &json!({"agent": "antigravity", "source": "/etc/passwd"})).is_err());

        let rm1 = remove_mcp_item_in(&home, &cat, &json!({"agent": "antigravity", "name": "github", "source": "~/.gemini/config/mcp_config.json"})).unwrap();
        assert_eq!(rm1["removed"], true);
        let rm2 = remove_mcp_item_in(&home, &cat, &json!({"agent": "antigravity", "name": "paused"})).unwrap();
        assert_eq!(rm2["removed"], true);

        let doc: Value = serde_json::from_str(&fs::read_to_string(&mcp_file).unwrap()).unwrap();
        assert!(doc["mcpServers"].get("github").is_none());
        assert_eq!(doc["mcpServers"]["keep"]["command"], "npx");
        assert!(doc.get("_tame_disabled_mcpServers").is_none());
        assert!(home.join(".gemini/config/mcp_config.json.tame-backup").exists());
        assert!(remove_mcp_item_in(&home, &cat, &json!({"agent": "antigravity", "name": "../etc"})).is_err());

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn unwraps_mcp_and_restores_disabled_items_without_requiring_tame_binary() {
        let home = std::env::temp_dir().join(format!("tame-setup-cleanup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join(".gemini/config/skills/.agenttame-disabled/muted-skill")).unwrap();
        fs::write(home.join(".gemini/config/skills/.agenttame-disabled/muted-skill/SKILL.md"), "desc\n").unwrap();
        fs::create_dir_all(home.join(".gemini/config/skills/.agenttame-disabled/collide-skill")).unwrap();
        fs::write(home.join(".gemini/config/skills/.agenttame-disabled/collide-skill/SKILL.md"), "old\n").unwrap();
        fs::create_dir_all(home.join(".gemini/config/skills/collide-skill")).unwrap();
        fs::write(home.join(".gemini/config/skills/collide-skill/SKILL.md"), "active\n").unwrap();

        let mcp_file = home.join(".gemini/config/mcp_config.json");
        fs::write(&mcp_file, serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "wrapped": {
                    "command": "/opt/bin/tame",
                    "args": ["mcp-shim", "--server", "wrapped", "--agent", "antigravity", "--", "npx", "-y", "srv"],
                    "_tame_unwrapped": {"command": "npx", "args": ["-y", "srv"]}
                }
            },
            "_tame_disabled_mcpServers": {
                "paused": {"command": "node", "args": ["srv.js"], "disabled": true}
            }
        })).unwrap()).unwrap();

        let cat = json!({
            "antigravity": {
                "mcp": [{"file": "~/.gemini/config/mcp_config.json", "key": "/mcpServers"}],
                "skills": ["~/.gemini/config/skills"]
            }
        });

        let scanned = scan_disabled_items_in(&home, &cat);
        assert_eq!(scanned.len(), 3);

        let unwrapped = wrap_mcp_in(&home, &cat, &[], false).unwrap();
        assert_eq!(unwrapped.len(), 1);
        assert_eq!(unwrapped[0]["changed"], true);

        let restored = restore_disabled_items_in(&home, &cat);
        assert!(restored.iter().any(|r| r["kind"] == "skill" && r["name"] == "muted-skill" && r["ok"] == true));
        assert!(restored.iter().any(|r| r["kind"] == "skill" && r["name"] == "collide-skill" && r["ok"] == false));
        assert!(restored.iter().any(|r| r["kind"] == "mcp" && r["name"] == "paused" && r["ok"] == true));

        assert!(home.join(".gemini/config/skills/muted-skill/SKILL.md").exists());
        assert_eq!(fs::read_to_string(home.join(".gemini/config/skills/collide-skill/SKILL.md")).unwrap(), "active\n");

        let doc: Value = serde_json::from_str(&fs::read_to_string(&mcp_file).unwrap()).unwrap();
        assert_eq!(doc["mcpServers"]["wrapped"]["command"], "npx");
        assert_eq!(doc["mcpServers"]["wrapped"]["args"], json!(["-y", "srv"]));
        assert!(doc["mcpServers"]["wrapped"].get("_tame_unwrapped").is_none());
        assert_eq!(doc["mcpServers"]["paused"]["command"], "node");
        assert!(doc["mcpServers"]["paused"].get("disabled").is_none());
        assert!(doc.get("_tame_disabled_mcpServers").is_none());

        let _ = fs::remove_dir_all(&home);
    }
}
