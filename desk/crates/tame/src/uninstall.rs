//! Complete, clean uninstallation engine for AgentTame Desk, shared across the in-app Settings UI,
//! `tame uninstall`, and the shell installer/uninstaller scripts.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

pub const PKG_ID: &str = "com.agenttame.desk";
const CLI_BINS: &[&str] = &["tame", "tamed", "tamehub", "agenttame-desk"];

#[derive(Clone, Debug)]
pub struct UninstallOptions {
    pub remove_data: bool,
    pub remove_app: bool,
    pub restore_disabled: bool,
    pub keep_hooks: bool,
    pub dry_run: bool,
    pub exit_after: bool,
}

impl Default for UninstallOptions {
    fn default() -> Self {
        Self {
            remove_data: true,
            remove_app: true,
            restore_disabled: true,
            keep_hooks: false,
            dry_run: false,
            exit_after: false,
        }
    }
}

/// Scans what AgentTame Desk artifacts, hooks, wrapped MCP configs, services, and data exist for `home`.
pub fn preview(home: &Path) -> Value {
    let is_real_home = same_path(home, &crate::setup::home());
    let catalog = if is_real_home {
        crate::setup::catalog_for_cleanup()
    } else {
        crate::setup::builtin_catalog()
    };
    preview_in(home, &catalog, is_real_home)
}

/// Performs complete or selective uninstall for `home` according to `opts`.
pub fn execute(home: &Path, opts: &UninstallOptions) -> Value {
    let is_real_home = same_path(home, &crate::setup::home());
    let catalog = if is_real_home {
        crate::setup::catalog_for_cleanup()
    } else {
        crate::setup::builtin_catalog()
    };
    execute_in(home, &catalog, opts, is_real_home)
}

fn same_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn dir_is_writable(dir: &Path) -> bool {
    if !dir.exists() {
        return false;
    }
    #[cfg(unix)]
    {
        Command::new("/bin/test")
            .arg("-w")
            .arg(dir)
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(unix))]
    {
        fs::metadata(dir).is_ok_and(|m| !m.permissions().readonly())
    }
}

fn parent_writable(path: &Path) -> bool {
    path.parent().is_some_and(dir_is_writable)
}

fn dir_stats(dir: &Path) -> (u64, u64) {
    fn walk(path: &Path, bytes: &mut u64, files: &mut u64) {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            *files += 1;
            return;
        }
        if ft.is_file() {
            *files += 1;
            *bytes = bytes.saturating_add(meta.len());
            return;
        }
        if ft.is_dir() {
            if let Ok(rd) = fs::read_dir(path) {
                for entry in rd.flatten() {
                    walk(&entry.path(), bytes, files);
                }
            }
        }
    }
    let mut bytes = 0u64;
    let mut files = 0u64;
    walk(dir, &mut bytes, &mut files);
    (bytes, files)
}

fn is_dev_build_exe(exe: &Path) -> bool {
    let s = exe.to_string_lossy();
    s.contains("/target/desktop/AgentTame Desk.app/")
        || s.contains("/target/release/")
        || s.contains("/target/debug/")
        || s.contains("\\target\\desktop\\")
        || s.contains("\\target\\release\\")
        || s.contains("\\target\\debug\\")
}

fn current_app_bundle(exe: &Path) -> Option<PathBuf> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    exe.ancestors()
        .find(|p| p.extension().is_some_and(|e| e == "app"))
        .map(Path::to_path_buf)
}

fn scan_connected_hooks(home: &Path, catalog_val: &Value) -> Vec<Value> {
    let Some(catalog) = catalog_val.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (id, spec) in catalog {
        if spec["setup"]["service"].is_string() {
            continue;
        }
        let Some(file_pat) = spec["setup"]["file"].as_str() else {
            continue;
        };
        let marker = spec["hook_marker"].as_str().unwrap_or_default();
        if marker.is_empty() {
            continue;
        }
        let path = crate::agents::expand(file_pat, home);
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if text.contains(marker) {
            out.push(json!({
                "agent": id,
                "name": spec["name"],
                "file": path,
            }));
        }
    }
    out
}

fn scan_wrapped_mcp(home: &Path, catalog_val: &Value) -> Vec<Value> {
    let Some(catalog) = catalog_val.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (id, spec) in catalog {
        for src in spec["mcp"].as_array().into_iter().flatten() {
            let key = src["key"].as_str().unwrap_or("/mcpServers");
            let files: Vec<String> = match &src["file"] {
                Value::String(s) => vec![s.clone()],
                Value::Array(a) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
                _ => Vec::new(),
            };
            for pat in files {
                for file in crate::agents::expand_glob(&pat, home) {
                    let Ok(text) = fs::read_to_string(&file) else { continue };
                    let Ok(doc) = serde_json::from_str::<Value>(&text) else { continue };
                    let count = doc
                        .pointer(key)
                        .and_then(Value::as_object)
                        .map(|m| m.values().filter(|v| v.get("_tame_unwrapped").is_some()).count())
                        .unwrap_or(0);
                    if count > 0 {
                        out.push(json!({
                            "agent": id,
                            "name": spec["name"],
                            "file": file,
                            "count": count,
                        }));
                    }
                }
            }
        }
    }
    out
}

fn standard_app_bundle_candidates(home: &Path, is_real_home: bool) -> Vec<PathBuf> {
    if !cfg!(target_os = "macos") {
        return Vec::new();
    }
    let mut out = vec![home.join("Applications/AgentTame Desk.app")];
    if is_real_home {
        out.push(PathBuf::from("/Applications/AgentTame Desk.app"));
    }
    out
}

fn cli_binary_candidates(home: &Path, is_real_home: bool) -> Vec<PathBuf> {
    let mut dirs = vec![home.join(".local/bin")];
    if is_real_home {
        dirs.push(PathBuf::from("/usr/local/bin"));
    }
    let mut out = Vec::new();
    for dir in dirs {
        for bin in CLI_BINS {
            let name = if cfg!(windows) { format!("{bin}.exe") } else { (*bin).to_string() };
            out.push(dir.join(name));
        }
    }
    out
}

fn linux_desktop_candidates(home: &Path, is_real_home: bool) -> Vec<PathBuf> {
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }
    let mut bases = vec![home.join(".local/share")];
    if is_real_home {
        bases.push(PathBuf::from("/usr/local/share"));
    }
    let mut out = Vec::new();
    for base in bases {
        out.push(base.join("applications/agenttame-desk.desktop"));
        out.push(base.join("icons/hicolor/256x256/apps/agenttame-desk.png"));
        out.push(base.join("icons/hicolor/scalable/apps/agenttame-desk.svg"));
    }
    out
}

#[cfg(unix)]
fn socket_answers(socket: &Path) -> bool {
    std::os::unix::net::UnixStream::connect(socket).is_ok()
}

#[cfg(not(unix))]
fn socket_answers(socket: &Path) -> bool {
    socket.exists()
}

fn pkg_receipt_present(is_real_home: bool) -> bool {
    if !is_real_home || !cfg!(target_os = "macos") {
        return false;
    }
    Command::new("/usr/sbin/pkgutil")
        .args(["--pkg-info", PKG_ID])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

pub fn build_sudo_command(needs_sudo: &[String], pkg_receipt: bool) -> Option<String> {
    let mut cmds = Vec::new();
    if !needs_sudo.is_empty() {
        let joined = needs_sudo
            .iter()
            .map(|p| shell_quote(p))
            .collect::<Vec<_>>()
            .join(" ");
        cmds.push(format!("sudo rm -rf {joined}"));
    }
    if pkg_receipt && cfg!(target_os = "macos") {
        cmds.push(format!("sudo pkgutil --forget {PKG_ID}"));
    }
    (!cmds.is_empty()).then(|| cmds.join(" && "))
}

pub fn preview_in(home: &Path, catalog: &Value, is_real_home: bool) -> Value {
    let connected_hooks = scan_connected_hooks(home, catalog);
    let wrapped_mcp = scan_wrapped_mcp(home, catalog);
    let disabled_items = crate::setup::scan_disabled_items_in(home, catalog);

    let ollama_plist = home.join(format!("Library/LaunchAgents/{}.plist", crate::setup::OLLAMA_AGENT));
    let ollama_log = home.join("Library/Logs/tame-ollama-proxy.log");
    let staged_tame = home.join(".agenttame/bin/tame");
    let ollama_running = is_real_home && crate::setup::proxy_answers(11434);
    let ollama_installed = ollama_plist.exists() || ollama_log.exists() || staged_tame.exists() || ollama_running;

    let service_plist = home.join(format!("Library/LaunchAgents/{}.plist", crate::service::LABEL));
    let user_sock = home.join(".agenttame/tamed.sock");
    let dev_sock = PathBuf::from("/tmp/tamed.sock");
    let service_running = is_real_home && socket_answers(&user_sock);
    let dev_daemon_running = is_real_home && socket_answers(&dev_sock);

    let data_dir = home.join(".agenttame");
    let data_exists = fs::symlink_metadata(&data_dir).is_ok();
    let (data_bytes, data_files) = if data_exists { dir_stats(&data_dir) } else { (0, 0) };

    let current_exe = std::env::current_exe().ok();
    let running_from_dev_build = current_exe.as_deref().is_some_and(is_dev_build_exe);
    let cur_bundle = current_exe.as_deref().and_then(current_app_bundle);

    let mut needs_sudo = Vec::new();
    let mut app_bundles = Vec::new();
    for path in standard_app_bundle_candidates(home, is_real_home) {
        if fs::symlink_metadata(&path).is_ok() {
            let writable = parent_writable(&path);
            if !writable {
                needs_sudo.push(path.to_string_lossy().into_owned());
            }
            let is_current = cur_bundle.as_ref().is_some_and(|c| same_path(c, &path));
            app_bundles.push(json!({
                "path": path,
                "writable": writable,
                "is_current_exe": is_current,
            }));
        }
    }

    let mut cli_binaries = Vec::new();
    for path in cli_binary_candidates(home, is_real_home) {
        if fs::symlink_metadata(&path).is_ok() {
            let writable = parent_writable(&path);
            if !writable {
                needs_sudo.push(path.to_string_lossy().into_owned());
            }
            cli_binaries.push(json!({
                "path": path,
                "writable": writable,
            }));
        }
    }

    let mut desktop_entries = Vec::new();
    for path in linux_desktop_candidates(home, is_real_home) {
        if fs::symlink_metadata(&path).is_ok() {
            let writable = parent_writable(&path);
            if !writable {
                needs_sudo.push(path.to_string_lossy().into_owned());
            }
            desktop_entries.push(json!({
                "path": path,
                "writable": writable,
            }));
        }
    }

    let pkg_receipt = pkg_receipt_present(is_real_home);
    let sudo_command = build_sudo_command(&needs_sudo, pkg_receipt);

    json!({
        "os": std::env::consts::OS,
        "home": home,
        "connected_hooks": connected_hooks,
        "wrapped_mcp": wrapped_mcp,
        "disabled_items": disabled_items,
        "ollama_proxy": {
            "installed": ollama_installed,
            "running": ollama_running,
            "plist": ollama_plist,
            "log": ollama_log,
            "staged_binary": staged_tame,
        },
        "login_service": {
            "installed": service_plist.exists(),
            "running": service_running,
            "plist": service_plist,
        },
        "running_daemon": {
            "user_socket_running": service_running,
            "dev_socket_running": dev_daemon_running,
        },
        "data_dir": {
            "path": data_dir,
            "exists": data_exists,
            "size_bytes": data_bytes,
            "file_count": data_files,
        },
        "app_bundles": app_bundles,
        "cli_binaries": cli_binaries,
        "desktop_entries": desktop_entries,
        "pkg_receipt_present": pkg_receipt,
        "running_from_dev_build": running_from_dev_build,
        "needs_sudo_paths": needs_sudo,
        "sudo_command": sudo_command,
    })
}

fn remove_path_safely(path: &Path) -> Result<bool, std::io::Error> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        fs::remove_file(path)?;
    } else {
        fs::remove_dir_all(path)?;
    }
    Ok(true)
}

fn step_json(id: &str, label: &str, status: &str, detail: impl Into<String>) -> Value {
    json!({
        "id": id,
        "label": label,
        "status": status,
        "detail": detail.into(),
    })
}

pub fn execute_in(home: &Path, catalog: &Value, opts: &UninstallOptions, is_real_home: bool) -> Value {
    let pre = preview_in(home, catalog, is_real_home);
    if opts.dry_run {
        let mut planned = Vec::new();
        if opts.keep_hooks {
            planned.push(step_json("hooks", "Disconnect AI agent hooks", "skipped", "Skipped because --keep-hooks was set"));
            planned.push(step_json("mcp_unwrap", "Unwrap stdio MCP servers", "skipped", "Skipped because --keep-hooks was set"));
            planned.push(step_json("ollama_proxy", "Disconnect Ollama proxy", "skipped", "Skipped because --keep-hooks was set"));
        } else {
            let hc = pre["connected_hooks"].as_array().map_or(0, Vec::len);
            planned.push(step_json("hooks", "Disconnect AI agent hooks", "planned", format!("{hc} connected hook file(s) to disconnect")));
            let mc = pre["wrapped_mcp"].as_array().map_or(0, Vec::len);
            planned.push(step_json("mcp_unwrap", "Unwrap stdio MCP servers", "planned", format!("{mc} wrapped MCP config file(s) to unwrap")));
            let ol = pre["ollama_proxy"]["installed"] == true;
            planned.push(step_json("ollama_proxy", "Disconnect Ollama proxy", if ol { "planned" } else { "skipped" }, if ol { "Remove Ollama proxy LaunchAgent & restore port 11434" } else { "Ollama proxy not installed" }));
        }
        let dc = pre["disabled_items"].as_array().map_or(0, Vec::len);
        planned.push(step_json(
            "restore_disabled",
            "Restore disabled skills & MCP servers",
            if !opts.restore_disabled || dc == 0 { "skipped" } else { "planned" },
            if !opts.restore_disabled { "Skipped per option".into() } else if dc == 0 { "None disabled by AgentTame".into() } else { format!("{dc} disabled item(s) to restore") },
        ));
        planned.push(step_json("service", "Stop & remove login service", "planned", pre["login_service"]["plist"].as_str().unwrap_or("")));
        planned.push(step_json("daemon", "Stop local governance daemon", if is_real_home { "planned" } else { "skipped" }, "Stop tamed and clean sockets"));
        planned.push(step_json(
            "data_dir",
            "Remove ~/.agenttame data directory",
            if opts.remove_data && pre["data_dir"]["exists"] == true { "planned" } else { "skipped" },
            if !opts.remove_data { "Kept per --keep-data".into() } else { pre["data_dir"]["path"].as_str().unwrap_or("").to_string() },
        ));
        planned.push(step_json(
            "app_and_cli",
            "Remove installed app & CLI binaries",
            if opts.remove_app { "planned" } else { "skipped" },
            if !opts.remove_app { "Kept per --keep-app".into() } else { format!("{} app bundle(s), {} CLI binary path(s)", pre["app_bundles"].as_array().map_or(0, Vec::len), pre["cli_binaries"].as_array().map_or(0, Vec::len)) },
        ));
        return json!({
            "ok": true,
            "dry_run": true,
            "preview": pre,
            "steps": planned,
        });
    }

    let mut steps = Vec::new();
    let mut removed_paths: Vec<String> = Vec::new();
    let mut needs_sudo: Vec<String> = Vec::new();
    let mut had_error = false;
    let mut exit_scheduled = false;

    // 1. Disconnect AI agent hooks
    if opts.keep_hooks {
        steps.push(step_json("hooks", "Disconnect AI agent hooks", "skipped", "Kept AI agent hooks (--keep-hooks)"));
    } else {
        let res = crate::setup::disconnect_all_hooks_in(home, catalog);
        let changed = res.iter().filter(|r| r["ok"] == true && r["changed"] == true).count();
        let errs: Vec<_> = res.iter().filter(|r| r["ok"] == false).filter_map(|r| r["error"].as_str()).collect();
        if errs.is_empty() {
            steps.push(step_json("hooks", "Disconnect AI agent hooks", "done", format!("Disconnected {changed} agent hook config(s)")));
        } else {
            had_error = true;
            steps.push(step_json("hooks", "Disconnect AI agent hooks", "warning", format!("Disconnected {changed}; errors: {}", errs.join("; "))));
        }
    }

    // 2. Unwrap stdio MCP servers
    if opts.keep_hooks {
        steps.push(step_json("mcp_unwrap", "Unwrap stdio MCP servers", "skipped", "Kept wrapped MCP servers (--keep-hooks)"));
    } else {
        match crate::setup::wrap_mcp_in(home, catalog, &[], false) {
            Ok(res) => {
                let changed = res.iter().filter(|r| r["ok"] == true && r["changed"] == true).count();
                let errs: Vec<_> = res.iter().filter(|r| r["ok"] == false).filter_map(|r| r["error"].as_str()).collect();
                if errs.is_empty() {
                    steps.push(step_json("mcp_unwrap", "Unwrap stdio MCP servers", "done", format!("Unwrapped {changed} MCP config file(s)")));
                } else {
                    had_error = true;
                    steps.push(step_json("mcp_unwrap", "Unwrap stdio MCP servers", "warning", format!("Unwrapped {changed}; errors: {}", errs.join("; "))));
                }
            }
            Err(e) => {
                had_error = true;
                steps.push(step_json("mcp_unwrap", "Unwrap stdio MCP servers", "error", e));
            }
        }
    }

    // 3. Disconnect Ollama proxy LaunchAgent & restore port 11434
    if opts.keep_hooks {
        steps.push(step_json("ollama_proxy", "Disconnect Ollama proxy", "skipped", "Kept Ollama proxy (--keep-hooks)"));
    } else {
        let ollama_plist = home.join(format!("Library/LaunchAgents/{}.plist", crate::setup::OLLAMA_AGENT));
        let ollama_log = home.join("Library/Logs/tame-ollama-proxy.log");
        let staged_tame = home.join(".agenttame/bin/tame");
        let mut note = "Ollama proxy was not installed".to_string();
        let mut status = "done";

        if is_real_home && (ollama_plist.exists() || crate::setup::proxy_answers(11434)) {
            if let Ok(results) = crate::setup::apply(home, &["ollama".into()], false) {
                if let Some(first) = results.first() {
                    if let Some(n) = first["note"].as_str().filter(|s| !s.is_empty()) {
                        note = n.to_string();
                    }
                    if first["ok"] == false
                        && let Some(err) = first["error"].as_str()
                    {
                        note = err.to_string();
                    }
                }
            }
            #[cfg(target_os = "macos")]
            {
                let domain = format!("gui/{}", crate::setup::uid());
                let _ = crate::setup::launchctl(&["bootout", &format!("{domain}/{}", crate::setup::OLLAMA_AGENT)]);
            }
        }

        for p in [&ollama_plist, &ollama_log, &staged_tame] {
            match remove_path_safely(p) {
                Ok(true) => removed_paths.push(p.to_string_lossy().into_owned()),
                Ok(false) => {}
                Err(e) => {
                    status = "warning";
                    note = format!("{}: {e}", p.display());
                }
            }
        }
        steps.push(step_json("ollama_proxy", "Disconnect Ollama proxy", status, note));
    }

    // 4. Restore disabled skills & MCP servers
    if opts.restore_disabled {
        let res = crate::setup::restore_disabled_items_in(home, catalog);
        let restored = res.iter().filter(|r| r["ok"] == true && r["restored"] == true).count();
        let errs: Vec<_> = res.iter().filter(|r| r["ok"] == false).filter_map(|r| r["error"].as_str()).collect();
        if errs.is_empty() {
            steps.push(step_json(
                "restore_disabled",
                "Restore disabled skills & MCP servers",
                "done",
                if restored == 0 {
                    "No disabled items needed restoring".into()
                } else {
                    format!("Restored {restored} disabled item(s)")
                },
            ));
        } else {
            steps.push(step_json(
                "restore_disabled",
                "Restore disabled skills & MCP servers",
                "warning",
                format!("Restored {restored}; skipped/errors: {}", errs.join("; ")),
            ));
        }
    } else {
        steps.push(step_json("restore_disabled", "Restore disabled skills & MCP servers", "skipped", "Skipped restoring disabled items (--keep-disabled)"));
    }

    // 5. Stop & remove login service LaunchAgent (`com.agenttame.tamed`)
    {
        let service_plist = home.join(format!("Library/LaunchAgents/{}.plist", crate::service::LABEL));
        let mut detail = if service_plist.exists() {
            "Removed governance login item".to_string()
        } else {
            "Login service was not installed".to_string()
        };
        let mut status = "done";
        if is_real_home && let Err(e) = crate::service::uninstall() {
            status = "warning";
            detail = e;
        }
        match remove_path_safely(&service_plist) {
            Ok(true) => removed_paths.push(service_plist.to_string_lossy().into_owned()),
            Ok(false) => {}
            Err(e) => {
                status = "error";
                had_error = true;
                detail = format!("{}: {e}", service_plist.display());
            }
        }
        steps.push(step_json("service", "Stop & remove login service", status, detail));
    }

    // 6. Stop running local daemon (`tamed`) & clean sockets
    if is_real_home {
        let user_sock = home.join(".agenttame/tamed.sock");
        let dev_sock = PathBuf::from("/tmp/tamed.sock");
        let active_sock = crate::socket_path();
        let stopped_via_rpc = if active_sock == user_sock.to_string_lossy() || active_sock == "/tmp/tamed.sock" {
            crate::request_within(r#"{"op":"daemon","action":"stop"}"#.into(), 1500).is_ok()
        } else {
            false
        };
        if stopped_via_rpc {
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(2) && (socket_answers(&user_sock) || socket_answers(&dev_sock)) {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        let mut detail = if stopped_via_rpc {
            "Stopped local tamed daemon".to_string()
        } else {
            "No active local daemon needed stopping".to_string()
        };
        if socket_answers(&dev_sock) || fs::symlink_metadata(&dev_sock).is_ok() {
            // Only unlink /tmp/tamed.sock if owned by current user or not answering.
            match remove_path_safely(&dev_sock) {
                Ok(true) => removed_paths.push(dev_sock.to_string_lossy().into_owned()),
                Ok(false) => {}
                Err(e) if e.kind() != ErrorKind::PermissionDenied => detail = format!("{}: {e}", dev_sock.display()),
                Err(_) => {}
            }
        }
        if let Ok(true) = remove_path_safely(&user_sock) {
            removed_paths.push(user_sock.to_string_lossy().into_owned());
        }
        steps.push(step_json("daemon", "Stop local governance daemon", "done", detail));
    } else {
        steps.push(step_json("daemon", "Stop local governance daemon", "skipped", "Isolated home test mode"));
    }

    // 7. Remove `~/.agenttame` data directory
    if opts.remove_data {
        let data_dir = home.join(".agenttame");
        match remove_path_safely(&data_dir) {
            Ok(true) => {
                removed_paths.push(data_dir.to_string_lossy().into_owned());
                steps.push(step_json("data_dir", "Remove ~/.agenttame data directory", "done", format!("Removed {}", data_dir.display())));
            }
            Ok(false) => steps.push(step_json("data_dir", "Remove ~/.agenttame data directory", "done", "Data directory was already absent")),
            Err(e) => {
                had_error = true;
                steps.push(step_json("data_dir", "Remove ~/.agenttame data directory", "error", format!("{}: {e}", data_dir.display())));
            }
        }
    } else {
        steps.push(step_json("data_dir", "Remove ~/.agenttame data directory", "skipped", "Preserved local settings and logs (--keep-data)"));
    }

    // 8. Remove installed app bundles, CLI binaries & Linux desktop entries
    let mut pkg_receipt = pkg_receipt_present(is_real_home);
    if opts.remove_app {
        let current_exe = std::env::current_exe().ok();
        let cur_bundle = current_exe.as_deref().and_then(current_app_bundle);
        let mut removed_bins = 0usize;
        let mut removed_apps = 0usize;

        for path in cli_binary_candidates(home, is_real_home)
            .into_iter()
            .chain(linux_desktop_candidates(home, is_real_home))
        {
            match remove_path_safely(&path) {
                Ok(true) => {
                    removed_bins += 1;
                    removed_paths.push(path.to_string_lossy().into_owned());
                }
                Ok(false) => {}
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    needs_sudo.push(path.to_string_lossy().into_owned());
                }
                Err(e) => {
                    had_error = true;
                    steps.push(step_json("app_and_cli", "Remove installed app & CLI binaries", "error", format!("{}: {e}", path.display())));
                }
            }
        }

        let mut pending_self_bundle: Option<PathBuf> = None;
        for bundle in standard_app_bundle_candidates(home, is_real_home) {
            if fs::symlink_metadata(&bundle).is_err() {
                continue;
            }
            let is_current = cur_bundle.as_ref().is_some_and(|c| same_path(c, &bundle));
            if is_current && opts.exit_after {
                if parent_writable(&bundle) {
                    pending_self_bundle = Some(bundle);
                } else {
                    needs_sudo.push(bundle.to_string_lossy().into_owned());
                }
            } else {
                match remove_path_safely(&bundle) {
                    Ok(true) => {
                        removed_apps += 1;
                        removed_paths.push(bundle.to_string_lossy().into_owned());
                    }
                    Ok(false) => {}
                    Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                        needs_sudo.push(bundle.to_string_lossy().into_owned());
                    }
                    Err(e) => {
                        had_error = true;
                        steps.push(step_json("app_and_cli", "Remove installed app & CLI binaries", "error", format!("{}: {e}", bundle.display())));
                    }
                }
            }
        }

        if cfg!(target_os = "linux") {
            let share = home.join(".local/share");
            let _ = Command::new("update-desktop-database").arg(share.join("applications")).status();
            let _ = Command::new("gtk-update-icon-cache").args(["-q", "-t", "-f"]).arg(share.join("icons/hicolor")).status();
        }

        if pkg_receipt && is_real_home && crate::setup::uid() == 0 {
            if Command::new("/usr/sbin/pkgutil").args(["--forget", PKG_ID]).status().is_ok_and(|s| s.success()) {
                pkg_receipt = false;
            }
        }

        if let Some(bundle) = pending_self_bundle {
            let will_need_sudo = !needs_sudo.is_empty() || pkg_receipt;
            if !had_error && !will_need_sudo {
                #[cfg(unix)]
                {
                    let _ = Command::new("/bin/sh")
                        .args(["-c", "sleep 1; rm -rf -- \"$1\"", "agenttame-uninstall", &bundle.to_string_lossy()])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn();
                }
                exit_scheduled = true;
                removed_apps += 1;
                removed_paths.push(format!("{} (scheduled on exit)", bundle.display()));
            } else {
                // Keep window open so user can copy sudo_command; include bundle in manual cleanup command if sudo is needed.
                if will_need_sudo {
                    needs_sudo.push(bundle.to_string_lossy().into_owned());
                }
            }
        }

        let app_status = if !needs_sudo.is_empty() { "warning" } else { "done" };
        let app_detail = if !needs_sudo.is_empty() {
            format!("Removed {removed_apps} app bundle(s) and {removed_bins} CLI/desktop file(s); {} system path(s) require administrator privileges", needs_sudo.len())
        } else {
            format!("Removed {removed_apps} installed app bundle(s) and {removed_bins} CLI/desktop file(s)")
        };
        steps.push(step_json("app_and_cli", "Remove installed app & CLI binaries", app_status, app_detail));
    } else {
        pkg_receipt = false;
        steps.push(step_json("app_and_cli", "Remove installed app & CLI binaries", "skipped", "Preserved installed app & CLI binaries (--keep-app)"));
    }

    let sudo_command = build_sudo_command(&needs_sudo, pkg_receipt);
    if opts.exit_after && !had_error && sudo_command.is_none() {
        exit_scheduled = true;
    } else if sudo_command.is_some() || had_error {
        exit_scheduled = false;
    }
    let running_from_dev_build = std::env::current_exe().ok().as_deref().is_some_and(is_dev_build_exe);

    json!({
        "ok": !had_error,
        "dry_run": false,
        "steps": steps,
        "removed_paths": removed_paths,
        "needs_sudo": needs_sudo,
        "sudo_command": sudo_command,
        "exit_scheduled": exit_scheduled,
        "running_from_dev_build": running_from_dev_build,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tame-uninstall-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_catalog() -> Value {
        json!({
            "claude-code": {
                "name": "Claude Code",
                "hook_marker": "hook claude-code",
                "setup": {
                    "file": "~/.claude/settings.json",
                    "merge": {
                        "hooks": {
                            "PreToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": "{command}"}]}]
                        }
                    }
                },
                "mcp": [{"file": "~/.claude.json", "key": "/mcpServers"}],
                "skills": ["~/.claude/skills"]
            }
        })
    }

    fn seed_install(home: &Path, catalog: &Value) {
        crate::setup::connect(&catalog["claude-code"]["setup"], "hook claude-code", "/opt/tame hook claude-code", home).unwrap();
        fs::write(home.join(".claude.json"), serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "github": {
                    "command": "/opt/tame",
                    "args": ["mcp-shim", "--server", "github", "--agent", "claude-code", "--", "gh", "mcp"],
                    "_tame_unwrapped": {"command": "gh", "args": ["mcp"]}
                }
            },
            "_tame_disabled_mcpServers": {
                "notes": {"command": "notes-mcp", "disabled": true}
            }
        })).unwrap()).unwrap();
        fs::create_dir_all(home.join(".claude/skills/.agenttame-disabled/reviewer")).unwrap();
        fs::write(home.join(".claude/skills/.agenttame-disabled/reviewer/SKILL.md"), "Review skill\n").unwrap();

        fs::create_dir_all(home.join(".agenttame/honeytokens")).unwrap();
        fs::write(home.join(".agenttame/settings.json"), "{}").unwrap();
        fs::write(home.join(".agenttame/decisions.jsonl"), "{\"ok\":true}\n").unwrap();

        fs::create_dir_all(home.join("Library/LaunchAgents")).unwrap();
        fs::write(home.join(format!("Library/LaunchAgents/{}.plist", crate::service::LABEL)), "<plist/>").unwrap();
        fs::write(home.join(format!("Library/LaunchAgents/{}.plist", crate::setup::OLLAMA_AGENT)), "<plist/>").unwrap();
        fs::create_dir_all(home.join("Library/Logs")).unwrap();
        fs::write(home.join("Library/Logs/tame-ollama-proxy.log"), "log\n").unwrap();

        fs::create_dir_all(home.join(".local/bin")).unwrap();
        for bin in CLI_BINS {
            let name = if cfg!(windows) { format!("{bin}.exe") } else { (*bin).to_string() };
            fs::write(home.join(".local/bin").join(name), "bin").unwrap();
        }
        if cfg!(target_os = "macos") {
            fs::create_dir_all(home.join("Applications/AgentTame Desk.app/Contents/MacOS")).unwrap();
            fs::write(home.join("Applications/AgentTame Desk.app/Contents/MacOS/agenttame-desk"), "app").unwrap();
        }
    }

    #[test]
    fn preview_and_dry_run_do_not_modify_temp_home() {
        let home = temp_home("dryrun");
        let cat = sample_catalog();
        seed_install(&home, &cat);

        let opts = UninstallOptions { dry_run: true, ..Default::default() };
        let res = execute_in(&home, &cat, &opts, false);
        assert_eq!(res["ok"], true);
        assert_eq!(res["dry_run"], true);
        assert_eq!(res["preview"]["connected_hooks"].as_array().unwrap().len(), 1);
        assert_eq!(res["preview"]["wrapped_mcp"].as_array().unwrap().len(), 1);
        assert_eq!(res["preview"]["disabled_items"].as_array().unwrap().len(), 2);
        assert_eq!(res["preview"]["data_dir"]["exists"], true);
        assert!(home.join(".agenttame/settings.json").exists());
        assert!(home.join(".local/bin").join(if cfg!(windows) { "tame.exe" } else { "tame" }).exists());
        assert!(fs::read_to_string(home.join(".claude/settings.json")).unwrap().contains("hook claude-code"));

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn complete_uninstall_reverts_hooks_mcps_disabled_items_and_removes_data_and_user_install() {
        let home = temp_home("complete");
        let cat = sample_catalog();
        seed_install(&home, &cat);

        let res = execute_in(&home, &cat, &UninstallOptions::default(), false);
        assert_eq!(res["ok"], true);
        assert_eq!(res["dry_run"], false);

        let hook_doc = fs::read_to_string(home.join(".claude/settings.json")).unwrap();
        assert!(!hook_doc.contains("hook claude-code"));

        let mcp_doc: Value = serde_json::from_str(&fs::read_to_string(home.join(".claude.json")).unwrap()).unwrap();
        assert_eq!(mcp_doc["mcpServers"]["github"]["command"], "gh");
        assert!(mcp_doc["mcpServers"]["github"].get("_tame_unwrapped").is_none());
        assert_eq!(mcp_doc["mcpServers"]["notes"]["command"], "notes-mcp");
        assert!(mcp_doc.get("_tame_disabled_mcpServers").is_none());

        assert!(home.join(".claude/skills/reviewer/SKILL.md").exists());
        assert!(!home.join(".claude/skills/.agenttame-disabled").exists());

        assert!(!home.join(".agenttame").exists());
        assert!(!home.join(format!("Library/LaunchAgents/{}.plist", crate::service::LABEL)).exists());
        assert!(!home.join(format!("Library/LaunchAgents/{}.plist", crate::setup::OLLAMA_AGENT)).exists());
        assert!(!home.join("Library/Logs/tame-ollama-proxy.log").exists());
        assert!(!home.join(".local/bin").join(if cfg!(windows) { "tame.exe" } else { "tame" }).exists());
        if cfg!(target_os = "macos") {
            assert!(!home.join("Applications/AgentTame Desk.app").exists());
        }

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn keep_data_and_keep_app_flags_preserve_those_targets() {
        let home = temp_home("keepflags");
        let cat = sample_catalog();
        seed_install(&home, &cat);

        let opts = UninstallOptions {
            remove_data: false,
            remove_app: false,
            restore_disabled: false,
            keep_hooks: true,
            dry_run: false,
            exit_after: false,
        };
        let res = execute_in(&home, &cat, &opts, false);
        assert_eq!(res["ok"], true);
        assert!(fs::read_to_string(home.join(".claude/settings.json")).unwrap().contains("hook claude-code"));
        assert!(home.join(".claude/skills/.agenttame-disabled/reviewer/SKILL.md").exists());
        assert!(home.join(".agenttame/settings.json").exists());
        assert!(home.join(".local/bin").join(if cfg!(windows) { "tame.exe" } else { "tame" }).exists());
        if cfg!(target_os = "macos") {
            assert!(home.join("Applications/AgentTame Desk.app").exists());
        }
        // Service plist is always removed cleanly
        assert!(!home.join(format!("Library/LaunchAgents/{}.plist", crate::service::LABEL)).exists());

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn never_targets_dev_build_or_arbitrary_paths() {
        let home = temp_home("safeguards");
        let dev_app = home.join("repo/desk/target/desktop/AgentTame Desk.app");
        fs::create_dir_all(&dev_app).unwrap();
        let outside = home.join("Documents/important.txt");
        fs::create_dir_all(outside.parent().unwrap()).unwrap();
        fs::write(&outside, "keep me").unwrap();

        assert!(is_dev_build_exe(&dev_app.join("Contents/MacOS/agenttame-desk")));
        let pre = preview_in(&home, &sample_catalog(), false);
        assert!(pre["app_bundles"].as_array().unwrap().is_empty());

        let res = execute_in(&home, &sample_catalog(), &UninstallOptions::default(), false);
        assert_eq!(res["ok"], true);
        assert!(dev_app.exists());
        assert!(outside.exists());

        let _ = fs::remove_dir_all(&home);
    }
}
