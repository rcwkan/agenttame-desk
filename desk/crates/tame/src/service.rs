//! The governance daemon as this user's own service, for a desktop with no device-wide tamed: the Workstation
//! Governance app installs it from its Settings page as a login item (`~/Library/LaunchAgents/com.agenttame.tamed.plist`)
//! that runs the tamed next to the app at every login, with its socket, settings, AgentTame Hub link and decision log
//! in `~/.agenttame` (see [`crate::user_dir`]). It enforces the built-in policy until it is linked to an AgentTame Hub. An
//! organization's managed install runs tamed as root instead (design A.6), and the app shows that one.
//! ponytail: macOS only; a systemd user unit on Linux and a scheduled task on Windows when desktops there need it.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};

use crate::setup::{launchctl, uid, wait, xml};

pub const LABEL: &str = "com.agenttame.tamed";

fn plist_path() -> PathBuf {
    crate::setup::home().join(format!("Library/LaunchAgents/{LABEL}.plist"))
}

fn own_socket() -> PathBuf {
    crate::user_dir().join("tamed.sock")
}

/// The tamed this app carries, next to its own program (`tame`, `agenttame-desk`).
pub fn wgd_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.with_file_name(if cfg!(windows) { "tamed.exe" } else { "tamed" })).filter(|p| p.is_file())
}

/// Whether daemon mode is on: when on, the daemon stays running in the background and AI agent hooks
/// remain in place after the desktop app window is closed. When off (the default for the desktop app),
/// closing the app unhooks all agents so their tools are not blocked by a missing daemon.
pub fn is_daemon_mode_on() -> bool {
    // 1. Explicit environment variable
    if std::env::var("TAME_DAEMON_MODE").map_or(false, |v| v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("on")) {
        return true;
    }
    // 2. Saved preference in ui.json
    let prefs = crate::ui::read_prefs();
    if prefs.get("daemon_mode").and_then(|v| v.as_str()) == Some("on")
        || prefs.get("daemon_mode").and_then(|v| v.as_bool()) == Some(true) {
        return true;
    }
    // 3. Persistent launchd service is installed and running
    let svc = status();
    if svc.get("installed").and_then(|v| v.as_bool()) == Some(true)
        && svc.get("running").and_then(|v| v.as_bool()) == Some(true) {
        return true;
    }
    // 4. Device-wide system daemon (/var/run/tamed.sock) is in use
    if crate::socket_path() == crate::os::DEFAULT_SOCKET && Path::new(crate::os::DEFAULT_SOCKET).exists() {
        return true;
    }
    false
}

fn answers(socket: &Path) -> bool {
    #[cfg(unix)]
    return std::os::unix::net::UnixStream::connect(socket).is_ok();
    #[cfg(not(unix))]
    return socket.exists();
}

/// What the Settings page shows: whether this desktop can run its own service, whether it is installed and
/// answering, and whether it is the daemon the UI talks to (a device-wide one comes first).
pub fn status() -> Value {
    let socket = own_socket();
    json!({
        "supported": cfg!(target_os = "macos") && wgd_binary().is_some(),
        "installed": plist_path().exists(),
        "running": answers(&socket),
        "in_use": crate::socket_path() == socket.to_string_lossy(),
        "socket": socket, "dir": crate::user_dir(), "login_item": plist_path(),
        // The AgentTame Desk app (not `tame ui`): what closing it does to governance is worth saying.
        "desktop_app": std::env::current_exe().ok().is_some_and(|p| p.file_stem().is_some_and(|n| n == "agenttame-desk")),
    })
}

/// Installs and starts the service; it then starts at every login, and again if it stops.
pub fn install() -> Result<String, String> {
    let tamed = wgd_binary().filter(|_| cfg!(target_os = "macos")).ok_or(
        "start tamed as a service yourself: run it at login with --settings ~/.agenttame/settings.json and TAME_SOCKET=~/.agenttame/tamed.sock",
    )?;
    let dir = crate::user_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = plist_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    crate::link::write_atomic(&path, plist(&tamed, &dir).as_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
    let domain = format!("gui/{}", uid());
    let _ = launchctl(&["bootout", &format!("{domain}/{LABEL}")]);
    launchctl(&["bootstrap", &domain, &path.to_string_lossy()])?;
    if !wait(Duration::from_secs(10), || answers(&own_socket())) {
        return Err(format!("the governance service did not start; see {}", dir.join("tamed.log").display()));
    }
    Ok("The governance service runs now, and at every login".into())
}

/// Restarts the running service (a new tamed next to the app takes over).
pub fn restart() -> Result<String, String> {
    if !plist_path().exists() {
        return Err("your governance service is not installed".into());
    }
    launchctl(&["kickstart", "-k", &format!("gui/{}/{LABEL}", uid())])?;
    if !wait(Duration::from_secs(10), || answers(&own_socket())) {
        return Err(format!("the governance service did not start again; see {}", crate::user_dir().join("tamed.log").display()));
    }
    Ok("The governance service restarted".into())
}

/// The last `lines` lines of the service's log.
pub fn log_tail(lines: usize) -> Value {
    let path = crate::user_dir().join("tamed.log");
    let text = fs::read_to_string(&path).unwrap_or_default();
    let all: Vec<&str> = text.lines().collect();
    json!({"path": path, "log": all[all.len().saturating_sub(lines)..].join("\n")})
}

/// Stops the service and removes its login item. Its files in `~/.agenttame` stay, for the next install.
pub fn uninstall() -> Result<String, String> {
    let _ = launchctl(&["bootout", &format!("gui/{}/{LABEL}", uid())]);
    match fs::remove_file(plist_path()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{}: {e}", plist_path().display())),
        _ => Ok("The governance service stopped and no longer starts at login".into()),
    }
}

/// The login item: tamed with its files in `dir`, kept running.
pub fn plist(tamed: &Path, dir: &Path) -> String {
    let path = |name: &str| xml(&dir.join(name).to_string_lossy());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n  <key>Label</key><string>{LABEL}</string>\n  <key>ProgramArguments</key>\n  \
         <array><string>{}</string><string>--settings</string><string>{}</string><string>--config</string><string>{}</string></array>\n  \
         <key>EnvironmentVariables</key>\n  <dict><key>TAME_SOCKET</key><string>{}</string></dict>\n  \
         <key>WorkingDirectory</key><string>{}</string>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><true/>\n  \
         <key>StandardOutPath</key><string>{log}</string>\n  <key>StandardErrorPath</key><string>{log}</string>\n</dict>\n</plist>\n",
        xml(&tamed.to_string_lossy()),
        path("settings.json"),
        path("link.json"),
        path("tamed.sock"),
        xml(&dir.to_string_lossy()),
        log = path("tamed.log"),
    )
}

/// Records a startup reference entry in tamed's decision log when the AgentTame Desk desktop app launches,
/// including this device's system and daemon configuration for reference.
pub fn record_app_startup(spawned_daemon: bool, governance_off: bool, hooked: &[&str]) {
    let host = crate::os::hostname();
    let host_clean = host.trim_end_matches(".local");
    let host_label = if host_clean.is_empty() { "workstation" } else { host_clean };
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let version = env!("CARGO_PKG_VERSION");
    let socket = crate::socket_path();
    let daemon_mode = if is_daemon_mode_on() { "on" } else { "off" };
    let user = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_default();
    let call = crate::ToolCall {
        agent: "agenttame-desk".into(),
        event: "AppStartup".into(),
        cwd: std::env::current_dir().ok().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
        tool: crate::Tool {
            kind: "system".into(),
            name: format!("agenttame-desk v{version}"),
            target: format!("{host_label} ({os}/{arch}) · {socket}"),
            ..Default::default()
        },
        args: json!({
            "app": "AgentTame Desk",
            "version": version,
            "hostname": host_label,
            "os": os,
            "arch": arch,
            "user": user,
            "home": crate::setup::home(),
            "pid": std::process::id(),
            "exe": std::env::current_exe().ok(),
            "socket": socket,
            "settings_dir": crate::user_dir(),
            "daemon_spawned": spawned_daemon,
            "daemon_mode": daemon_mode,
            "governance": if governance_off { "off" } else { "on" },
            "hooked_on_launch": hooked,
        }),
        ..Default::default()
    };
    let _ = crate::ask_daemon(&call);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_item_runs_wgd_with_its_files_in_the_users_folder() {
        let p = plist(Path::new("/Applications/WG & Co.app/Contents/MacOS/tamed"), Path::new("/Users/a/.agenttame"));
        for want in ["<string>com.agenttame.tamed</string>", "<string>/Applications/WG &amp; Co.app/Contents/MacOS/tamed</string><string>--settings</string><string>/Users/a/.agenttame/settings.json</string>",
                     "<string>--config</string><string>/Users/a/.agenttame/link.json</string>", "<key>TAME_SOCKET</key><string>/Users/a/.agenttame/tamed.sock</string>",
                     "<key>KeepAlive</key><true/>", "<string>/Users/a/.agenttame/tamed.log</string>"] {
            assert!(p.contains(want), "missing {want} in\n{p}");
        }
        // Its socket fits the 104-byte limit for any ordinary home folder.
        assert!(Path::new("/Users/someone-with-a-long-name").join(".agenttame/tamed.sock").to_string_lossy().len() < 104);
    }
}
