//! AgentTame Desk desktop app: this device's governance status, its AI agents and the signed-in user's
//! recent decisions in a native window. Same page and same access rules as `tame ui`; it asks tamed as this user.
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

const ICON_PNG: &[u8] = include_bytes!("../icons/desk.png");

static CLEANED_UP: AtomicBool = AtomicBool::new(false);
/// Set when this app started the governance daemon itself (nothing answered when it opened).
static SPAWNED_TAMED: AtomicBool = AtomicBool::new(false);

/// Closing with daemon mode off stops the daemon this app started, and first disconnects the hooks this app connected,
/// which would otherwise point at a daemon that is gone (and block high-risk calls). A daemon the app found running (a
/// device-wide one, the governance service, a development one) and hooks it did not add are left as they were.
fn perform_exit_cleanup() {
    if CLEANED_UP.swap(true, Ordering::SeqCst) {
        return;
    }
    if !SPAWNED_TAMED.load(Ordering::SeqCst) || tame::service::is_daemon_mode_on() {
        eprintln!("agenttame-desk: closing app - the governance daemon and agent hooks stay as they are.");
        return;
    }
    let mine = tame::setup::CONNECTED.lock().map(|m| m.clone()).unwrap_or_default();
    if !mine.is_empty() {
        // Never an empty list: to apply() that means every agent.
        eprintln!("agenttame-desk: closing app (daemon mode is off) - disconnecting {}", mine.join(", "));
        let _ = tame::setup::apply(&tame::setup::home(), &mine, false);
    }
    let _ = tame::request_within(r#"{"op":"daemon","action":"stop"}"#.to_string(), 1000);
}

extern "C" fn atexit_cb() {
    perform_exit_cleanup();
}

unsafe extern "C" {
    fn atexit(cb: extern "C" fn()) -> std::ffi::c_int;
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    if let Some(s) = flag("--socket") {
        unsafe {
            std::env::set_var("TAME_SOCKET", s);
        }
    }
    if args.iter().any(|a| a == "--daemon-mode" || a == "--daemon") {
        unsafe {
            std::env::set_var("TAME_DAEMON_MODE", "1");
        }
    }

    // Register atexit handler so unhooking triggers on window close, Quit menu, or process exit
    unsafe {
        atexit(atexit_cb);
    }

    // Spawn local tamed if no daemon answers yet
    let mut socket = tame::socket_path();
    let daemon_running = {
        #[cfg(unix)]
        { std::os::unix::net::UnixStream::connect(&socket).is_ok() }
        #[cfg(not(unix))]
        { std::path::Path::new(&socket).exists() }
    };
    let mut spawned_wgd = None;
    if !daemon_running {
        if let Some(wgd_bin) = tame::service::wgd_binary() {
            let dir = tame::user_dir();
            // Not the device-wide socket, which needs root: this user's own, as the governance service uses. The UI and
            // the hooks connected below (which name the socket) then find it too.
            if std::env::var_os("TAME_SOCKET").is_none() {
                let _ = std::fs::create_dir_all(&dir);
                socket = dir.join("tamed.sock").to_string_lossy().into_owned();
                unsafe {
                    std::env::set_var("TAME_SOCKET", &socket); // no other thread runs yet
                }
            }
            let mut cmd = std::process::Command::new(&wgd_bin);
            cmd.env("TAME_SOCKET", &socket)
                .arg("--socket").arg(&socket)
                .arg("--settings").arg(dir.join("settings.json"))
                .arg("--config").arg(dir.join("link.json"));
            if let Ok(child) = cmd.spawn() {
                spawned_wgd = Some(child);
                SPAWNED_TAMED.store(true, Ordering::SeqCst);
                for _ in 0..30 {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    let answers = {
                        #[cfg(unix)]
                        { std::os::unix::net::UnixStream::connect(&socket).is_ok() }
                        #[cfg(not(unix))]
                        { std::path::Path::new(&socket).exists() }
                    };
                    if answers {
                        break;
                    }
                }
            }
        }
    }

    // Hook installed AI agents when opening the app, unless governance was switched off on the Overview page
    let home = tame::setup::home();
    let governance_off = tame::ui::read_prefs()["governance"] == "off";
    let mut hooked_agents = Vec::new();
    match if governance_off { Ok(vec![]) } else { tame::setup::apply(&home, &[], true) } {
        Ok(results) => {
            let hooked: Vec<_> = results.iter()
                .filter(|r| r["ok"] == true && r["changed"] == true)
                .filter_map(|r| r["name"].as_str())
                .collect();
            if !hooked.is_empty() {
                eprintln!("agenttame-desk: hooked AI agents on app launch: {}", hooked.join(", "));
            }
            hooked_agents = results.into_iter()
                .filter(|r| r["ok"] == true && r["changed"] == true)
                .filter_map(|r| r["name"].as_str().map(String::from))
                .collect();
        }
        Err(e) => {
            eprintln!("agenttame-desk: note: hook check on launch: {e}");
        }
    }
    let hooked_refs: Vec<&str> = hooked_agents.iter().map(String::as_str).collect();
    tame::service::record_app_startup(spawned_wgd.is_some(), governance_off, &hooked_refs);

    let ui = match tame::ui::Ui::bind(0) {
        Ok(ui) => ui,
        Err(e) => {
            eprintln!("agenttame-desk: {e}");
            perform_exit_cleanup();
            return ExitCode::FAILURE;
        }
    };
    let (url, origin) = (ui.url(), ui.origin());
    std::thread::spawn(move || ui.run());
    let run_res = match tame_desktop::run_with_icon("AgentTame Desk", &url, &origin, Some(ICON_PNG)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("agenttame-desk: {e}");
            ExitCode::FAILURE
        }
    };

    perform_exit_cleanup();
    if let Some(mut child) = spawned_wgd {
        if !tame::service::is_daemon_mode_on() {
            let _ = child.kill();
        }
    }

    run_res
}
