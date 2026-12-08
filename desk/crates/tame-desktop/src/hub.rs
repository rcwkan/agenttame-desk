//! AgentTame Hub desktop app: the development AgentTame Hub (what `tamehub serve` runs) and its console in a
//! native window. The first launch creates a signing key, an editable copy of the default policy and revision 1 in
//! the data folder; the console's Policy page shows the public key agents pin and the publish command.
//!
//!   agenttame-hub-app [--data DIR] [--listen 127.0.0.1:8480]
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::ExitCode;

const ICON_PNG: &[u8] = include_bytes!("../icons/hub.png");

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("agenttame-hub-app: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let listen = flag("--listen").unwrap_or_else(|| "127.0.0.1:8480".into());
    let (url, origin) = match TcpListener::bind(&listen) {
        Ok(listener) => {
            let setup = tame::hub::init(&flag("--data").map_or_else(data_dir, PathBuf::from))?;
            let server = tame::hub::Server::new(listener, setup.bundles(), setup.evidence(), Some(setup)).map_err(|e| e.to_string())?;
            let (url, origin) = (server.console_url(), server.console());
            std::thread::spawn(move || server.run());
            (url, origin)
        }
        // A AgentTame Hub already listens there (another window, or `tamehub serve`): show its console. Its one-time key
        // is that process's own, so the page says where to open it from.
        Err(e) if e.kind() == ErrorKind::AddrInUse => {
            let console = format!("http://127.0.0.1:{}/", listen.rsplit(':').next().unwrap_or("8480"));
            (console.clone(), console)
        }
        Err(e) => return Err(format!("cannot listen on {listen}: {e}")),
    };
    tame_desktop::run_with_icon("AgentTame Hub", &url, &origin, Some(ICON_PNG))
}

/// Per-user application data: ~/Library/Application Support (macOS), %APPDATA% (Windows), XDG data home (Linux).
fn data_dir() -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
    if cfg!(target_os = "macos") {
        home.join("Library/Application Support/AgentTame Hub")
    } else if cfg!(windows) {
        std::env::var_os("APPDATA").map_or(home, PathBuf::from).join("AgentTame Hub")
    } else {
        std::env::var_os("XDG_DATA_HOME").map_or_else(|| home.join(".local/share"), PathBuf::from).join("agenttame-hub")
    }
}
