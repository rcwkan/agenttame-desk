//! The workstation UI server behind `tame ui` and the AgentTame Desk desktop app: the embedded page plus
//! `/api/status`, `/api/settings`, `/api/link`, `/api/unlink`, `/api/rescan`, `/api/request` (ask the organization to approve an MCP server or a skill), `/api/history` and `/api/daemon` (restart or stop it) relayed to tamed;
//! `/api/setup` to connect this user's agents, `/api/skills/*` to find skills in trusted sources and install or remove
//! them for this user, `/api/export` to save their decision log as a file, `/api/service` to
//! run tamed as this user's own service (a desktop without a device-wide daemon), and `/api/prefs` for the app's
//! preferences (theme and the like, kept in `~/.agenttame/ui.json`). Loopback only, and the API needs the one-time token
//! from the page URL.

use std::io::{self, BufReader};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::http;

pub const STATUS: &str = r#"{"op":"status"}"#;

const ASSETS: &[(&str, &str)] = &[
    ("/", include_str!("../ui/desk.html")),
    ("/style.css", include_str!("../ui/style.css")),
    ("/common.js", include_str!("../ui/common.js")),
    ("/desk.js", include_str!("../ui/desk.js")),
];

pub struct Ui {
    listener: TcpListener,
    port: u16,
    token: Arc<String>,
}

impl Ui {
    /// Listens on 127.0.0.1:`port` (0 picks a free port) with a fresh one-time token.
    pub fn bind(port: u16) -> Result<Ui, String> {
        let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("cannot listen on 127.0.0.1:{port}: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        // A one-time token in the URL fragment (never sent in Referer or logs) keeps other local users and web pages
        // out of this user's activity.
        let mut secret = [0u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut secret).map_err(|_| "no system randomness".to_string())?;
        Ok(Ui { listener, port, token: Arc::new(crate::link::hex(&secret)) })
    }

    /// Scheme, host and port, with the trailing slash: every page and API call starts with it.
    pub fn origin(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }

    pub fn url(&self) -> String {
        format!("{}#t={}", self.origin(), self.token)
    }

    /// Serves until the process exits.
    pub fn run(self) {
        for conn in self.listener.incoming() {
            let Ok(conn) = conn else { continue };
            let (port, token) = (self.port, Arc::clone(&self.token));
            thread::spawn(move || {
                let _ = serve(&conn, port, &token);
            });
        }
    }
}

fn serve(conn: &TcpStream, port: u16, token: &str) -> io::Result<()> {
    conn.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(conn);
    let req = http::read_request(&mut reader)?;
    if !matches!(req.method.as_str(), "GET" | "POST") || !req.host_is_loopback(port) {
        return http::json(conn, "403 Forbidden", &json!({"error": "loopback requests only"}));
    }
    if req.method == "GET"
        && let Some((name, body)) = ASSETS.iter().find(|(name, _)| *name == req.path)
    {
        return http::asset(conn, name, body);
    }
    let api = matches!((req.method.as_str(), req.path.as_str()),
        ("GET", "/api/status" | "/api/service" | "/api/prefs" | "/api/approvals" | "/api/verify" | "/api/telemetry-preview" | "/api/about" | "/api/models" | "/api/uninstall/preview")
            | ("POST", "/api/settings" | "/api/setup" | "/api/mcp-wrap" | "/api/item" | "/api/rescan" | "/api/link" | "/api/unlink" | "/api/history" | "/api/export"
                | "/api/export/open" | "/api/export/reveal"
                | "/api/service" | "/api/daemon" | "/api/prefs" | "/api/request" | "/api/approvals" | "/api/undo" | "/api/kill-switch" | "/api/eval" | "/api/diagnostics"
                | "/api/models/delete" | "/api/models/open" | "/api/models/unload" | "/api/models/prune-blobs"
                | "/api/mcp/open" | "/api/mcp/remove"
                | "/api/skills/trusted" | "/api/skills/install" | "/api/skills/remove" | "/api/skills/delete" | "/api/skills/zip" | "/api/skills/open" | "/api/skills/open-repo" | "/api/skills/check"
                | "/api/about/open" | "/api/update/check" | "/api/update/install" | "/api/uninstall"));
    if !api {
        return http::respond(conn, "404 Not Found", &[], b"");
    }
    // Read the body before any answer: closing a socket with unread data resets it, and the answer is lost.
    let Ok(body) = http::read_body(&mut reader, &req, 64 * 1024) else {
        return http::json(conn, "413 Payload Too Large", &json!({"error": "request too large"}));
    };
    // The token is a custom header, so other web pages cannot send these requests (no CORS preflight is answered).
    if !req.header("x-tame-token").is_some_and(|t| crate::hub::ct_eq(t.as_bytes(), token.as_bytes())) {
        return http::json(conn, "403 Forbidden", &json!({"error": "missing or wrong UI token: open the URL that tame ui printed"}));
    }
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    // The daemon identifies this process by kernel peer credentials: it returns only this user's decisions, and
    // accepts settings only from an administrator or the daemon's own user.
    let answer = match req.path.as_str() {
        "/api/status" => daemon(STATUS.into(), 3000),
        "/api/history" => daemon(history_request(&body), 15_000),
        "/api/export" => export(&body),
        "/api/export/open" => open_exported(&body, false),
        "/api/export/reveal" => open_exported(&body, true),
        "/api/approvals" if req.method == "GET" => daemon(r#"{"op":"approvals"}"#.into(), 3000),
        "/api/approvals" => daemon(json!({"op": "decide_approval", "id": body["id"], "decision": body["decision"]}).to_string(), 3000),
        "/api/undo" => daemon(json!({"op": "undo", "ts_ms": body["ts_ms"], "call": body["call"]}).to_string(), 3000),
        "/api/kill-switch" => daemon(json!({"op": "kill_switch", "action": body["action"], "reason": body["reason"]}).to_string(), 3000),
        "/api/eval" => daemon(r#"{"op":"eval"}"#.into(), 15_000),
        "/api/verify" => daemon(r#"{"op":"verify_log"}"#.into(), 5000),
        "/api/telemetry-preview" => daemon(r#"{"op":"telemetry_preview"}"#.into(), 5000),
        "/api/diagnostics" => export_diagnostics(),
        "/api/mcp-wrap" => {
            let only: Vec<String> = body["agent"].as_str().filter(|s| !s.is_empty()).map(|s| vec![s.to_string()]).unwrap_or_default();
            crate::setup::wrap_mcp(&crate::setup::home(), &only, body["wrap"].as_bool().unwrap_or(true))
                .map(|results| json!({"ok": true, "results": results}))
                .map_err(|e| ("500 Internal Server Error", e))
        }
        "/api/service" if req.method == "GET" => Ok(crate::service::status()),
        "/api/service" if body["action"] == "log" => Ok(crate::service::log_tail(200)),
        "/api/service" => match body["action"].as_str() {
            Some("start") => crate::service::install(),
            Some("restart") => crate::service::restart(),
            Some("stop") => crate::service::uninstall(),
            _ => Err("the action is start, restart, stop or log".into()),
        }
        .map(|note| json!({"ok": true, "note": note}))
        .map_err(|e| ("409 Conflict", e)),
        "/api/prefs" if req.method == "GET" => Ok(read_prefs()),
        "/api/prefs" => save_prefs(&body["prefs"]).map_err(|e| ("500 Internal Server Error", e)),
        "/api/settings" => daemon(json!({"op": "settings", "settings": body["settings"]}).to_string(), 3000),
        "/api/rescan" => daemon(r#"{"op":"rescan"}"#.into(), 3000),
        "/api/request" => daemon(json!({"op": "request", "kind": body["kind"], "agent": body["agent"], "name": body["name"], "reason": body["reason"]}).to_string(), 3000),
        "/api/daemon" => daemon(json!({"op": "daemon", "action": body["action"]}).to_string(), 3000),
        // tamed checks the AgentTame Hub answers before it saves the link: give it time for that round trip.
        "/api/link" => daemon(json!({"op": "link", "code": body["code"], "device_id": body["device_id"],
            "poll_seconds": body["poll_seconds"], "flush_seconds": body["flush_seconds"]}).to_string(), 12_000),
        "/api/unlink" => daemon(r#"{"op":"unlink"}"#.into(), 5000),
        "/api/item" => crate::setup::toggle_item(&crate::setup::home(), &body).map_err(|e| ("400 Bad Request", e)),
        "/api/mcp/open" => crate::setup::resolve_mcp_source(&crate::setup::home(), &body)
            .map(|path| {
                reveal(&path);
                json!({"ok": true, "path": path})
            })
            .map_err(|e| ("404 Not Found", e)),
        "/api/mcp/remove" => crate::setup::remove_mcp_item(&crate::setup::home(), &body).map_err(|e| ("400 Bad Request", e)),
        "/api/models" => {
            let extra = daemon_prompt_dirs();
            let inv = crate::models::scan_with_prompt_dirs(&crate::setup::home(), &extra);
            serde_json::to_value(inv).map_err(|e| ("500 Internal Server Error", e.to_string()))
        }
        "/api/models/delete" => {
            let id = body["id"].as_str().unwrap_or_default();
            crate::models::delete_model(&crate::setup::home(), id)
                .map(|res| {
                    let _ = daemon(r#"{"op":"rescan"}"#.into(), 3000);
                    res
                })
                .map_err(|e| ("400 Bad Request", e))
        }
        "/api/models/open" => {
            let extra = daemon_prompt_dirs();
            crate::models::resolve_reveal_path(&crate::setup::home(), body["id"].as_str(), body["runtime"].as_str(), &extra)
                .map(|path| {
                    reveal(&path);
                    json!({"ok": true, "path": path})
                })
                .map_err(|e| ("404 Not Found", e))
        }
        "/api/models/unload" => {
            let id = body["id"].as_str().unwrap_or_default();
            crate::models::unload_model(&crate::setup::home(), id)
                .map(|res| {
                    let _ = daemon(r#"{"op":"rescan"}"#.into(), 3000);
                    res
                })
                .map_err(|e| ("400 Bad Request", e))
        }
        "/api/models/prune-blobs" => crate::models::prune_orphan_blobs(&crate::setup::home())
            .map(|res| {
                let _ = daemon(r#"{"op":"rescan"}"#.into(), 3000);
                res
            })
            .map_err(|e| ("500 Internal Server Error", e)),
        "/api/skills/trusted" => Ok(trusted_index(body["refresh"] == true)),
        "/api/skills/install" | "/api/skills/remove" => source_skill(req.path == "/api/skills/install", &body),
        "/api/skills/delete" => delete_skill(&body),
        "/api/skills/open-repo" => open_skill_repo(&body),
        "/api/skills/zip" | "/api/skills/open" | "/api/skills/check" => skill_file(&req.path, &body),
        "/api/about" => Ok(crate::update::about_info()),
        "/api/about/open" => crate::update::open_allowed_link(&body),
        "/api/update/check" => crate::update::check_latest(),
        "/api/update/install" => crate::update::download_and_install(&body),
        "/api/uninstall/preview" => Ok(crate::uninstall::preview(&crate::setup::home())),
        "/api/uninstall" => run_uninstall(&body),
        // Hooks live in this user's own agent configuration, so this process (the user) writes them, not the daemon.
        _ => {
            // One agent, or (`all`) every installed agent whose hook tame writes by itself, as `tame setup` does.
            let only: Vec<String> = if body["all"] == true { vec![] } else { vec![body["agent"].as_str().unwrap_or_default().to_string()] };
            crate::setup::apply(&crate::setup::home(), &only, body["connect"].as_bool().unwrap_or(true))
                .map(|results| json!({"results": results}))
                .map_err(|e| ("503 Service Unavailable", e))
        }
    };
    match answer {
        Ok(v) => http::json(conn, "200 OK", &v),
        Err((status, e)) => http::json(conn, status, &json!({"error": e})),
    }
}

fn daemon_prompt_dirs() -> Vec<PathBuf> {
    daemon(STATUS.into(), 1000)
        .ok()
        .and_then(|s| s["prompt_check"]["dir"].as_str().map(PathBuf::from))
        .into_iter()
        .collect()
}

fn delete_skill(body: &Value) -> Result<Value, (&'static str, String)> {
    let path = body["path"].as_str().unwrap_or_default();
    let status = daemon(STATUS.into(), 3000)?;
    let agents = status["agents"].as_array().map_or(&[][..], Vec::as_slice);
    let res = delete_skill_in(&crate::setup::home(), agents, path)?;
    let _ = daemon(r#"{"op":"rescan"}"#.into(), 3000);
    Ok(res)
}

fn delete_skill_in(home: &Path, inventory: &[Value], path: &str) -> Result<Value, (&'static str, String)> {
    if !crate::agents::lists_skill(inventory, path) {
        return Err(("404 Not Found", format!("{path} is not a skill on this workstation")));
    }
    let item = inventory
        .iter()
        .filter_map(|a| a["skill_items"].as_array())
        .flatten()
        .find(|s| s["path"] == path)
        .ok_or(("404 Not Found", format!("{path} is not a skill on this workstation")))?;
    let scope = item["scope"].as_str().unwrap_or_default();
    if scope != "user" {
        return Err(("409 Conflict", format!("only user-installed skills can be deleted here (scope is {scope:?})")));
    }
    let home_canon = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let target = Path::new(path);
    let meta = std::fs::symlink_metadata(target).map_err(|e| ("404 Not Found", format!("{path}: {e}")))?;
    if meta.file_type().is_symlink() {
        return Err(("409 Conflict", "refusing to delete a symbolic link skill".into()));
    }
    let canon = std::fs::canonicalize(target).map_err(|e| ("404 Not Found", format!("{path}: {e}")))?;
    if !canon.starts_with(&home_canon) || canon == home_canon {
        return Err(("403 Forbidden", "refusing to delete outside user home".into()));
    }
    if meta.is_dir() {
        std::fs::remove_dir_all(&canon).map_err(|e| ("500 Internal Server Error", format!("cannot delete skill: {e}")))?;
    } else {
        std::fs::remove_file(&canon).map_err(|e| ("500 Internal Server Error", format!("cannot delete skill: {e}")))?;
    }
    Ok(json!({"ok": true, "deleted": item["name"], "path": path}))
}

fn open_skill_repo(body: &Value) -> Result<Value, (&'static str, String)> {
    let path = body["path"].as_str().unwrap_or_default();
    let requested = body["url"].as_str().unwrap_or_default();
    let status = daemon(STATUS.into(), 3000)?;
    let agents = status["agents"].as_array().map_or(&[][..], Vec::as_slice);
    let url = resolve_skill_repo_url(agents, path, requested)?;
    open_external(&url);
    Ok(json!({"ok": true, "url": url}))
}

fn is_safe_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty()
        || url.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '`' | '$' | '<' | '>'))
    {
        return false;
    }
    let host = rest.split('/').next().unwrap_or_default();
    !host.is_empty() && !host.contains('@') && host.contains('.')
}

fn extract_https_urls(text: &str) -> Vec<String> {
    text.match_indices("https://")
        .filter_map(|(i, _)| {
            let token = text[i..]
                .split(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | '>' | '"' | '\'' | '`'))
                .next()
                .unwrap_or_default()
                .trim_end_matches(['.', ';', ':']);
            is_safe_https_url(token).then(|| token.to_string())
        })
        .collect()
}

fn parse_uninstall_request(body: &Value) -> Result<crate::uninstall::UninstallOptions, (&'static str, String)> {
    if body["confirm"].as_str() != Some("UNINSTALL") {
        return Err(("400 Bad Request", "type UNINSTALL to confirm complete uninstall".into()));
    }
    let remove_app = body["remove_app"].as_bool().unwrap_or(true);
    Ok(crate::uninstall::UninstallOptions {
        remove_data: body["remove_data"].as_bool().unwrap_or(true),
        remove_app,
        restore_disabled: body["restore_disabled"].as_bool().unwrap_or(true),
        keep_hooks: body["keep_hooks"].as_bool().unwrap_or(false),
        dry_run: false,
        exit_after: remove_app && body["exit_app"].as_bool().unwrap_or(false),
    })
}

fn run_uninstall(body: &Value) -> Result<Value, (&'static str, String)> {
    let opts = parse_uninstall_request(body)?;
    let res = crate::uninstall::execute(&crate::setup::home(), &opts);
    if res["exit_scheduled"] == true {
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(400));
            std::process::exit(0);
        });
    }
    Ok(res)
}

fn resolve_skill_repo_url(inventory: &[Value], path: &str, requested_url: &str) -> Result<String, (&'static str, String)> {
    let requested = requested_url.trim();
    if !is_safe_https_url(requested) {
        return Err(("400 Bad Request", "only safe https:// repository URLs may be opened".into()));
    }
    if !crate::agents::lists_skill(inventory, path) {
        return Err(("404 Not Found", format!("{path} is not a skill on this workstation")));
    }
    let item = inventory
        .iter()
        .filter_map(|a| a["skill_items"].as_array())
        .flatten()
        .find(|s| s["path"] == path)
        .ok_or(("404 Not Found", format!("{path} is not a skill on this workstation")))?;

    let mut allowed: Vec<String> = Vec::new();
    for row in item["about"].as_array().into_iter().flatten() {
        let label = row["label"].as_str().unwrap_or_default();
        if matches!(label, "Repository" | "Git" | "Website" | "Mentions" | "Based on")
            && let Some(val) = row["value"].as_str()
        {
            allowed.extend(extract_https_urls(val));
        }
    }
    if let Some(repo) = item["origin"]["repo"].as_str()
        && !repo.is_empty()
        && repo.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
        && repo.matches('/').count() == 1
        && !repo.contains("..")
    {
        let base = format!("https://github.com/{repo}");
        if is_safe_https_url(&base) {
            allowed.push(base.clone());
        }
        if let (Some(commit), Some(rel)) = (item["origin"]["commit"].as_str(), item["origin"]["path"].as_str())
            && commit.len() == 40
            && commit.bytes().all(|b| b.is_ascii_hexdigit())
            && !rel.is_empty()
            && !rel.contains("..")
            && rel.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
        {
            let tree = format!("{base}/tree/{commit}/{rel}");
            if is_safe_https_url(&tree) {
                allowed.push(tree);
            }
        }
    }

    if allowed.iter().any(|u| u == requested) {
        Ok(requested.to_string())
    } else {
        Err(("403 Forbidden", format!("URL is not listed in {path}'s provenance")))
    }
}

/// Bitdefender's free checker: it takes a skill's repository link, or its files as a .zip.
pub const SKILL_CHECKER: &str = "https://www.bitdefender.com/en-us/consumer/ai-skills-checker";

/// One skill this user's inventory lists (`path`): saved to Downloads as a .zip, or shown in the file manager; or
/// (`check`) the online checker opened in the browser, since the desktop window opens no other site.
fn skill_file(what: &str, body: &Value) -> Result<Value, (&'static str, String)> {
    if what == "/api/skills/check" {
        open_external(SKILL_CHECKER);
        return Ok(json!({"ok": true, "url": SKILL_CHECKER}));
    }
    let path = body["path"].as_str().unwrap_or_default();
    let status = daemon(STATUS.into(), 3000)?;
    if !crate::agents::lists_skill(status["agents"].as_array().map_or(&[][..], Vec::as_slice), path) {
        return Err(("404 Not Found", format!("{path} is not a skill on this workstation")));
    }
    if what == "/api/skills/open" {
        reveal(std::path::Path::new(path));
        return Ok(json!({"ok": true}));
    }
    let imported = crate::skills::import(path, Some("collected")).map_err(|e| ("409 Conflict", e))?;
    let name = path.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next().unwrap_or_default();
    let folder: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect();
    let folder = if folder.trim_matches(['.', '_']).is_empty() { "skill".to_string() } else { folder };
    let zip = crate::skills::zip(&imported.package, &folder).map_err(|e| ("500 Internal Server Error", e))?;
    let saved = crate::history::save_export_bytes(&format!("skill-{folder}"), "zip", &zip).map_err(|e| ("500 Internal Server Error", e))?;
    Ok(json!({"path": saved, "files": imported.files, "size": imported.size}))
}

/// Opens a web address in the default browser.
pub fn open_external(url: &str) {
    #[cfg(target_os = "macos")]
    let opened = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let opened = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(windows)]
    let opened = std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    let opened: io::Result<std::process::Child> = Err(io::Error::other("no browser launcher"));
    if opened.is_err() {
        eprintln!("tame: open {url} in your browser");
    }
}

/// Shows `path` in the file manager without running it: `open` alone would launch a folder named like an app, and a
/// skill's folder name is whatever its author chose (no shell is involved, so it cannot inject a command either).
pub(crate) fn reveal(path: &std::path::Path) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg("-R").arg(path).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer.exe").arg(format!("/select,{}", path.display())).spawn();
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    let _ = path;
}

/// Opens `path` with the OS default application without invoking a shell.
fn open_file(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let res = std::process::Command::new("open").arg(path).spawn();
    #[cfg(target_os = "linux")]
    let res = std::process::Command::new("xdg-open").arg(path).spawn();
    #[cfg(windows)]
    let res = std::process::Command::new("cmd").args(["/C", "start", ""]).arg(path).spawn();
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    let res: io::Result<std::process::Child> = Err(io::Error::other("unsupported OS"));
    res.map(|_| ()).map_err(|e| format!("could not open {}: {e}", path.display()))
}

const MAX_EXPORTED_FILES: usize = 64;
static EXPORTED_FILES: OnceLock<Mutex<Vec<PathBuf>>> = OnceLock::new();

fn exported_registry() -> &'static Mutex<Vec<PathBuf>> {
    EXPORTED_FILES.get_or_init(|| Mutex::new(Vec::new()))
}

fn record_exported(path: &Path) {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut list = exported_registry().lock().unwrap_or_else(|e| e.into_inner());
    list.retain(|p| p != &canonical);
    if list.len() >= MAX_EXPORTED_FILES {
        let drop_n = list.len() - MAX_EXPORTED_FILES + 1;
        list.drain(0..drop_n);
    }
    list.push(canonical);
}

fn find_exported(raw: &str) -> Option<PathBuf> {
    if raw.is_empty() {
        return None;
    }
    let candidate = std::fs::canonicalize(raw).unwrap_or_else(|_| PathBuf::from(raw));
    let list = exported_registry().lock().unwrap_or_else(|e| e.into_inner());
    list.iter().find(|p| **p == candidate && p.is_file()).cloned()
}

fn open_exported(body: &Value, reveal_only: bool) -> Result<Value, (&'static str, String)> {
    let raw = body["path"].as_str().unwrap_or_default();
    let Some(path) = find_exported(raw) else {
        return Err(("404 Not Found", "exported file not found".into()));
    };
    if reveal_only {
        reveal(&path);
    } else {
        open_file(&path).map_err(|e| ("500 Internal Server Error", e))?;
    }
    Ok(json!({"ok": true, "path": path}))
}

/// The decision log since `days` days ago, a fraction of a day for hours (0 or none: all it keeps).
fn history_request(body: &Value) -> String {
    let span_ms = (body["days"].as_f64().unwrap_or(0.0).max(0.0) * 86_400_000.0) as u64;
    let since = if span_ms == 0 { 0 } else { crate::link::now_ms().saturating_sub(span_ms) };
    json!({"op": "history", "since_ms": since}).to_string()
}

/// Saves this user's decisions (`days`, as for history) to Downloads as CSV, HTML (`format: html`), or JSON (`format: json`).
fn export(body: &Value) -> Result<Value, (&'static str, String)> {
    let history = daemon(history_request(body), 15_000)?;
    if let Some(err) = history["error"].as_str() {
        return Err(("502 Bad Gateway", err.to_string()));
    }
    let records = history["records"].as_array().cloned().unwrap_or_default();
    let format = match body["format"].as_str() {
        Some("html") => "html",
        Some("json") => "json",
        _ => "csv",
    };
    let text = if format == "json" {
        serde_json::to_string_pretty(&records).unwrap_or_default() + "\n"
    } else if format == "html" {
        let ver_v = daemon(r#"{"op":"verify_log"}"#.into(), 5000).unwrap_or_default();
        let rep = serde_json::from_value::<crate::receipts::VerificationReport>(ver_v["report"].clone()).unwrap_or(
            crate::receipts::VerificationReport {
                valid: false,
                total_lines: records.len(),
                chained_records: 0,
                unchained_records: records.len(),
                verified_signatures: 0,
                last_seq: 0,
                last_hash: crate::receipts::GENESIS_HASH.into(),
                first_error: Some("verification unavailable".into()),
            },
        );
        crate::receipts::render_static_html_report(&records, &rep, "AgentTame Desk Evidence Report")
    } else {
        crate::history::csv(&records.iter().map(|r| (String::new(), r)).collect::<Vec<_>>())
    };
    let path = crate::history::save_export("tame-decisions", format, &text).map_err(|e| ("500 Internal Server Error", e))?;
    record_exported(&path);
    let filename = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
    Ok(json!({
        "path": path,
        "filename": filename,
        "format": format,
        "count": records.len(),
        "bytes": text.len(),
    }))
}

fn export_diagnostics() -> Result<Value, (&'static str, String)> {
    let v = daemon(r#"{"op":"diagnostics"}"#.into(), 10_000)?;
    if let Some(err) = v["error"].as_str() {
        return Err(("502 Bad Gateway", err.to_string()));
    }
    let pretty = serde_json::to_string_pretty(&v).unwrap_or_default() + "\n";
    let path = crate::history::save_export("tame-diagnostics", "json", &pretty).map_err(|e| ("500 Internal Server Error", e))?;
    record_exported(&path);
    let filename = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
    let decisions = v["recent_decisions"].as_array().map_or(0, Vec::len);
    let agents = v["agents"].as_array().map_or(0, Vec::len);
    Ok(json!({
        "path": path,
        "filename": filename,
        "bytes": pretty.len(),
        "decisions": decisions,
        "agents": agents,
        "diagnostics": v,
    }))
}

/// The preferences both UIs keep, with only known keys and allowed values: `theme` (system, light, dark), `refresh`
/// (seconds between updates, 0 to pause), `times` (relative, absolute), `density` (comfortable, compact), `rows`
/// (table rows shown), `start` (the view to open on), `settings_view` (list, card, grid), `daemon_mode` (off, on),
/// `governance` (on, off: off keeps the desktop app from connecting agent hooks when it starts), and `initialized`
/// (on, off: whether initial Desk setup prompt was completed or skipped).
pub fn clean_prefs(v: &Value) -> Value {
    let word = |k: &str, allowed: &[&str]| v[k].as_str().filter(|s| allowed.contains(s)).map(|s| (k.to_string(), json!(s)));
    let number = |k: &str, allowed: &[u64]| v[k].as_u64().filter(|n| allowed.contains(n)).map(|n| (k.to_string(), json!(n)));
    let boolean = |k: &str| v[k].as_bool().map(|b| (k.to_string(), json!(if b { "on" } else { "off" })));
    let start = v["start"].as_str().filter(|s| s.len() <= 20 && crate::settings::plain_id(s)).map(|s| ("start".to_string(), json!(s)));
    let daemon_mode = word("daemon_mode", &["off", "on"]).or_else(|| boolean("daemon_mode"));
    let initialized = word("initialized", &["off", "on"]).or_else(|| boolean("initialized"));
    Value::Object(
        [word("theme", &["system", "light", "dark"]), number("refresh", &[0, 2, 5, 15, 60]), word("times", &["relative", "absolute"]),
            word("density", &["comfortable", "compact"]), number("rows", &[50, 200, 1000]), start,
            word("settings_view", &["list", "card", "grid"]), daemon_mode, word("governance", &["on", "off"]), initialized]
            .into_iter()
            .flatten()
            .collect(),
    )
}

fn prefs_path() -> std::path::PathBuf {
    crate::user_dir().join("ui.json")
}

pub fn read_prefs() -> Value {
    std::fs::read_to_string(prefs_path()).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()).map_or_else(|| json!({}), |v| clean_prefs(&v))
}

fn save_prefs(prefs: &Value) -> Result<Value, String> {
    let (path, clean) = (prefs_path(), clean_prefs(prefs));
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    crate::link::write_atomic(&path, format!("{clean}\n").as_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(json!({"ok": true, "prefs": clean}))
}

/// The trusted sources' skills (see `skills::trusted_index`): read again after an hour, or on `refresh`; together they
/// are a download of some 36 MB. When a source could not be read, all are read again after 5 minutes.
fn trusted_index(refresh: bool) -> Value {
    static CACHE: Mutex<Option<(Instant, Duration, Value)>> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, _, index)) = cache.as_ref().filter(|(at, keep, _)| !refresh && at.elapsed() < *keep) {
        return json!({"fetched_ms": crate::link::now_ms() - at.elapsed().as_millis() as u64, "sources": index["sources"]});
    }
    let index = crate::skills::trusted_index(&crate::skills::download_for_index);
    let complete = index["sources"].as_array().is_some_and(|s| s.iter().all(|s| s.get("error").is_none()));
    *cache = Some((Instant::now(), Duration::from_secs(if complete { 3600 } else { 300 }), index.clone()));
    json!({"fetched_ms": crate::link::now_ms(), "sources": index["sources"]})
}

/// Installs a skill from a trusted source for one AI (`{agent, source, commit, path}`, `path` its folder there), or
/// removes one installed so (`{agent, name}`), for this user: like `/api/item`, this process writes the user's own files. A skill policy blocks
/// for the AI is not installed, and on a device linked to an AgentTame Hub only one the organization approves or monitors.
fn source_skill(install: bool, body: &Value) -> Result<Value, (&'static str, String)> {
    let status = daemon(STATUS.into(), 3000)?;
    let bad = |e: String| ("400 Bad Request", e);
    let agent = body["agent"].as_str().unwrap_or_default();
    let name = body["path"].as_str().and_then(|p| p.rsplit('/').next()).or(body["name"].as_str()).unwrap_or_default();
    let spec = status["catalog"].get(agent).ok_or_else(|| bad(format!("{agent:?} is not in the AI catalog")))?;
    let home = crate::setup::home();
    let done = if install {
        may_install(crate::agents::skill_status(agent, name, spec, &status["skills_registry"]), !status["link"].is_null())
            .map_err(|e| ("409 Conflict", format!("{name}: {e}")))?;
        let (source, commit) = (body["source"].as_str().unwrap_or_default(), body["commit"].as_str().unwrap_or_default());
        let (skill, origin) = crate::skills::from_source(source, commit, body["path"].as_str().unwrap_or_default(), &mut crate::skills::download).map_err(bad)?;
        let path = crate::skills::install_from_source(&home, spec, &skill, &origin).map_err(bad)?;
        json!({"ok": true, "installed": true, "path": path, "name": skill.name, "files": skill.files, "sha256": skill.sha256})
    } else {
        json!({"ok": true, "removed": crate::skills::remove_from_source(&home, spec, name).map_err(bad)?, "name": name})
    };
    let _ = daemon(r#"{"op":"rescan"}"#.into(), 3000);
    Ok(done)
}

/// Whether a skill with this policy status may be installed here: never a blocked one, and on a device linked to a
/// AgentTame Hub only one its organization approves or monitors.
fn may_install(policy: &str, linked: bool) -> Result<(), String> {
    match policy {
        "blocked" => Err("blocked by policy for this AI".into()),
        "approved" | "monitored" => Ok(()),
        _ if linked => Err("your organization has not approved this skill: request it, and install it once approved".into()),
        _ => Ok(()),
    }
}

fn daemon(request: String, deadline_ms: u64) -> Result<Value, (&'static str, String)> {
    let line = crate::request_within(request, deadline_ms).map_err(|e| ("503 Service Unavailable", format!("governance daemon not reachable: {e}")))?;
    serde_json::from_str(&line).map_err(|_| ("502 Bad Gateway", "unexpected answer from the governance daemon".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_skill_is_installed_only_where_policy_lets_it() {
        assert!(may_install("blocked", false).unwrap_err().contains("blocked"));
        assert!(may_install("blocked", true).is_err());
        assert!(may_install("unreviewed", false).is_ok()); // a device that manages itself decides for itself
        assert!(may_install("unreviewed", true).unwrap_err().contains("request it"));
        assert!(["approved", "monitored"].iter().all(|p| may_install(p, true).is_ok()));
    }

    #[test]
    fn governance_pref_survives_cleaning() {
        let clean = clean_prefs(&json!({"governance": "off", "daemon_mode": true}));
        assert_eq!((clean["governance"].as_str(), clean["daemon_mode"].as_str()), (Some("off"), Some("on")));
        assert!(clean_prefs(&json!({"governance": "maybe"})).get("governance").is_none());
    }

    #[test]
    fn history_range_takes_hours_as_a_fraction_of_a_day() {
        let since = |days: Value| {
            let (before, req) = (crate::link::now_ms(), history_request(&json!({"days": days})));
            (before, serde_json::from_str::<Value>(&req).unwrap()["since_ms"].as_u64().unwrap())
        };
        let (before, three_hours) = since(json!(0.125));
        assert!(three_hours >= before - 3 * 3_600_000 && three_hours <= crate::link::now_ms() - 3 * 3_600_000);
        assert!(since(json!(7)).1 >= before - 7 * 86_400_000);
        // Nothing, zero, a negative or a word all mean everything the log keeps.
        for all in [json!(0), json!(-1), json!("x"), Value::Null] {
            assert_eq!(since(all).1, 0);
        }
    }

    #[test]
    fn settings_view_pref_survives_cleaning() {
        for view in ["list", "card", "grid"] {
            assert_eq!(clean_prefs(&json!({"settings_view": view}))["settings_view"].as_str(), Some(view));
        }
        assert!(clean_prefs(&json!({"settings_view": "masonry"})).get("settings_view").is_none());
    }

    #[test]
    fn initialized_pref_survives_cleaning() {
        assert_eq!(clean_prefs(&json!({"initialized": "on"}))["initialized"].as_str(), Some("on"));
        assert_eq!(clean_prefs(&json!({"initialized": "off"}))["initialized"].as_str(), Some("off"));
        assert_eq!(clean_prefs(&json!({"initialized": true}))["initialized"].as_str(), Some("on"));
        assert_eq!(clean_prefs(&json!({"initialized": false}))["initialized"].as_str(), Some("off"));
        assert!(clean_prefs(&json!({"initialized": "maybe"})).get("initialized").is_none());
    }

    #[test]
    fn exported_registry_only_allows_recorded_existing_files_and_caps_size() {
        let dir = std::env::temp_dir().join(format!("tame-ui-exports-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        assert!(find_exported("/etc/passwd").is_none());

        let mut created = Vec::new();
        for i in 0..(MAX_EXPORTED_FILES + 5) {
            let p = dir.join(format!("export-{i}.json"));
            std::fs::write(&p, b"{}").unwrap();
            record_exported(&p);
            created.push(p);
        }

        assert!(find_exported(&created[0].to_string_lossy()).is_none(), "oldest export should be evicted");
        let newest = created.last().unwrap();
        assert!(find_exported(&newest.to_string_lossy()).is_some(), "newest export should be findable");

        let _ = std::fs::remove_dir_all(&dir);
        assert!(find_exported(&newest.to_string_lossy()).is_none(), "deleted file should not match");
    }

    #[test]
    fn delete_skill_only_deletes_listed_user_skills_inside_home() {
        let home = std::env::temp_dir().join(format!("tame-ui-skill-del-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let user_skill = home.join(".claude/skills/my-skill");
        let plugin_skill = home.join(".gemini/config/plugins/p/skills/plug");
        std::fs::create_dir_all(&user_skill).unwrap();
        std::fs::write(user_skill.join("SKILL.md"), "hi").unwrap();
        std::fs::create_dir_all(&plugin_skill).unwrap();
        std::fs::write(plugin_skill.join("SKILL.md"), "hi").unwrap();

        let inv = vec![json!({
            "agent": "claude-code",
            "skill_items": [
                {"name": "my-skill", "path": user_skill.display().to_string(), "scope": "user"},
                {"name": "plug", "path": plugin_skill.display().to_string(), "scope": "plugin:p"},
                {"name": "core", "path": "/tmp/builtin-core", "scope": "builtin"}
            ]
        })];

        assert!(delete_skill_in(&home, &inv, "/etc/passwd").is_err());
        assert!(delete_skill_in(&home, &inv, &plugin_skill.display().to_string()).is_err());
        assert!(delete_skill_in(&home, &inv, "/tmp/builtin-core").is_err());

        let res = delete_skill_in(&home, &inv, &user_skill.display().to_string()).unwrap();
        assert_eq!(res["ok"], true);
        assert!(!user_skill.exists());
        assert!(plugin_skill.exists());

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn resolve_skill_repo_url_allows_only_listed_safe_https_urls() {
        let inv = vec![
            json!({
                "agent": "antigravity",
                "skill_items": [{
                    "name": "a11y-debugging",
                    "path": "/Users/test/.gemini/config/plugins/chrome-devtools-plugin/skills/a11y-debugging",
                    "about": [
                        {"label": "Repository", "value": "https://github.com/ChromeDevTools/chrome-devtools-mcp", "from": "plugin.json"},
                        {"label": "Git", "value": "https://github.com/example/repo.git at deadbeef", "from": "git checkout"}
                    ],
                    "origin": {"repo": "ChromeDevTools/chrome-devtools-mcp", "commit": "0123456789abcdef0123456789abcdef01234567", "path": "skills/a11y"}
                }]
            }),
            json!({
                "agent": "claude-code",
                "skill_items": [{
                    "name": "other",
                    "path": "/Users/test/.claude/skills/other",
                    "about": [
                        {"label": "Repository", "value": "https://github.com/other/repo", "from": "SKILL.md"}
                    ]
                }]
            }),
        ];
        let skill_path = "/Users/test/.gemini/config/plugins/chrome-devtools-plugin/skills/a11y-debugging";
        assert_eq!(
            resolve_skill_repo_url(&inv, skill_path, "https://github.com/ChromeDevTools/chrome-devtools-mcp").unwrap(),
            "https://github.com/ChromeDevTools/chrome-devtools-mcp"
        );
        assert_eq!(
            resolve_skill_repo_url(&inv, skill_path, "https://github.com/example/repo.git").unwrap(),
            "https://github.com/example/repo.git"
        );
        assert_eq!(
            resolve_skill_repo_url(&inv, skill_path, "https://github.com/ChromeDevTools/chrome-devtools-mcp/tree/0123456789abcdef0123456789abcdef01234567/skills/a11y").unwrap(),
            "https://github.com/ChromeDevTools/chrome-devtools-mcp/tree/0123456789abcdef0123456789abcdef01234567/skills/a11y"
        );
        // Rejects unlisted URL, another skill's URL, and non-https schemes
        assert!(resolve_skill_repo_url(&inv, skill_path, "https://github.com/other/repo").is_err());
        assert!(resolve_skill_repo_url(&inv, skill_path, "https://evil.example/phish").is_err());
        assert!(resolve_skill_repo_url(&inv, skill_path, "http://github.com/ChromeDevTools/chrome-devtools-mcp").is_err());
        assert!(resolve_skill_repo_url(&inv, skill_path, "javascript:alert(1)").is_err());
        assert!(resolve_skill_repo_url(&inv, skill_path, "file:///etc/passwd").is_err());
        assert!(resolve_skill_repo_url(&inv, "/etc/passwd", "https://github.com/ChromeDevTools/chrome-devtools-mcp").is_err());
    }

    #[test]
    fn parse_uninstall_request_requires_explicit_confirmation() {
        assert!(parse_uninstall_request(&json!({})).is_err());
        assert!(parse_uninstall_request(&json!({"confirm": "yes"})).is_err());
        let opts = parse_uninstall_request(&json!({
            "confirm": "UNINSTALL",
            "remove_data": true,
            "remove_app": true,
            "restore_disabled": false,
            "keep_hooks": true,
            "exit_app": true,
        }))
        .unwrap();
        assert!(opts.remove_data);
        assert!(opts.remove_app);
        assert!(!opts.restore_disabled);
        assert!(opts.keep_hooks);
        assert!(opts.exit_after);
    }
}
