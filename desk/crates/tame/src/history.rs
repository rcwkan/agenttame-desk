//! The local decision log: every decision tamed records, one JSON line each, next to the settings file
//! (`decisions.jsonl`, moved to `decisions.1.jsonl` once it passes 16 MiB, so at most twice that is kept). It
//! survives restarts, refills the recent decisions on screen when tamed starts, and feeds the reports. The file is the
//! daemon's own (mode 600 on Unix); each user is shown only their own decisions (see [`crate::visible_decisions`]).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::Value;

const MAX_FILE: u64 = 16 * 1024 * 1024;

pub struct Log {
    path: PathBuf,
    older: PathBuf,
    file: Mutex<Option<File>>,
}

impl Log {
    /// The decision log that lives next to `settings` (the settings file's path).
    pub fn beside(settings: &Path) -> Log {
        Log::named(settings, "decisions")
    }

    /// Another log beside it: `<stem>.jsonl`, and `<stem>.1.jsonl` once that is full.
    pub fn named(settings: &Path, stem: &str) -> Log {
        Log { path: settings.with_file_name(format!("{stem}.jsonl")), older: settings.with_file_name(format!("{stem}.1.jsonl")), file: Mutex::new(None) }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one record. A log that cannot be written is reported once per attempt and skipped: decisions never
    /// wait on it.
    pub fn append(&self, record: &Value) {
        let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        if file.as_ref().and_then(|f| f.metadata().ok()).is_some_and(|m| m.len() > MAX_FILE) {
            *file = None;
            let _ = fs::rename(&self.path, &self.older);
        }
        if file.is_none() {
            *file = open(&self.path).map_err(|e| eprintln!("tamed: decision log {}: {e}", self.path.display())).ok();
        }
        if let Some(f) = file.as_mut()
            && writeln!(f, "{record}").is_err()
        {
            *file = None; // reopen next time: the file may have been moved or deleted
        }
    }

    /// Every record at or after `since_ms`, oldest first.
    pub fn read(&self, since_ms: u64) -> Vec<Value> {
        let mut out = Vec::new();
        for path in [&self.older, &self.path] {
            let Ok(text) = fs::read_to_string(path) else { continue };
            out.extend(
                text.lines()
                    .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                    .filter(|r| r["ts_ms"].as_u64().is_some_and(|t| t >= since_ms)),
            );
        }
        out
    }
}

/// Decisions as CSV for a spreadsheet, one row per decision; each record comes with its device ("" on a
/// workstation). A cell a spreadsheet would run as a formula gets a leading apostrophe: commands and paths come from
/// AI agents.
pub fn csv(rows: &[(String, &Value)]) -> String {
    let cell = |s: &str| {
        let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{s}") } else { s.to_string() };
        if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s }
    };
    let mut out = String::from("Time (UTC),Device,User,Agent,Action,Detail,Decision,Mode,Rules,Rule set,Channel,Policy revision\n");
    for (device, r) in rows {
        let (call, tool) = (&r["call"], &r["call"]["tool"]);
        let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
        let detail = match s(&tool["kind"]).as_str() {
            "shell" => s(&tool["command"]),
            "mcp" => format!("{} › {}", s(&tool["server"]), s(&tool["name"])),
            _ if !s(&tool["target"]).is_empty() => format!("{} › {}", s(&tool["name"]), s(&tool["target"])),
            _ => call["paths"].as_array().filter(|p| !p.is_empty()).map_or_else(|| s(&tool["name"]), |p| p.iter().map(s).collect::<Vec<_>>().join(" ")),
        };
        let rules = r["decision"]["rules"].as_array().map(|a| a.iter().map(s).collect::<Vec<_>>().join("; ")).unwrap_or_default();
        let uid = call["uid"].as_u64().map(|u| u.to_string()).unwrap_or_default();
        let fields = [utc(r["ts_ms"].as_u64().unwrap_or(0)), device.clone(), uid, s(&call["agent"]), s(&tool["kind"]), detail,
            s(&r["decision"]["effect"]), s(&r["mode"]), rules, s(&r["decision"]["ruleset"]), s(&call["origin"]["channel"]),
            r["revision"].as_u64().unwrap_or(0).to_string()];
        out.push_str(&fields.iter().map(|f| cell(f)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

/// Saves an export into the person's Downloads folder (else their home) as `<stem>-<UTC date and time>.<ext>`.
pub fn save_export(stem: &str, ext: &str, text: &str) -> Result<PathBuf, String> {
    save_export_bytes(stem, ext, text.as_bytes())
}

/// Like [`save_export`], for a file that is not text.
pub fn save_export_bytes(stem: &str, ext: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    let home = crate::setup::home();
    let dir = Some(home.join("Downloads")).filter(|d| d.is_dir()).unwrap_or(home);
    let stamp = utc(crate::link::now_ms()).replace([' ', ':'], "-");
    let path = dir.join(format!("{stem}-{stamp}.{ext}"));
    crate::link::write_atomic(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

/// "YYYY-MM-DD HH:MM:SS" in UTC (days to civil date: Howard Hinnant's algorithm).
pub fn utc(ms: u64) -> String {
    let (secs, z) = (ms / 1000, (ms / 86_400_000) as i64 + 719_468);
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", secs % 86_400 / 3600, secs % 3600 / 60, secs % 60)
}

fn open(path: &Path) -> std::io::Result<File> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keeps_records_across_reopen_and_rotation() {
        let dir = std::env::temp_dir().join(format!("tame-history-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let log = Log::beside(&dir.join("settings.json"));
        for t in [10, 20, 30] {
            log.append(&json!({"ts_ms": t, "call": {"uid": 501}}));
        }
        assert_eq!(Log::beside(&dir.join("settings.json")).read(20).iter().map(|r| r["ts_ms"].as_u64().unwrap()).collect::<Vec<_>>(), [20, 30]);
        // Past the size limit the file moves aside and a new one starts; both are read.
        fs::write(&log.older, "{\"ts_ms\": 5}\nnot json\n").unwrap();
        assert_eq!(log.read(0).len(), 4);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(log.path()).unwrap().permissions().mode() & 0o777, 0o600);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn csv_for_spreadsheets() {
        assert_eq!((utc(0), utc(1_793_907_771_000), utc(951_782_400_000)), ("1970-01-01 00:00:00".into(), "2026-11-05 19:42:51".into(), "2000-02-29 00:00:00".into()));
        let shell = json!({"ts_ms": 0, "mode": "enforce", "revision": 3, "decision": {"effect": "deny", "rules": ["WS-CRED-01: x", "WS-NET-03: y"]},
            "call": {"agent": "claude-code", "uid": 501, "tool": {"kind": "shell", "command": "=cmd|' /c calc'!A1, \"quoted\""}}});
        let model = json!({"ts_ms": 0, "decision": {"effect": "allow"}, "call": {"agent": "ollama", "tool": {"kind": "prompt", "name": "/api/chat", "target": "llama3.2:3b"}}});
        let text = csv(&[("mac-1".into(), &shell), (String::new(), &model)]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[1], "1970-01-01 00:00:00,mac-1,501,claude-code,shell,\"'=cmd|' /c calc'!A1, \"\"quoted\"\"\",deny,enforce,WS-CRED-01: x; WS-NET-03: y,,,3");
        assert_eq!(lines[2], "1970-01-01 00:00:00,,,ollama,prompt,/api/chat › llama3.2:3b,allow,,,,,0");
    }
}
