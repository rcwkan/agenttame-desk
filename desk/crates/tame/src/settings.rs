//! Device governance settings (`tamed --settings FILE`): how closely each AI agent is governed on this device, and
//! what else the scanner should look for. The organization's catalog (policy `data.agents`) can require a minimum
//! level per agent (`min_mode`, and always govern for blocked agents); these settings can only raise it.
//!
//! Levels: **monitor** (detected and posture-checked, tool calls never blocked), **audit** (every tool call recorded
//! with the decision policy would have made, never blocked), **govern** (recorded and enforced).
//!
//! Rule sets (`ruleset`, `default_ruleset`) pick one of the policy's `data.rulesets` for an agent. They count only
//! while the device is not linked to an AgentTame Hub: a linked device runs the rule sets its organization assigns.
//!
//! A linked device's organization can also manage the settings themselves (`data.device` in its signed bundle, with its
//! group's `device` settings laid over it, see [`Settings::with_managed`]): what it sets is in force, and the device's
//! own value for it waits until it unlinks.
//!
//! Standalone, the device is its own organization: `policy` (its own rule sets, protected paths and approved MCP
//! servers) and each agent's `status` stand in for the policy's, see [`Settings::local_data`]. Linked, they wait too.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Monitor,
    Audit,
    #[default]
    Govern,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Level for every agent without its own entry below.
    pub default_mode: Mode,
    /// Record what policy decides for every AI but enforce none of it, as `tamed --observe` does.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub observe: bool,
    /// Keep the text of prompts and answers in the decision log: Ollama's (with its thinking), through `tame proxy
    /// ollama` and from the Ollama app's history, and the prompts and final answers that hooks report (Claude Code,
    /// Cursor). Off by default: then only the model and time are kept.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub record_chat_text: bool,
    /// Check every prompt against the input prompt policy (`data.prompt_policy`, rule WS-PRM-01) with mini-Jev, a
    /// small local decision model (see `tame::prompt_check`). Off by default: it needs the exported model files and
    /// about 0.9 GB of memory while on.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub prompt_check: bool,
    /// Days of decisions the local decision log keeps for reports (default 30).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history_days: Option<u64>,
    /// Agent scan interval; `TAME_SCAN_SECONDS` overrides it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_seconds: Option<u64>,
    /// Home folders to scan instead of every home on the device; `TAME_SCAN_HOMES` overrides it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scan_homes: Vec<String>,
    /// Rule set for every agent without its own (standalone devices only).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub default_ruleset: String,
    /// Per agent id: its level and rule set, and how to detect it (extra places to look for a catalog agent; the
    /// whole detection for one the catalog does not know).
    pub agents: BTreeMap<String, AgentSetting>,
    /// This device's own exceptions, made from its decision log: standalone, or linked while its AgentTame Hub lets
    /// it decide for itself (`data.self_managed`), along with the organization's.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<crate::Exception>,
    /// This device's own policy data in place of the policy's (standalone devices only): any of `rulesets`,
    /// `sensitive_path_prefixes`, `mcp_registry` and `skills_registry`, shaped as in the policy data.
    #[serde(skip_serializing_if = "Value::is_null")]
    pub policy: Value,
    /// Enable the ML/semantic action monitor Tier 2 (`ml-monitor` / external ML bridge when configured).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ml_monitor: bool,
    /// Enable the local Tier-3 guardian LLM (`tier3-guardian.gguf`) for borderline high-suspicion actions.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tier3_monitor: bool,
    /// Plant canary honeytokens under this device's state directory (defaults to true when None).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub honeytokens_enabled: Option<bool>,
    /// Pause exporting new telemetry records to the linked AgentTame Hub while local enforcement stays active.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub telemetry_paused: bool,
    /// Evidence redaction level: `L0` (metadata only), `L1` (redacted secrets/PII, default), `L2` (full audited text).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub privacy_level: String,
    /// Governance switched off for this whole device by its organization (`governance: false` in `data.device`, see
    /// [`Self::with_managed`]): the calls of every AI pass unrecorded, except where the organization requires a level
    /// (see [`Self::disabled`]). Set only by a managed value, never read from the settings file or written to it.
    #[serde(skip_deserializing, skip_serializing_if = "std::ops::Not::not")]
    pub governance_off: bool,
}

/// The policy data keys a standalone device may set for itself (`Settings::policy`).
pub const OWN_POLICY_KEYS: &[&str] = &["rulesets", "sensitive_path_prefixes", "mcp_registry", "skills_registry"];

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentSetting {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// Governance off for this agent on this device: its tool calls pass unrecorded and its scan has no findings.
    /// Ignored when the organization requires a level for it (blocked, `min_mode`, or a managed mode).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ruleset: String,
    /// approved, restricted or blocked, in place of the catalog's status (standalone devices only, like rule sets).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub class: String,
    /// Detection paths, like the catalog's: `~/...` per user, absolute for device-wide installs, `*` at the end of
    /// the last component for versioned folder names.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub homes: Vec<String>,
    /// Per-agent approved, ask-every-time or blocked MCP server names (standalone devices only).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mcp_approved: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mcp_ask: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mcp_blocked: Vec<String>,
    /// Per-agent approved, monitored or blocked skill names (standalone devices only).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skills_approved: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skills_monitored: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skills_blocked: Vec<String>,
}

/// Ids become hook dialect names, rule set keys and console labels: keep them plain.
pub fn plain_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Root-owned on a managed device; non-root `tamed` defaults to `~/.agenttame/settings.json`.
pub fn default_path() -> PathBuf {
    #[cfg(unix)]
    if crate::os::euid() != 0 {
        return crate::user_dir().join("settings.json");
    }
    PathBuf::from(if cfg!(windows) {
        r"C:\ProgramData\tame\settings.json"
    } else if cfg!(target_os = "macos") {
        "/Library/Application Support/tame/settings.json"
    } else {
        "/etc/tame/settings.json"
    })
}

impl Settings {
    /// Parse and check settings; a missing file means the defaults.
    pub fn load(path: &Path) -> Result<Settings, String> {
        match fs::read_to_string(path) {
            Ok(text) => Settings::parse(&text).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn parse(text: &str) -> Result<Settings, String> {
        let mut s: Settings = serde_json::from_str(text).map_err(|e| e.to_string())?;
        for (id, a) in &s.agents {
            if !plain_id(id) {
                return Err(format!("agent id {id:?}: use 1-64 letters, digits, '-', '_' or '.'"));
            }
            if a.homes.iter().any(|h| h.trim().is_empty()) {
                return Err(format!("agent {id}: empty detection path"));
            }
            if !a.ruleset.is_empty() && !plain_id(&a.ruleset) {
                return Err(format!("agent {id}: rule set id {:?} is not valid", a.ruleset));
            }
            if !matches!(a.status.as_str(), "" | "approved" | "restricted" | "blocked") {
                return Err(format!("agent {id}: status must be approved, restricted or blocked"));
            }
            for (key, list) in [("mcp_approved", &a.mcp_approved), ("mcp_ask", &a.mcp_ask), ("mcp_blocked", &a.mcp_blocked),
                ("skills_approved", &a.skills_approved), ("skills_monitored", &a.skills_monitored), ("skills_blocked", &a.skills_blocked)]
            {
                if list.iter().any(|s| s.trim().is_empty()) {
                    return Err(format!("agent {id}: {key} contains an empty name"));
                }
            }
        }
        if !s.policy.is_null() {
            let own = s.policy.as_object().ok_or("policy must be an object")?;
            if let Some(key) = own.keys().find(|k| !OWN_POLICY_KEYS.contains(&k.as_str())) {
                return Err(format!("policy: {key} is not one this device sets for itself"));
            }
            crate::hub::check_data(&s.policy)?; // the AgentTame Hub's own checks: the same mistakes, refused the same way
        }
        if !s.default_ruleset.is_empty() && !plain_id(&s.default_ruleset) {
            return Err(format!("rule set id {:?} is not valid", s.default_ruleset));
        }
        for ex in &s.exceptions {
            ex.check()?;
        }
        // A second copy of an exception changes nothing and would list twice: keep the first (also heals files saved by older builds).
        let mut seen: Vec<crate::Exception> = Vec::new();
        s.exceptions.retain(|ex| {
            let first = !seen.contains(ex);
            if first {
                seen.push(ex.clone());
            }
            first
        });
        if s.scan_seconds == Some(0) {
            return Err("scan_seconds must be >= 1".into());
        }
        if s.history_days == Some(0) {
            return Err("history_days must be >= 1".into());
        }
        if !matches!(s.privacy_level.as_str(), "" | "L0" | "L1" | "L2") {
            return Err(format!("privacy_level {:?} must be L0, L1 or L2", s.privacy_level));
        }
        Ok(s)
    }

    /// Effective privacy level (`L0`, `L1`, or `L2`), defaulting to `L1`.
    pub fn effective_privacy_level(&self) -> crate::dlp::PrivacyLevel {
        match self.privacy_level.as_str() {
            "L0" => crate::dlp::PrivacyLevel::L0,
            "L2" => crate::dlp::PrivacyLevel::L2,
            _ => crate::dlp::PrivacyLevel::L1,
        }
    }

    /// Whether canary honeytokens should be planted and checked on this device.
    pub fn honeytokens_active(&self) -> bool {
        self.honeytokens_enabled.unwrap_or(true)
    }

    /// Days the decision log keeps.
    pub fn history_days(&self) -> u64 {
        self.history_days.unwrap_or(30)
    }

    /// These settings with the organization's managed values in force: `device` is `data.device` from its bundle,
    /// and may set `default_mode`, `observe`, `record_chat_text`, `scan_seconds`, `history_days`, `governance` (false
    /// switches governance off for the device, true requires it on) and `agents.<id>.mode`. Returns the settings in
    /// force and the keys the organization set (`agents.<id>.mode` for an agent's level).
    pub fn with_managed(&self, device: &Value) -> (Settings, Vec<String>) {
        let (mut s, mut keys) = (self.clone(), Vec::new());
        let mode = |v: &Value| serde_json::from_value::<Mode>(v.clone()).ok();
        if let Some(m) = mode(&device["default_mode"]) {
            s.default_mode = m;
            keys.push("default_mode".into());
        }
        if let Some(b) = device["observe"].as_bool() {
            s.observe = b;
            keys.push("observe".into());
        }
        if let Some(b) = device["record_chat_text"].as_bool() {
            s.record_chat_text = b;
            keys.push("record_chat_text".into());
        }
        if let Some(b) = device["governance"].as_bool() {
            s.governance_off = !b;
            keys.push("governance".into());
        }
        for (key, slot) in [("scan_seconds", &mut s.scan_seconds), ("history_days", &mut s.history_days)] {
            if let Some(n) = device[key].as_u64().filter(|n| *n >= 1) {
                *slot = Some(n);
                keys.push(key.into());
            }
        }
        for (key, slot) in [("ml_monitor", &mut s.ml_monitor), ("tier3_monitor", &mut s.tier3_monitor)] {
            if let Some(b) = device[key].as_bool() {
                *slot = b;
                keys.push(key.into());
            }
        }
        if let Some(b) = device["honeytokens_enabled"].as_bool() {
            s.honeytokens_enabled = Some(b);
            keys.push("honeytokens_enabled".into());
        }
        if let Some(lvl) = device["privacy_level"].as_str()
            && matches!(lvl, "L0" | "L1" | "L2")
        {
            s.privacy_level = lvl.to_string();
            keys.push("privacy_level".into());
        }
        for (id, a) in device["agents"].as_object().into_iter().flatten() {
            if let Some(m) = mode(&a["mode"]) {
                let a = s.agents.entry(id.clone()).or_default();
                (a.mode, a.disabled) = (Some(m), false);
                keys.push(format!("agents.{id}.mode"));
            }
        }
        (s, keys)
    }

    /// The policy data a standalone device runs: `data` with this device's own `policy` keys and agent statuses /
    /// per-agent skill and MCP overrides in place of the policy's.
    pub fn local_data(&self, mut data: Value) -> Value {
        for (key, v) in self.policy.as_object().into_iter().flatten() {
            data[key] = v.clone();
        }
        for (id, a) in &self.agents {
            let Some(spec) = data["agents"].get_mut(id).and_then(Value::as_object_mut) else { continue };
            if !a.status.is_empty() {
                spec.insert("status".into(), json!(a.status));
            }
            for (key, list) in [("mcp_approved", &a.mcp_approved), ("mcp_ask", &a.mcp_ask), ("mcp_blocked", &a.mcp_blocked),
                ("skills_approved", &a.skills_approved), ("skills_monitored", &a.skills_monitored), ("skills_blocked", &a.skills_blocked)]
            {
                if !list.is_empty() {
                    spec.insert(key.into(), json!(list));
                }
            }
        }
        data
    }

    /// What [`Self::local_data`] depends on, to tell when a standalone policy needs building again.
    pub fn own_policy(&self) -> Value {
        let overrides: BTreeMap<_, _> = self.agents.iter()
            .filter(|(_, a)| !a.status.is_empty() || !a.mcp_approved.is_empty() || !a.mcp_ask.is_empty() || !a.mcp_blocked.is_empty()
                || !a.skills_approved.is_empty() || !a.skills_monitored.is_empty() || !a.skills_blocked.is_empty())
            .map(|(id, a)| (id, (&a.status, &a.mcp_approved, &a.mcp_ask, &a.mcp_blocked, &a.skills_approved, &a.skills_monitored, &a.skills_blocked)))
            .collect();
        json!([self.policy, overrides])
    }

    /// This device's level for an agent: its own entry or the default, never below what the organization requires.
    pub fn mode(&self, id: &str, org: &Value) -> Mode {
        let local = self.agents.get(id).and_then(|a| a.mode).unwrap_or(self.default_mode);
        let spec = &org[id];
        let floor = if spec["status"] == "blocked" {
            Mode::Govern
        } else {
            serde_json::from_value(spec["min_mode"].clone()).unwrap_or(Mode::Monitor)
        };
        local.max(floor)
    }

    /// Governance switched off for an agent here (by this device for it, or by the organization for the whole device),
    /// unless the organization requires a level for it.
    pub fn disabled(&self, id: &str, org: &Value) -> bool {
        let spec = &org[id];
        let required = spec["status"] == "blocked" || matches!(spec["min_mode"].as_str(), Some("audit" | "govern"));
        !required && (self.governance_off || self.agents.get(id).is_some_and(|a| a.disabled))
    }

    /// This device's own rule set choice for an agent: its own entry, else the default; None for "the policy's".
    pub fn ruleset(&self, id: &str) -> Option<&str> {
        let own = self.agents.get(id).map(|a| a.ruleset.as_str()).unwrap_or_default();
        [own, self.default_ruleset.as_str()].into_iter().find(|r| !r.is_empty())
    }

    /// The organization's catalog plus this device's own detection rules, each entry with its effective `mode`.
    pub fn catalog(&self, org: &Value) -> Value {
        let mut out = org.as_object().cloned().unwrap_or_default();
        for (id, a) in self.agents.iter().filter(|(_, a)| !a.homes.is_empty()) {
            if let Some(homes) = out.get_mut(id).and_then(|spec| spec.as_object_mut()).map(|spec| spec.entry("homes").or_insert(json!([]))) {
                // More places to look for an agent the catalog knows: a custom install location.
                if let Some(list) = homes.as_array_mut() {
                    list.extend(a.homes.iter().filter(|h| !list.contains(&json!(h))).map(|h| json!(h)).collect::<Vec<_>>());
                }
            } else {
                let name = if a.name.is_empty() { id } else { &a.name };
                let class = if a.class.is_empty() { "unknown" } else { &a.class };
                let mut entry = serde_json::Map::from_iter([
                    ("name".into(), json!(name)), ("class".into(), json!(class)), ("status".into(), json!("unknown")),
                    ("homes".into(), json!(a.homes)), ("custom".into(), json!(true)),
                ]);
                for (key, list) in [("mcp_approved", &a.mcp_approved), ("mcp_ask", &a.mcp_ask), ("mcp_blocked", &a.mcp_blocked),
                    ("skills_approved", &a.skills_approved), ("skills_monitored", &a.skills_monitored), ("skills_blocked", &a.skills_blocked)]
                {
                    if !list.is_empty() {
                        entry.insert(key.into(), json!(list));
                    }
                }
                out.insert(id.clone(), Value::Object(entry));
            }
        }
        for (id, spec) in out.iter_mut() {
            if let Some(spec) = spec.as_object_mut() {
                spec.insert("mode".into(), json!(self.mode(id, org)));
                spec.insert("enabled".into(), json!(!self.disabled(id, org)));
            }
        }
        Value::Object(out)
    }
}

/// The settings file as tamed sees it: re-read whenever it changes on disk, so hand edits apply at once.
pub struct Store {
    pub path: PathBuf,
    cache: Mutex<(Option<SystemTime>, Settings)>,
}

impl Store {
    pub fn new(path: PathBuf) -> Store {
        Store { path, cache: Mutex::new((None, Settings::default())) }
    }

    pub fn get(&self) -> Settings {
        let mtime = fs::metadata(&self.path).and_then(|m| m.modified()).ok();
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if c.0 != mtime {
            // A broken file falls back to the defaults: everything governed.
            c.1 = Settings::load(&self.path).unwrap_or_else(|e| {
                eprintln!("tamed: ignoring settings, using defaults: {e}");
                Settings::default()
            });
            c.0 = mtime;
        }
        c.1.clone()
    }

    pub fn save(&self, s: &Settings) -> Result<(), String> {
        let fail = |e: std::io::Error| format!("cannot save {}: {e}", self.path.display());
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir).map_err(fail)?;
        }
        let text = serde_json::to_string_pretty(s).map_err(|e| e.to_string())? + "\n";
        crate::link::write_atomic(&self.path, text.as_bytes()).map_err(fail)?;
        *self.cache.lock().unwrap_or_else(|e| e.into_inner()) = (fs::metadata(&self.path).and_then(|m| m.modified()).ok(), s.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_levels_never_go_below_the_organizations() {
        let org = json!({
            "claude-code": {"status": "approved"},
            "cursor": {"status": "approved", "min_mode": "audit"},
            "clawdbot": {"status": "blocked"},
        });
        let s = Settings::parse(r#"{"default_mode": "monitor", "agents": {
            "claude-code": {"mode": "govern"}, "cursor": {"mode": "monitor"}, "clawdbot": {"mode": "audit"},
            "acme": {"name": "Acme Agent", "class": "autonomous", "homes": ["~/.acme"]}}}"#).unwrap();
        assert_eq!(s.mode("claude-code", &org), Mode::Govern);
        assert_eq!(s.mode("cursor", &org), Mode::Audit); // organization floor
        assert_eq!(s.mode("clawdbot", &org), Mode::Govern); // blocked agents are always enforced
        assert_eq!(s.mode("acme", &org), Mode::Monitor); // default
        assert_eq!(Settings::default().mode("anything", &org), Mode::Govern);

        let cat = s.catalog(&org);
        assert_eq!((cat["acme"]["name"].as_str(), cat["acme"]["status"].as_str()), (Some("Acme Agent"), Some("unknown")));
        assert_eq!((cat["cursor"]["mode"].as_str(), cat["clawdbot"]["mode"].as_str()), (Some("audit"), Some("govern")));

        assert!(Settings::parse(r#"{"defualt_mode": "audit"}"#).is_err()); // typo
        assert!(Settings::parse(r#"{"agents": {"x": {"mode": "off"}}}"#).is_err());
        assert!(Settings::parse(r#"{"agents": {"bad id": {}}}"#).is_err());
    }

    #[test]
    fn governance_switches_off_only_where_the_organization_requires_nothing() {
        let org = json!({"ollama": {"status": "approved"}, "cursor": {"min_mode": "audit"}, "clawdbot": {"status": "blocked"}});
        let s = Settings::parse(r#"{"agents": {"ollama": {"disabled": true}, "cursor": {"disabled": true}, "clawdbot": {"disabled": true}}}"#).unwrap();
        assert!(s.disabled("ollama", &org) && !s.disabled("cursor", &org) && !s.disabled("clawdbot", &org));
        assert_eq!((s.catalog(&org)["ollama"]["enabled"].as_bool(), s.catalog(&org)["cursor"]["enabled"].as_bool()), (Some(false), Some(true)));
        let (managed, _) = s.with_managed(&json!({"agents": {"ollama": {"mode": "monitor"}}}));
        assert!(!managed.disabled("ollama", &org)); // a level the organization sets switches it back on
        // The organization switching governance off for the whole device passes every AI it requires nothing of, and no more.
        let (off, keys) = Settings::default().with_managed(&json!({"governance": false}));
        assert!(off.governance_off && keys == ["governance"]);
        let org = json!({"ollama": {"status": "approved"}, "cursor": {"min_mode": "audit"}, "clawdbot": {"status": "blocked"}, "codex": {"min_mode": "monitor"}});
        assert_eq!(["ollama", "codex", "cursor", "clawdbot"].map(|id| off.disabled(id, &org)), [true, true, false, false]);
        assert_eq!(off.catalog(&org)["ollama"]["enabled"], false);
        let (on, keys) = Settings::default().with_managed(&json!({"governance": true})); // required on: managed, and nothing off
        assert!(!on.governance_off && keys == ["governance"] && !on.disabled("ollama", &org));
        assert!(serde_json::to_string(&off).unwrap().contains("governance_off")); // the UI is told, the settings file never has it
        assert!(Settings::parse(r#"{"governance_off": true}"#).is_err());
    }

    #[test]
    fn the_organization_manages_what_it_sets() {
        let own = Settings::parse(r#"{"default_mode": "monitor", "scan_seconds": 60, "agents": {"cursor": {"mode": "monitor", "homes": ["/opt/c"]}}}"#).unwrap();
        let (s, keys) = own.with_managed(&json!({"default_mode": "audit", "observe": true, "history_days": 90,
            "agents": {"cursor": {"mode": "govern"}, "codex": {"mode": "nope"}}, "scan_seconds": 0}));
        assert_eq!((s.default_mode, s.observe, s.history_days(), s.scan_seconds), (Mode::Audit, true, 90, Some(60))); // 0 is ignored
        assert_eq!((s.agents["cursor"].mode, s.agents["cursor"].homes.clone()), (Some(Mode::Govern), vec!["/opt/c".to_string()]));
        assert_eq!(keys, ["default_mode", "observe", "history_days", "agents.cursor.mode"]);
        assert_eq!(own.with_managed(&Value::Null), (own.clone(), vec![])); // nothing managed: the device's own
        assert!(Settings::parse(r#"{"history_days": 0}"#).is_err());
        assert_eq!((Settings::default().history_days(), Settings::parse(r#"{"observe": true}"#).unwrap().observe), (30, true));
    }

    #[test]
    fn a_standalone_device_sets_its_own_policy() {
        let s = Settings::parse(r#"{"policy": {"rulesets": {"lab": {"name": "Lab", "rules": {"WS-NET-03": "deny"}}},
            "sensitive_path_prefixes": ["~/lab"]}, "agents": {"cursor": {"status": "blocked"}, "acme": {"status": "approved"}}}"#).unwrap();
        let data = s.local_data(json!({"rulesets": {"standard": {"name": "Standard"}}, "mcp_registry": {"fs": {}},
            "agents": {"cursor": {"name": "Cursor", "status": "approved"}}}));
        assert_eq!(data["rulesets"], json!({"lab": {"name": "Lab", "rules": {"WS-NET-03": "deny"}}}));
        assert_eq!((data["sensitive_path_prefixes"].clone(), data["mcp_registry"].clone()), (json!(["~/lab"]), json!({"fs": {}}))); // unset: the policy's
        assert_eq!((data["agents"]["cursor"]["status"].as_str(), data["agents"].get("acme")), (Some("blocked"), None)); // catalog AIs only
        assert_ne!(s.own_policy(), Settings::default().own_policy());
        assert!(Settings::parse(r#"{"policy": {"device": {}}}"#).unwrap_err().contains("device"));
        assert!(Settings::parse(r#"{"policy": {"rulesets": {"x": {"name": "X", "rules": {"WS-NET-03": "block"}}}}}"#).is_err());
        assert!(Settings::parse(r#"{"agents": {"cursor": {"status": "trusted"}}}"#).is_err());
    }

    #[test]
    fn rule_set_choices_and_extra_places_to_look() {
        let s = Settings::parse(r#"{"default_ruleset": "strict", "agents": {
            "cursor": {"ruleset": "essentials", "homes": ["/opt/Cursor.app"]}}}"#).unwrap();
        assert_eq!((s.ruleset("cursor"), s.ruleset("codex")), (Some("essentials"), Some("strict")));
        assert_eq!(Settings::default().ruleset("cursor"), None); // the policy's own assignment
        // Paths for an agent the catalog knows add to its own; the entry stays the organization's.
        let cat = s.catalog(&json!({"cursor": {"status": "approved", "homes": ["~/.cursor"]}}));
        assert_eq!((cat["cursor"]["homes"].clone(), cat["cursor"]["custom"].is_null()), (json!(["~/.cursor", "/opt/Cursor.app"]), true));
        assert!(Settings::parse(r#"{"agents": {"cursor": {"ruleset": "bad id"}}}"#).is_err());
    }

    #[test]
    fn standalone_skills_and_mcp_overrides_flow_into_local_data() {
        let s = Settings::parse(r#"{
            "policy": {"skills_registry": {"weather": {"status": "approved"}, "bad": {"status": "blocked"}}},
            "agents": {"antigravity": {"mcp_approved": ["optixel"], "skills_blocked": ["risky"]}}
        }"#).unwrap();
        let data = s.local_data(json!({"agents": {"antigravity": {"name": "Google Antigravity", "status": "approved"}}}));
        assert_eq!(data["skills_registry"]["bad"]["status"], "blocked");
        assert_eq!(data["agents"]["antigravity"]["mcp_approved"], json!(["optixel"]));
        assert_eq!(data["agents"]["antigravity"]["skills_blocked"], json!(["risky"]));
        assert_ne!(s.own_policy(), Settings::default().own_policy());
        assert!(Settings::parse(r#"{"agents": {"antigravity": {"mcp_approved": ["  "]}}}"#).is_err());
        // Ask every time reaches the policy, and alone is enough to build it again.
        let ask = Settings::parse(r#"{"agents": {"antigravity": {"mcp_ask": ["ask-srv"]}}}"#).unwrap();
        assert_eq!(ask.local_data(json!({"agents": {"antigravity": {}}}))["agents"]["antigravity"]["mcp_ask"], json!(["ask-srv"]));
        assert_ne!(ask.own_policy(), Settings::default().own_policy());
        assert!(Settings::parse(r#"{"agents": {"antigravity": {"mcp_ask": ["  "]}}}"#).is_err());
        assert!(Settings::parse(r#"{"policy": {"skills_registry": {"x": {"status": "maybe"}}}}"#).is_err());
    }

    #[test]
    fn identical_exceptions_are_kept_once() {
        let wrap_up = r#"{"effect": "allow", "note": "ccd_turn › wrap_up", "rules": ["WS-MCP-02"], "server": "ccd_turn", "tool": "wrap_up"}"#;
        let update_plan = wrap_up.replace("wrap_up", "update_plan");
        // the same exception with its keys in another order is the same exception; a different one stays, in order
        let reordered = r#"{"tool": "wrap_up", "server": "ccd_turn", "rules": ["WS-MCP-02"], "note": "ccd_turn › wrap_up", "effect": "allow"}"#;
        let s = Settings::parse(&format!(r#"{{"exceptions": [{wrap_up}, {update_plan}, {reordered}, {wrap_up}]}}"#)).unwrap();
        assert_eq!(s.exceptions.iter().map(|e| e.tool.as_str()).collect::<Vec<_>>(), ["wrap_up", "update_plan"]);
    }
}
