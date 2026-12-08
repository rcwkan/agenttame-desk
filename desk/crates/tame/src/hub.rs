//! The development AgentTame Hub behind `tamehub` and the AgentTame Hub desktop app. It signs policy bundles,
//! serves the agent link (`GET /v1/bundle`, `POST /v1/logs`) and the admin console at `/`. With a data folder (the
//! desktop app, `tamehub serve --data`) the console's Settings page edits the policy data there, rule sets and the AI
//! agent catalog (`/api/draft`), and publishes it as the next signed revision (`/api/publish`).
//! Skills: the console imports a skill folder (`/api/skills`) and devices fetch its package by hash (`GET /v1/skills/<sha256>`, see `crate::skills`).
//! Requests: workstations ask for an MCP server or a skill as `tame.request` evidence; the console's answers are kept apart, in `/api/requests`.
//! Production is the design A.7 service (axum device API behind Envoy mTLS, OIDC console, ClickHouse, S3 Object Lock).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};
use ring::{digest, pbkdf2};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::channel::{self, ChannelSigner};
use crate::http::{self, Request};
use crate::link::{self, Bundle};
use crate::settings::{Mode, plain_id};
use crate::{Policy, RULE_EFFECTS};

mod cluster;

const MAX_LOGS: u64 = 8 * 1024 * 1024;
const MAX_DEVICES: usize = 10_000;
const MAX_DRAFT: u64 = 1024 * 1024;
const MAX_DECIDED: usize = 5000;
const SESSION_TTL_MS: u64 = 24 * 3600 * 1000;
const MAX_SESSIONS: usize = 1000;
const PBKDF2_ITERATIONS: u32 = 100_000;
const LOGIN_WINDOW_MS: u64 = 5 * 60 * 1000;
const MAX_LOGIN_FAILURES: u32 = 10;
const MAX_LOGIN_IPS: usize = 10_000;
const SESSION_COOKIE: &str = "tamehub_session";

const ASSETS: &[(&str, &str)] = &[
    ("/", include_str!("../ui/hub.html")),
    ("/style.css", include_str!("../ui/style.css")),
    ("/common.js", include_str!("../ui/common.js")),
    ("/hub.js", include_str!("../ui/hub.js")),
];

/// The repository's policy, copied into a new desktop AgentTame Hub's data folder for the admin to edit.
use crate::DEFAULT_POLICY;

/// New P-256 signing key at `path` (never overwrites one); returns the public key (hex) agents pin.
pub fn keygen(path: &Path) -> Result<String, String> {
    let key = link::generate_key()?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path).and_then(|mut f| f.write_all(&key)).map_err(|e| format!("{}: {e}", path.display()))?;
    link::public_key_hex(&key)
}

/// Signs the policy in `policy_dir` as the next revision; returns the revision and the bundle's SHA-256.
pub fn publish(key: &Path, policy_dir: &Path, bundles: &Path, ttl_days: u64) -> Result<(u64, String), String> {
    let pkcs8 = fs::read(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let current = bundles.join("current.bundle");
    let previous = current_bundle(bundles);
    let (sources, data) = crate::read_policy_dir(policy_dir)?;
    let data: Value = data.map_or(Ok(json!({})), |d| serde_json::from_str(&d)).map_err(|e| format!("data.json: {e}"))?;
    let now = link::now_ms();
    let bundle = Bundle {
        revision: previous.map_or(1, |b| b.revision + 1),
        created_ms: now,
        expires_ms: now + ttl_days * 86_400_000,
        policies: sources.into_iter().collect::<BTreeMap<_, _>>(),
        data,
    };
    Policy::from_bundle(&bundle, None)?; // refuse to sign a policy that does not compile
    for (name, entry) in bundle.data["skill_library"].as_object().into_iter().flatten() {
        let sha = entry["sha256"].as_str().unwrap_or_default();
        if !crate::skills::is_sha256(sha) || !crate::skills::package_path(bundles, sha).is_file() {
            return Err(format!("skill {name}: its package is not in {}: import the skill again", bundles.join("skills").display()));
        }
    }
    let body = serde_json::to_vec(&bundle).map_err(|e| e.to_string())?;
    let sig = link::sign_bundle(&pkcs8, &body)?;
    fs::create_dir_all(bundles).map_err(|e| e.to_string())?;
    link::write_atomic(&current, &link::join_signed(&sig, &body)).map_err(|e| e.to_string())?;
    Ok((bundle.revision, link::sha256_hex(&body)))
}

/// What `tamehub check` says of a policy folder, for a server that signs policy without this engine (the Java Control
/// Center): its data passes [`check_data`], the policy compiles, and these are the rules its source declares and the
/// rule sets to start from.
pub fn check_policy(policy_dir: &Path) -> Result<Value, String> {
    let (sources, data) = crate::read_policy_dir(policy_dir)?;
    let data: Value = data.map_or(Ok(json!({})), |d| serde_json::from_str(&d)).map_err(|e| format!("data.json: {e}"))?;
    check_data(&data)?;
    Policy::from_sources(sources.clone(), Some(&data.to_string()))?;
    Ok(json!({"rules": crate::rule_catalog(&sources), "templates": templates()}))
}

/// The red-team evaluation of a policy folder (`tamehub eval`).
pub fn evaluate_policy(policy_dir: &Path) -> Result<crate::eval::EvalReport, String> {
    Ok(crate::eval::run_evaluation(&mut Policy::load(policy_dir)?, &[]))
}

/// The bundle devices are being served, as published.
fn current_bundle(bundles: &Path) -> Option<Bundle> {
    let bytes = fs::read(bundles.join("current.bundle")).ok()?;
    serde_json::from_slice(link::split_signed(&bytes)?.1).ok()
}

/// Saves the console's edit of the policy data, once it passes [`check_data`] and the policy compiles with it.
pub fn save_draft(policy_dir: &Path, data: &Value) -> Result<(), String> {
    check_data(data)?;
    let (sources, _) = crate::read_policy_dir(policy_dir)?;
    let text = serde_json::to_string_pretty(data).map_err(|e| e.to_string())? + "\n";
    Policy::from_sources(sources, Some(&text))?;
    link::write_atomic(&policy_dir.join("data.json"), text.as_bytes()).map_err(|e| e.to_string())
}

/// The parts of the policy data the Settings, Groups and Devices pages edit: rule sets, which agents get them, the agent
/// catalog, groups of devices, what each device takes from here, protected paths and approved MCP servers. A mistake here ships to every device, so it is refused,
/// not repaired.
pub fn check_data(data: &Value) -> Result<(), String> {
    let data = data.as_object().ok_or("policy data must be a JSON object")?;
    let empty = serde_json::Map::new();
    let section = |key: &str| match data.get(key) {
        None => Ok(&empty),
        Some(v) => v.as_object().ok_or(format!("{key} must be an object")),
    };
    let rulesets = section("rulesets")?;
    for (id, set) in rulesets {
        if !plain_id(id) {
            return Err(format!("rule set id {id:?}: use 1-64 letters, digits, '-', '_' or '.'"));
        }
        if set["name"].as_str().is_none_or(|n| n.trim().is_empty()) {
            return Err(format!("rule set {id} needs a name"));
        }
        if !set["rules"].is_null() && !set["rules"].is_object() {
            return Err(format!("rule set {id}: rules must be an object"));
        }
        if let Some((rule, _)) = set["rules"].as_object().into_iter().flatten().find(|(_, e)| !e.as_str().is_some_and(|e| RULE_EFFECTS.contains(&e))) {
            return Err(format!("rule set {id}: {rule} must be deny, ask or off"));
        }
    }
    let assigned = |what: &str, v: Option<&Value>| match v {
        None => Ok(()),
        Some(Value::String(id)) if rulesets.contains_key(id) => Ok(()),
        Some(other) => Err(format!("{what}: there is no rule set {other}")),
    };
    assigned("default_ruleset", data.get("default_ruleset"))?;
    let strings = |v: &Value| v.as_array().is_some_and(|a| a.iter().all(|s| s.as_str().is_some_and(|s| !s.trim().is_empty())));
    // The skill library (see `crate::skills`): name -> the hash of its package, which workstations check what they fetch against.
    let library = section("skill_library")?;
    for (name, entry) in library {
        if !crate::skills::skill_name(name) {
            return Err(format!("skill {name:?}: use 1-64 letters, digits, '-', '_' or '.', and do not start with '.'"));
        }
        let entry = entry.as_object().ok_or(format!("skill {name} must be an object"))?;
        if !entry.get("sha256").and_then(Value::as_str).is_some_and(crate::skills::is_sha256) {
            return Err(format!("skill {name}: sha256 must be 64 lowercase hex digits"));
        }
        if let Some(key) = ["size", "files"].into_iter().find(|k| entry.get(*k).is_some_and(|v| v.as_u64().is_none())) {
            return Err(format!("skill {name}: {key} must be a whole number"));
        }
        if entry.get("description").is_some_and(|d| !d.is_string()) {
            return Err(format!("skill {name}: description must be text"));
        }
    }
    let unknown_skill = |v: Option<&Value>| v?.as_array()?.iter().filter_map(Value::as_str).find(|n| !library.contains_key(*n)).map(String::from);
    for (id, agent) in section("agents")? {
        if !plain_id(id) {
            return Err(format!("agent id {id:?}: use 1-64 letters, digits, '-', '_' or '.'"));
        }
        if agent["name"].as_str().is_none_or(|n| n.trim().is_empty()) {
            return Err(format!("agent {id} needs a name"));
        }
        if !matches!(agent["status"].as_str(), Some("approved" | "restricted" | "blocked")) {
            return Err(format!("agent {id}: status must be approved, restricted or blocked"));
        }
        if let Some(m) = agent.get("min_mode") {
            serde_json::from_value::<Mode>(m.clone()).map_err(|_| format!("agent {id}: minimum level must be monitor, audit or govern"))?;
        }
        assigned(&format!("agent {id}"), agent.get("ruleset"))?;
        if agent.get("homes").is_some_and(|h| !strings(h)) {
            return Err(format!("agent {id}: detection paths must be a list of paths"));
        }
        if agent.get("ports").is_some_and(|p| !p.as_array().is_some_and(|a| a.iter().all(|n| n.as_u64().is_some_and(|n| (1..=65535).contains(&n))))) {
            return Err(format!("agent {id}: ports must be numbers from 1 to 65535"));
        }
        for key in ["mcp_approved", "mcp_ask", "mcp_blocked", "skills_approved", "skills_monitored", "skills_blocked", "skills_install"] {
            if agent.get(key).is_some_and(|v| !strings(v)) {
                return Err(format!("agent {id}: {key} must be a list of names"));
            }
        }
        if let Some(name) = unknown_skill(agent.get("skills_install")) {
            return Err(format!("agent {id}: skills_install: there is no skill {name} in the library"));
        }
    }
    // Assignments (see `crate::for_device`), a device's or a group's: "*" (rule set only) or catalog AI -> choices.
    let agents = section("agents")?;
    let check_assignments = |who: &str, set: Option<&Value>| -> Result<(), String> {
        let Some(set) = set else { return Ok(()) };
        for (agent, a) in set.as_object().ok_or(format!("{who} must be an object"))? {
            let at = format!("{who}, {agent}");
            if agent != "*" && !agents.contains_key(agent) {
                return Err(format!("{at}: not in the AI catalog"));
            }
            let a = a.as_object().ok_or(format!("{at} must be an object"))?;
            if let Some(key) = a.keys().find(|k| if agent == "*" { *k != "ruleset" } else { !crate::ORG_AGENT_KEYS.contains(&k.as_str()) }) {
                return Err(format!("{at}: {key} cannot be set here"));
            }
            if a.get("status").is_some_and(|s| !matches!(s.as_str(), Some("approved" | "restricted" | "blocked"))) {
                return Err(format!("{at}: status must be approved, restricted or blocked"));
            }
            if let Some(m) = a.get("min_mode") {
                serde_json::from_value::<Mode>(m.clone()).map_err(|_| format!("{at}: minimum level must be monitor, audit or govern"))?;
            }
            for key in ["mcp_approved", "mcp_ask", "mcp_blocked", "skills_approved", "skills_monitored", "skills_blocked", "skills_install"] {
                if a.get(key).is_some_and(|v| !strings(v)) {
                    return Err(format!("{at}: {key} must be a list of names"));
                }
            }
            if let Some(name) = unknown_skill(a.get("skills_install")) {
                return Err(format!("{at}: skills_install: there is no skill {name} in the library"));
            }
            assigned(&at, a.get("ruleset"))?;
        }
        Ok(())
    };
    // Settings linked devices take from their organization (see `Settings::with_managed`), everywhere or per group.
    let check_device = |who: &str, device: &serde_json::Map<String, Value>| -> Result<(), String> {
        if let Some(m) = device.get("default_mode") {
            serde_json::from_value::<Mode>(m.clone()).map_err(|_| format!("{who}: the default level must be monitor, audit or govern"))?;
        }
        for key in ["observe", "record_chat_text", "governance", "ml_monitor", "tier3_monitor", "honeytokens_enabled"] {
            if device.get(key).is_some_and(|v| !v.is_boolean()) {
                return Err(format!("{who}: {key} must be true or false"));
            }
        }
        if let Some(p) = device.get("privacy_level")
            && !matches!(p.as_str(), Some("L0" | "L1" | "L2"))
        {
            return Err(format!("{who}: privacy_level must be L0, L1 or L2"));
        }
        for key in ["scan_seconds", "history_days"] {
            if device.get(key).is_some_and(|v| v.as_u64().is_none_or(|n| n < 1)) {
                return Err(format!("{who}: {key} must be a whole number, 1 or more"));
            }
        }
        for (id, a) in device.get("agents").and_then(Value::as_object).into_iter().flatten() {
            serde_json::from_value::<Mode>(a["mode"].clone()).map_err(|_| format!("{who}: the level for {id} must be monitor, audit or govern"))?;
        }
        Ok(())
    };
    for (device, set) in section("assignments")? {
        if !device_id_ok(device) {
            return Err(format!("assignments: device id {device:?} is not valid"));
        }
        check_assignments(&format!("assignments for {device}"), Some(set))?;
    }
    // Groups: workstations that share rule sets, skills and settings. A workstation is in one group at most.
    let mut member_of: BTreeMap<&str, &str> = BTreeMap::new();
    for (id, group) in section("groups")? {
        if !plain_id(id) {
            return Err(format!("group id {id:?}: use 1-64 letters, digits, '-', '_' or '.'"));
        }
        let group = group.as_object().ok_or(format!("group {id} must be an object"))?;
        if let Some(key) = group.keys().find(|k| !["name", "devices", "assignments", "device"].contains(&k.as_str())) {
            return Err(format!("group {id}: {key} is not a group setting"));
        }
        if group.get("name").and_then(Value::as_str).is_none_or(|n| n.trim().is_empty()) {
            return Err(format!("group {id} needs a name"));
        }
        let members = match group.get("devices") {
            None => &[][..],
            Some(list) => list.as_array().map(Vec::as_slice).ok_or(format!("group {id}: devices must be a list of device ids"))?,
        };
        for device in members {
            let device = device.as_str().filter(|d| device_id_ok(d)).ok_or(format!("group {id}: device id {device} is not valid"))?;
            if let Some(other) = member_of.insert(device, id) {
                return Err(if other == id.as_str() { format!("group {id} lists device {device} twice") }
                           else { format!("device {device} is in group {other} and in group {id}: a device belongs to one group") });
            }
        }
        check_assignments(&format!("group {id}"), group.get("assignments"))?;
        let settings = match group.get("device") {
            None => &empty,
            Some(v) => v.as_object().ok_or(format!("group {id}: device settings must be an object"))?,
        };
        check_device(&format!("group {id} device settings"), settings)?;
    }
    // Workstations: what one device takes from here, over its group's (see `crate::for_device`), or that it manages itself.
    for (device, w) in section("workstations")? {
        if !device_id_ok(device) {
            return Err(format!("workstations: device id {device:?} is not valid"));
        }
        let w = w.as_object().ok_or(format!("workstation {device} must be an object"))?;
        if let Some(key) = w.keys().find(|k| !["device", "manage"].contains(&k.as_str())) {
            return Err(format!("workstation {device}: {key} is not a workstation setting"));
        }
        if w.get("manage").is_some_and(|m| m.as_str() != Some("self")) {
            return Err(format!("workstation {device}: manage can only be \"self\""));
        }
        let settings = match w.get("device") {
            None => &empty,
            Some(v) => v.as_object().ok_or(format!("workstation {device}: device settings must be an object"))?,
        };
        check_device(&format!("workstation {device} device settings"), settings)?;
    }
    if data.get("sensitive_path_prefixes").is_some_and(|p| !strings(p)) {
        return Err("protected paths must be a list of paths".into());
    }
    if data.get("governance_paths").is_some_and(|p| !strings(p)) {
        return Err("governance paths must be a list of paths".into());
    }
    for (key, label) in [("mcp_registry", "approved MCP server"), ("skills_registry", "skill registry entry")] {
        for (name, entry) in section(key)? {
            if name.trim().is_empty() || !entry.is_object() {
                return Err(format!("each {label} needs a name and an entry"));
            }
            // Only MCP servers can ask every time (skills have no per-call gate); only a skill is monitored (WS-SKL-02).
            let middle = if key == "mcp_registry" { "ask" } else { "monitored" };
            if entry.get("status").is_some_and(|s| !matches!(s.as_str(), Some("approved" | "blocked")) && s.as_str() != Some(middle)) {
                return Err(format!("{key} {name}: status must be approved, {middle} or blocked"));
            }
            if entry.get("agents").is_some_and(|a| !strings(a)) {
                return Err(format!("{key} {name}: agents must be a list of agent ids"));
            }
        }
    }
    if let Some(list) = data.get("exceptions") {
        for ex in serde_json::from_value::<Vec<crate::Exception>>(list.clone()).map_err(|e| format!("exceptions: {e}"))? {
            ex.check()?;
        }
    }
    check_device("device settings", section("device")?)
}

/// What a link accepts as a device id: it travels in an HTTP header (see `link::Config::check`).
fn device_id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_graphic())
}

fn valid_device_name(name: &str) -> Result<(), String> {
    if name.chars().count() > 128 || name.chars().any(char::is_control) {
        Err("device name must be at most 128 characters with no control characters".into())
    } else {
        Ok(())
    }
}

fn load_device_names(path: &Path) -> BTreeMap<String, String> {
    let Ok(text) = fs::read_to_string(path) else { return BTreeMap::new() };
    let Ok(doc) = serde_json::from_str::<Value>(&text) else { return BTreeMap::new() };
    doc["names"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| {
            let name = v.as_str()?.trim();
            (device_id_ok(k) && !name.is_empty() && valid_device_name(name).is_ok()).then(|| (k.clone(), name.to_string()))
        })
        .collect()
}

fn save_device_names(path: &Path, names: &BTreeMap<String, String>) -> Result<(), String> {
    let text = serde_json::to_string_pretty(&json!({"names": names})).map_err(|e| e.to_string())? + "\n";
    link::write_atomic(path, text.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))
}

/// The default policy's rule sets: what the Settings page offers to a policy that has none yet.
fn templates() -> Value {
    let data = DEFAULT_POLICY.iter().find(|(name, _)| *name == "data.json").map_or("{}", |(_, body)| body);
    serde_json::from_str::<Value>(data).map_or(Value::Null, |d| d["rulesets"].clone())
}

/// Where a self-contained AgentTame Hub keeps its key and policy; the console shows it so admins can publish
/// and enroll agents without hunting for paths.
pub struct Setup {
    pub dir: PathBuf,
    pub key: PathBuf,
    pub policy_dir: PathBuf,
    pub public_key: String,
}

impl Setup {
    pub fn bundles(&self) -> PathBuf {
        self.dir.join("bundles")
    }

    pub fn evidence(&self) -> PathBuf {
        self.dir.join("evidence.jsonl")
    }
}

/// A desktop AgentTame Hub's data folder. The first run creates a signing key, an editable copy of the default
/// policy and revision 1; later runs keep everything as it is.
pub fn init(dir: &Path) -> Result<Setup, String> {
    let (key, policy_dir) = (dir.join("signing.pk8"), dir.join("policy"));
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !key.exists() {
        keygen(&key)?;
    }
    if !policy_dir.exists() {
        fs::create_dir_all(&policy_dir).map_err(|e| e.to_string())?;
        for (name, body) in DEFAULT_POLICY {
            fs::write(policy_dir.join(name), body).map_err(|e| e.to_string())?;
        }
    }
    let setup = Setup { dir: dir.into(), public_key: link::public_key_hex(&fs::read(&key).map_err(|e| e.to_string())?)?, key, policy_dir };
    if !setup.bundles().join("current.bundle").exists() {
        publish(&setup.key, &setup.policy_dir, &setup.bundles(), 30)?;
    }
    Ok(setup)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Viewer,
}

impl Role {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "admin" => Ok(Role::Admin),
            "viewer" => Ok(Role::Viewer),
            _ => Err("role must be admin or viewer".into()),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Viewer => "viewer",
        }
    }
}

/// Options for running the AgentTame Hub in server web deployment mode with authentication.
#[derive(Debug, Clone, Default)]
pub struct WebAuthOptions {
    pub web_mode: bool,
    pub admin_user: String,
    pub admin_password: Option<String>,
    pub auth_token: Option<String>,
    pub require_device_auth: bool,
}

fn default_iterations() -> u32 {
    PBKDF2_ITERATIONS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UserRecord {
    username: String,
    role: Role,
    salt: String,
    password_hash: String,
    #[serde(default = "default_iterations")]
    iterations: u32,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct AuthFile {
    #[serde(default)]
    users: Vec<UserRecord>,
}

#[derive(Debug, Clone)]
struct Session {
    username: String,
    role: Role,
    expires_ms: u64,
}

#[derive(Debug, Clone)]
struct AuthUser {
    username: String,
    role: Role,
}

struct AuthState {
    auth_path: Option<PathBuf>,
    users: Vec<UserRecord>,
    auth_token: Option<String>,
    sessions: BTreeMap<String, Session>,
    failures: BTreeMap<String, (u64, u32)>,
}

fn valid_username(u: &str) -> bool {
    !u.is_empty() && u.len() <= 64 && u.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
}

fn valid_password(p: &str) -> Result<(), String> {
    if p.is_empty() || p.len() > 1024 {
        Err("password must be 1 to 1024 characters".into())
    } else {
        Ok(())
    }
}

fn random_bytes(len: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; len];
    SystemRandom::new().fill(&mut buf).map_err(|_| "system randomness unavailable".to_string())?;
    Ok(buf)
}

fn generate_password() -> Result<String, String> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let bytes = random_bytes(16)?;
    Ok(bytes.into_iter().map(|b| ALPHABET[(b as usize) % ALPHABET.len()] as char).collect())
}

fn hash_password(password: &str) -> Result<(String, String, u32), String> {
    valid_password(password)?;
    let salt = random_bytes(16)?;
    let mut hash = [0u8; 32];
    let iters = NonZeroU32::new(PBKDF2_ITERATIONS).expect("non-zero iterations");
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, iters, &salt, password.as_bytes(), &mut hash);
    Ok((link::hex(&salt), link::hex(&hash), PBKDF2_ITERATIONS))
}

fn verify_password(user: &UserRecord, password: &str) -> bool {
    let Ok(salt) = link::unhex(&user.salt) else { return false };
    let Ok(expected) = link::unhex(&user.password_hash) else { return false };
    let Some(iters) = NonZeroU32::new(user.iterations.max(1)) else { return false };
    pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, iters, &salt, password.as_bytes(), &expected).is_ok()
}

fn dummy_verify(password: &str) {
    let iters = NonZeroU32::new(PBKDF2_ITERATIONS).expect("non-zero iterations");
    let _ = pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, iters, &[0u8; 16], password.as_bytes(), &[0u8; 32]);
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.sync_all().map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

fn load_auth_file(path: &Path) -> Result<AuthFile, String> {
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str::<AuthFile>(&text).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(AuthFile::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn save_auth_file(path: &Path, users: &[UserRecord]) -> Result<(), String> {
    let text = serde_json::to_string_pretty(&AuthFile { users: users.to_vec() }).map_err(|e| e.to_string())? + "\n";
    write_private(path, text.as_bytes())
}

fn upsert_user_record(users: &mut Vec<UserRecord>, username: &str, password: Option<&str>, role: Role) -> Result<(), String> {
    let username = username.trim();
    if !valid_username(username) {
        return Err("username must be 1-64 letters, digits, '-', '_', '.' or '@'".into());
    }
    if let Some(idx) = users.iter().position(|u| u.username == username) {
        if users[idx].role == Role::Admin && role != Role::Admin && users.iter().filter(|u| u.role == Role::Admin).count() <= 1 {
            return Err("cannot demote the last administrator".into());
        }
        if let Some(pw) = password.filter(|p| !p.is_empty()) {
            let (salt, password_hash, iterations) = hash_password(pw)?;
            users[idx].salt = salt;
            users[idx].password_hash = password_hash;
            users[idx].iterations = iterations;
        }
        users[idx].role = role;
    } else {
        let pw = password.filter(|p| !p.is_empty()).ok_or("password is required for a new user")?;
        let (salt, password_hash, iterations) = hash_password(pw)?;
        users.push(UserRecord { username: username.to_string(), role, salt, password_hash, iterations });
    }
    users.sort_by(|a, b| a.username.cmp(&b.username));
    Ok(())
}

fn remove_user_record(users: &mut Vec<UserRecord>, username: &str) -> Result<bool, String> {
    let Some(idx) = users.iter().position(|u| u.username == username) else {
        return Ok(false);
    };
    if users[idx].role == Role::Admin && users.iter().filter(|u| u.role == Role::Admin).count() <= 1 {
        return Err("cannot remove the last administrator".into());
    }
    users.remove(idx);
    Ok(true)
}

/// Offline CLI helper: creates or updates a console user in `<data_dir>/auth.json`.
pub fn set_user(data_dir: &Path, username: &str, password: &str, role: Role) -> Result<(), String> {
    valid_password(password)?;
    let path = data_dir.join("auth.json");
    let mut auth = load_auth_file(&path)?;
    upsert_user_record(&mut auth.users, username, Some(password), role)?;
    save_auth_file(&path, &auth.users)
}

/// Offline CLI helper: removes a console user from `<data_dir>/auth.json`. Returns `false` if not found.
pub fn remove_user(data_dir: &Path, username: &str) -> Result<bool, String> {
    let path = data_dir.join("auth.json");
    let mut auth = load_auth_file(&path)?;
    if !remove_user_record(&mut auth.users, username)? {
        return Ok(false);
    }
    save_auth_file(&path, &auth.users)?;
    Ok(true)
}

/// Offline CLI helper: lists console users from `<data_dir>/auth.json`.
pub fn list_users(data_dir: &Path) -> Result<Vec<(String, Role)>, String> {
    let auth = load_auth_file(&data_dir.join("auth.json"))?;
    Ok(auth.users.into_iter().map(|u| (u.username, u.role)).collect())
}

impl AuthState {
    fn init(setup: Option<&Setup>, opts: &WebAuthOptions) -> Result<(Self, bool, Option<(String, String)>), String> {
        let web_mode = opts.web_mode || opts.admin_password.is_some() || opts.auth_token.is_some();
        let auth_path = setup.map(|s| s.dir.join("auth.json"));
        let mut users = match &auth_path {
            Some(p) => load_auth_file(p)?.users,
            None => Vec::new(),
        };
        let auth_token = opts.auth_token.as_deref().map(str::trim).filter(|t| !t.is_empty()).map(str::to_string);
        let mut generated = None;
        if web_mode {
            let admin_user = if opts.admin_user.trim().is_empty() { "admin" } else { opts.admin_user.trim() };
            if let Some(pw) = opts.admin_password.as_deref() {
                upsert_user_record(&mut users, admin_user, Some(pw), Role::Admin)?;
                if let Some(p) = &auth_path {
                    save_auth_file(p, &users)?;
                }
            } else if users.is_empty() && auth_token.is_none() {
                let pw = generate_password()?;
                upsert_user_record(&mut users, admin_user, Some(&pw), Role::Admin)?;
                if let Some(p) = &auth_path {
                    save_auth_file(p, &users)?;
                }
                generated = Some((admin_user.to_string(), pw));
            }
        }
        Ok((
            AuthState { auth_path, users, auth_token, sessions: BTreeMap::new(), failures: BTreeMap::new() },
            web_mode,
            generated,
        ))
    }

    fn persist(&self) -> Result<(), String> {
        if let Some(p) = &self.auth_path {
            save_auth_file(p, &self.users)?;
        }
        Ok(())
    }

    fn prune_sessions(&mut self, now: u64) {
        self.sessions.retain(|_, s| s.expires_ms > now);
    }

    fn create_session(&mut self, username: &str, role: Role, now: u64) -> Result<String, String> {
        self.prune_sessions(now);
        while self.sessions.len() >= MAX_SESSIONS {
            let Some(oldest) = self.sessions.iter().min_by_key(|(_, s)| s.expires_ms).map(|(k, _)| k.clone()) else {
                break;
            };
            self.sessions.remove(&oldest);
        }
        let token = link::hex(&random_bytes(32)?);
        self.sessions.insert(token.clone(), Session { username: username.to_string(), role, expires_ms: now + SESSION_TTL_MS });
        Ok(token)
    }

    fn invalidate_user(&mut self, username: &str, keep_token: Option<&str>) {
        self.sessions.retain(|tok, s| s.username != username || keep_token == Some(tok.as_str()));
    }
}

#[derive(Default, Clone)]
struct DeviceSyncState {
    last_log_ms: u64,
    has_inventory: bool,
    force_resync: bool,
}

#[derive(Default)]
struct EvidenceSync {
    devices: BTreeMap<String, DeviceSyncState>,
    seen_keys: HashSet<String>,
}

fn record_dedup_key(device_id: &str, body: &Value) -> Option<String> {
    let keyed = if body["call"].is_object() {
        let ts = body["ts_ms"].as_u64().unwrap_or(0);
        let call_hash = &link::sha256_hex(body["call"].to_string().as_bytes())[..16];
        Some(format!("d:{device_id}:{ts}:{call_hash}"))
    } else if body["event"] == "tame.request" {
        body["request"]["id"].as_str().map(|id| format!("r:{device_id}:{id}"))
    } else {
        None
    };
    // Any other timestamped event (an inventory, say) is the same event when its content is: a cluster node reads the
    // evidence of the others, so what it already holds comes back to it and must not be kept twice.
    keyed.or_else(|| body["ts_ms"].is_u64().then(|| format!("c:{device_id}:{}", &link::sha256_hex(body.to_string().as_bytes())[..16])))
}

fn load_evidence_sync(path: &Path) -> EvidenceSync {
    let mut sync = EvidenceSync::default();
    let Ok(text) = fs::read_to_string(path) else { return sync };
    for line in text.lines() {
        let Ok(record) = serde_json::from_str::<Value>(line) else { continue };
        let dev = record["resource"]["device.id"].as_str().unwrap_or_default();
        if !dev.is_empty() {
            let ds = sync.devices.entry(dev.to_string()).or_default();
            if record["body"]["event"] == "tame.inventory" {
                ds.has_inventory = true;
            }
            if record["body"]["call"].is_object()
                && let Some(ts) = record["body"]["ts_ms"].as_u64()
            {
                ds.last_log_ms = ds.last_log_ms.max(ts);
            }
        }
        if let Some(k) = record_dedup_key(dev, &record["body"]) {
            sync.seen_keys.insert(k);
        }
    }
    sync
}

struct Cc {
    bundles: PathBuf,
    evidence: PathBuf,
    sink: Mutex<File>,
    /// Latest check-in per device. ponytail: in memory; PostgreSQL in production (design A.7).
    checkins: Mutex<BTreeMap<String, Value>>,
    /// Custom display names per device_id, stored in `<data_dir>/devices.json` when `--data` is set.
    device_names: Mutex<BTreeMap<String, String>>,
    sync: Mutex<EvidenceSync>,
    evidence_epoch: AtomicU64,
    port: u16,
    setup: Option<Setup>,
    /// One console edit or publish at a time: each reads, then writes, the policy folder or the bundle.
    edits: Mutex<()>,
    /// The console's preferences (theme and the like): in the data folder when there is one, else for this run.
    prefs: Mutex<Value>,
    web_mode: bool,
    auth: Mutex<AuthState>,
    initial_credentials: Option<(String, String)>,
    /// Local mode: the one-time key in the console URL's fragment (`#t=`). Loopback alone lets in every local process,
    /// the AI agents this console governs included; the key is only in this process and the window it opened.
    console_token: Option<String>,
    /// This node's place in a cluster of AgentTame Hubs, if it is in one (see `cluster`).
    cluster: cluster::Cluster,
    /// Fleet correlation & triage alerts (`FLT-*`).
    alerts: Mutex<crate::alerts::AlertStore>,
    /// Active kill switches: target ("*" | "group:<id>" | "<device_id>") -> {active, reason, by, updated_ms}.
    kill_switches: Mutex<BTreeMap<String, Value>>,
    /// Per-device last verified chain tip `(last_seq, last_hash)` + tamper flag.
    device_chains: Mutex<BTreeMap<String, (u64, String, bool)>>,
    /// AgentTame Hub admin audit log chain (`audit.jsonl`).
    audit_chain: Mutex<Option<crate::receipts::ChainState>>,
    audit_path: Option<PathBuf>,
    /// Latest SHADE-Arena evaluations reported by devices or run by the console.
    evaluations: Mutex<BTreeMap<String, Value>>,
    /// Channel v2 identity, token, challenge, replay, and E2E sealing state.
    channel: ChannelState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeviceIdentityRecord {
    device_id: String,
    pub_key: String,
    cert_id: String,
    os: String,
    enrolled_ms: u64,
    revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EnrollTokenRecord {
    token_hash: String,
    created_ms: u64,
    expires_ms: u64,
    max_uses: u32,
    used_count: u32,
    device_id: String,
    label: String,
    created_by: String,
    revoked: bool,
}

impl EnrollTokenRecord {
    fn usable(&self, now: u64, req_device_id: &str) -> bool {
        if self.revoked || now > self.expires_ms {
            return false;
        }
        if self.max_uses > 0 && self.used_count >= self.max_uses {
            return false;
        }
        self.device_id.is_empty() || self.device_id == req_device_id
    }
}

struct PendingChallenge {
    server_epk: channel::EphemeralKey,
    issued_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct SessionTicketPayload {
    sid: String,
    did: String,
    c2s: String,
    s2c: String,
    exp: u64,
}

struct VerifiedDevice {
    device_id: String,
    session_id: String,
    _k_c2s: [u8; 32],
    k_s2c: [u8; 32],
    client_nonce: String,
    method: String,
    path_and_query: String,
    encrypted_body: bool,
    _inner_content_type: String,
    plain_body: Vec<u8>,
}

struct ChannelState {
    signer: channel::Pkcs8Signer,
    hub_pub_hex: String,
    hub_pub_sha256: String,
    require_device_auth: bool,
    ticket_key: [u8; 32],
    replay: channel::ReplayCache,
    challenges: Mutex<BTreeMap<String, PendingChallenge>>,
    device_keys: Mutex<BTreeMap<String, DeviceIdentityRecord>>,
    enroll_tokens: Mutex<BTreeMap<String, EnrollTokenRecord>>,
    keys_path: Option<PathBuf>,
    tokens_path: Option<PathBuf>,
}

impl ChannelState {
    fn open(setup: Option<&Setup>, require_device_auth: bool) -> Result<Self, String> {
        let signer = match setup {
            Some(s) => channel::Pkcs8Signer::from_pkcs8(fs::read(&s.key).map_err(|e| format!("{}: {e}", s.key.display()))?)?,
            None => channel::Pkcs8Signer::from_pkcs8(channel::generate_p256_pkcs8()?)?,
        };
        let hub_pub_hex = signer.public_key_hex();
        let hub_pub_sha256 = channel::sha256_hex(&channel::unhex(&hub_pub_hex)?);
        let rand = channel::random_bytes(32)?;
        let mut ticket_key = [0u8; 32];
        ticket_key.copy_from_slice(&rand);
        let keys_path = setup.map(|s| s.dir.join("device_keys.json"));
        let tokens_path = setup.map(|s| s.dir.join("enroll_tokens.json"));
        let device_keys = keys_path
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|t| serde_json::from_str::<BTreeMap<String, DeviceIdentityRecord>>(&t).ok())
            .unwrap_or_default();
        let enroll_tokens = tokens_path
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|t| serde_json::from_str::<BTreeMap<String, EnrollTokenRecord>>(&t).ok())
            .unwrap_or_default();
        Ok(Self {
            signer,
            hub_pub_hex,
            hub_pub_sha256,
            require_device_auth,
            ticket_key,
            replay: channel::ReplayCache::new(channel::REPLAY_TTL_MS, channel::REPLAY_MAX_ENTRIES),
            challenges: Mutex::new(BTreeMap::new()),
            device_keys: Mutex::new(device_keys),
            enroll_tokens: Mutex::new(enroll_tokens),
            keys_path,
            tokens_path,
        })
    }

    fn save_device_keys(&self, map: &BTreeMap<String, DeviceIdentityRecord>) -> Result<(), String> {
        if let Some(p) = &self.keys_path {
            let txt = serde_json::to_string_pretty(map).map_err(|e| e.to_string())? + "\n";
            write_private(p, txt.as_bytes())?;
        }
        Ok(())
    }

    fn save_enroll_tokens(&self, map: &BTreeMap<String, EnrollTokenRecord>) -> Result<(), String> {
        if let Some(p) = &self.tokens_path {
            let txt = serde_json::to_string_pretty(map).map_err(|e| e.to_string())? + "\n";
            write_private(p, txt.as_bytes())?;
        }
        Ok(())
    }

    fn remove_device(&self, device_id: &str) -> Result<(), String> {
        let mut keys = lock(&self.device_keys);
        if keys.remove(device_id).is_some() {
            self.save_device_keys(&keys)?;
        }
        Ok(())
    }

    fn encode_ticket(&self, payload: &SessionTicketPayload) -> Result<String, String> {
        let env = channel::seal_bytes(
            &self.ticket_key,
            b"agenttame-ticket-v2",
            serde_json::to_string(payload).map_err(|e| e.to_string())?.as_bytes(),
        )?;
        let mut raw = channel::unhex(&env.iv)?;
        raw.extend_from_slice(&channel::b64_decode(&env.ct)?);
        Ok(channel::b64_encode(&raw).replace('+', "-").replace('/', "_").trim_end_matches('=').to_string())
    }

    fn decode_ticket(&self, token: &str, now: u64) -> Result<(String, String, [u8; 32], [u8; 32]), String> {
        let mut b64 = token.replace('-', "+").replace('_', "/");
        while !b64.len().is_multiple_of(4) {
            b64.push('=');
        }
        let raw = channel::b64_decode(&b64)?;
        if raw.len() < 12 + 16 {
            return Err("malformed session ticket".into());
        }
        let env = channel::SealedEnvelope {
            v: 2,
            iv: channel::hex(&raw[..12]),
            ct: channel::b64_encode(&raw[12..]),
        };
        let pt = channel::open_bytes(&self.ticket_key, b"agenttame-ticket-v2", &env)
            .map_err(|_| "invalid session ticket".to_string())?;
        let p: SessionTicketPayload = serde_json::from_slice(&pt).map_err(|_| "corrupt session ticket".to_string())?;
        if now > p.exp {
            return Err("session expired".into());
        }
        let c2s_v = channel::b64_decode(&p.c2s)?;
        let s2c_v = channel::b64_decode(&p.s2c)?;
        if c2s_v.len() != 32 || s2c_v.len() != 32 {
            return Err("invalid session ticket keys".into());
        }
        let mut k_c2s = [0u8; 32];
        let mut k_s2c = [0u8; 32];
        k_c2s.copy_from_slice(&c2s_v);
        k_s2c.copy_from_slice(&s2c_v);
        Ok((p.sid, p.did, k_c2s, k_s2c))
    }
}

pub struct Server {
    listener: TcpListener,
    addr: SocketAddr,
    cc: Arc<Cc>,
}

impl Server {
    pub fn new(listener: TcpListener, bundles: PathBuf, evidence: PathBuf, setup: Option<Setup>) -> io::Result<Server> {
        Self::with_options(listener, bundles, evidence, setup, WebAuthOptions::default()).map_err(io::Error::other)
    }

    pub fn with_options(listener: TcpListener, bundles: PathBuf, evidence: PathBuf, setup: Option<Setup>, opts: WebAuthOptions)
                        -> Result<Server, String> {
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let sink = Mutex::new(OpenOptions::new().create(true).append(true).open(&evidence).map_err(|e| e.to_string())?);
        let sync = Mutex::new(load_evidence_sync(&evidence));
        let prefs = setup.as_ref().and_then(|s| fs::read_to_string(s.dir.join("console.json")).ok()).and_then(|t| serde_json::from_str(&t).ok());
        let prefs = Mutex::new(prefs.map_or_else(|| json!({}), |p: Value| crate::ui::clean_prefs(&p)));
        let device_names = Mutex::new(setup.as_ref().map(|s| load_device_names(&s.dir.join("devices.json"))).unwrap_or_default());
        let (auth, web_mode, initial_credentials) = AuthState::init(setup.as_ref(), &opts)?;
        let console_token = if web_mode { None } else { Some(link::hex(&random_bytes(16)?)) };
        let cluster = cluster::Cluster::load(setup.as_ref());
        let alerts = Mutex::new(crate::alerts::AlertStore::open(setup.as_ref().map(|s| s.dir.join("alerts.json"))));
        let kill_switches = Mutex::new(
            setup
                .as_ref()
                .and_then(|s| fs::read_to_string(s.dir.join("kill_switches.json")).ok())
                .and_then(|t| serde_json::from_str::<BTreeMap<String, Value>>(&t).ok())
                .unwrap_or_default(),
        );
        let audit_path = setup.as_ref().map(|s| s.dir.join("audit.jsonl"));
        let audit_chain = Mutex::new(
            setup
                .as_ref()
                .zip(audit_path.as_ref())
                .and_then(|(s, ap)| crate::receipts::ChainState::open(&s.dir.join("audit"), ap).ok()),
        );
        let channel = ChannelState::open(setup.as_ref(), opts.require_device_auth)?;
        let cc = Arc::new(Cc {
            bundles,
            evidence,
            sink,
            checkins: Mutex::new(BTreeMap::new()),
            device_names,
            sync,
            // The start time, so a restart reads as a new epoch: a reader (the console, a cluster peer) holding an offset into
            // the file as it was before a pruning starts over, whatever the file has grown to since.
            evidence_epoch: AtomicU64::new(link::now_ms()),
            port: addr.port(),
            setup,
            edits: Mutex::new(()),
            prefs,
            web_mode,
            auth: Mutex::new(auth),
            initial_credentials,
            console_token,
            cluster,
            alerts,
            kill_switches,
            device_chains: Mutex::new(BTreeMap::new()),
            audit_chain,
            audit_path,
            evaluations: Mutex::new(BTreeMap::new()),
            channel,
        });
        Ok(Server { listener, addr, cc })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn web_mode(&self) -> bool {
        self.cc.web_mode
    }

    pub fn initial_credentials(&self) -> Option<(&str, &str)> {
        self.cc.initial_credentials.as_ref().map(|(u, p)| (u.as_str(), p.as_str()))
    }

    /// The console's address: loopback in local mode, or the bound address in web deployment mode.
    pub fn console(&self) -> String {
        let host = if self.cc.web_mode {
            if self.addr.ip().is_unspecified() { "0.0.0.0".into() } else { self.addr.ip().to_string() }
        } else if self.addr.ip().is_loopback() {
            self.addr.ip().to_string()
        } else {
            "127.0.0.1".into()
        };
        format!("http://{host}:{}/", self.addr.port())
    }

    /// The address to open the console at: in local mode with its one-time key in the fragment, which browsers never
    /// send to the server or in a Referer.
    pub fn console_url(&self) -> String {
        match &self.cc.console_token {
            Some(t) => format!("{}#t={t}", self.console()),
            None => self.console(),
        }
    }

    /// Serves until the process exits.
    pub fn run(self) {
        if self.cc.setup.is_some() {
            cluster::spawn(Arc::clone(&self.cc));
        }
        for conn in self.listener.incoming() {
            let Ok(conn) = conn else { continue };
            let cc = Arc::clone(&self.cc);
            thread::spawn(move || {
                let _ = handle(&conn, &cc);
            });
        }
    }
}

fn extract_token(req: &Request) -> Option<String> {
    if let Some(t) = req.header("x-tame-session").map(str::trim).filter(|s| !s.is_empty()) {
        return Some(t.to_string());
    }
    if let Some(auth) = req.header("authorization")
        && auth.len() >= 7
        && auth[..7].eq_ignore_ascii_case("bearer ")
    {
        let t = auth[7..].trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    for (_, val) in req.headers.iter().filter(|(k, _)| k == "cookie") {
        for part in val.split(';') {
            if let Some((k, v)) = part.trim().split_once('=')
                && k.trim() == SESSION_COOKIE
            {
                let t = v.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = digest::digest(&digest::SHA256, a);
    let hb = digest::digest(&digest::SHA256, b);
    let mut diff = 0u8;
    for (x, y) in ha.as_ref().iter().zip(hb.as_ref()) {
        diff |= x ^ y;
    }
    diff == 0 && a.len() == b.len()
}

fn authenticate(req: &Request, cc: &Cc) -> Option<AuthUser> {
    let token = extract_token(req)?;
    if let Some(key) = &cc.console_token {
        return ct_eq(token.as_bytes(), key.as_bytes()).then(|| AuthUser { username: "local".into(), role: Role::Admin });
    }
    let now = link::now_ms();
    let mut auth = lock(&cc.auth);
    auth.prune_sessions(now);
    if let Some(s) = auth.sessions.get(&token) {
        return Some(AuthUser { username: s.username.clone(), role: s.role });
    }
    if let Some(expected) = &auth.auth_token
        && ct_eq(token.as_bytes(), expected.as_bytes())
    {
        return Some(AuthUser { username: "token".into(), role: Role::Admin });
    }
    None
}

fn session_cookie_header(token: &str, max_age_secs: u64, req: &Request) -> String {
    let secure = req.header("x-forwarded-proto").is_some_and(|p| p.eq_ignore_ascii_case("https"));
    format!("{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_secs}{}", if secure { "; Secure" } else { "" })
}

fn handle(conn: &TcpStream, cc: &Cc) -> io::Result<()> {
    conn.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(conn);
    let req = http::read_request(&mut reader)?;
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/v1/hello") => return channel_hello(conn, cc),
        ("POST", "/v1/enroll") => return channel_enroll(conn, &mut reader, &req, cc),
        ("POST", "/v1/session") => return channel_session(conn, &mut reader, &req, cc),
        ("GET", "/v1/bundle") => return serve_bundle(conn, &req, cc),
        ("POST", "/v1/logs") => return receive_logs(conn, &mut reader, &req, cc),
        ("GET", path) if path.starts_with("/v1/skills/") => return serve_skill(conn, &req, &path["/v1/skills/".len()..], cc),
        // Other nodes of a cluster: answered anywhere the listener is reachable, on the cluster's shared secret alone.
        ("POST", "/v1/cluster/join" | "/v1/cluster/sync" | "/v1/cluster/leave") | ("GET", "/v1/cluster/evidence") => {
            return cluster::serve(conn, &mut reader, &req, cc);
        }
        _ => {}
    }
    if !cc.web_mode {
        // Local development/desktop mode trusts loopback only.
        let local = conn.peer_addr().is_ok_and(|a| a.ip().is_loopback()) && req.host_is_loopback(cc.port);
        if !local {
            return http::json(conn, "403 Forbidden", &json!({"error": "the development console only answers on loopback"}));
        }
    }
    if req.method == "GET"
        && let Some((name, body)) = ASSETS.iter().find(|(name, _)| *name == req.path)
    {
        return http::asset(conn, name, body);
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/auth/session") => return handle_session(conn, &req, cc),
        ("POST", "/api/auth/login") => return handle_login(conn, &mut reader, &req, cc),
        ("POST", "/api/auth/logout") => return handle_logout(conn, &mut reader, &req, cc),
        _ => {}
    }
    if !req.path.starts_with("/api/") {
        return http::respond(conn, "404 Not Found", &[], b"");
    }
    // Read POST body before answering auth/CSRF failures so TCP resets never drop the JSON error.
    let body = if req.method == "POST" {
        match http::read_body(&mut reader, &req, MAX_DRAFT) {
            Ok(b) => Some(b),
            Err(_) => return http::json(conn, "413 Payload Too Large", &json!({"error": "request too large"})),
        }
    } else {
        None
    };
    let Some(caller) = authenticate(&req, cc) else {
        let error = if cc.web_mode { "authentication required" } else { LOCAL_KEY_NEEDED };
        return http::json(conn, "401 Unauthorized", &json!({"error": error, "auth_required": true}));
    };
    if req.method == "POST" && req.header("x-tame-console") != Some("1") {
        let msg = match req.path.as_str() {
            "/api/draft" | "/api/publish" => "policy changes come from the console only",
            "/api/skills" => "skills are imported from the console only",
            "/api/requests" | "/api/requests/new" => "requests are answered and made from the console only",
            "/api/devices/names" => "device names are changed from the console only",
            "/api/devices/remove" => "devices are removed from the console only",
            _ => "these actions come from the console only",
        };
        return http::json(conn, "403 Forbidden", &json!({"error": msg}));
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/api/draft" | "/api/publish") => {
            if caller.role != Role::Admin {
                return http::json(conn, "403 Forbidden", &json!({"error": "administrator role required"}));
            }
            record_audit(cc, &caller.username, if req.path == "/api/publish" { "policy.publish" } else { "policy.draft" }, "policy", json!({}));
            change_policy(conn, body.as_deref().unwrap_or(&[]), &req, cc)
        }
        ("POST", "/api/prefs" | "/api/export") => console_action(conn, body.as_deref().unwrap_or(&[]), &req, cc),
        ("POST", "/api/sync") => handle_sync(conn, body.as_deref().unwrap_or(&[]), cc),
        ("POST", "/api/devices/kill-switch") => {
            if caller.role != Role::Admin {
                return http::json(conn, "403 Forbidden", &json!({"error": "administrator role required"}));
            }
            handle_device_kill_switch(conn, body.as_deref().unwrap_or(&[]), &caller, cc)
        }
        ("GET", "/api/kill-switches") => http::json(conn, "200 OK", &json!({"kill_switches": *lock(&cc.kill_switches)})),
        ("GET", "/api/alerts") => {
            let sev = req.param("severity");
            let status = req.param("status");
            let a = lock(&cc.alerts);
            http::json(conn, "200 OK", &json!({"alerts": a.list(sev.as_deref(), status.as_deref()), "summary": a.summary()}))
        }
        ("POST", "/api/alerts") => handle_update_alert(conn, body.as_deref().unwrap_or(&[]), &caller, cc),
        ("GET", "/api/sessions") => http::json(conn, "200 OK", &build_sessions_summary(&cc.evidence)),
        ("GET", "/api/honeytokens") => http::json(conn, "200 OK", &build_honeytokens_summary(&cc.evidence)),
        ("GET", "/api/evaluations") => http::json(conn, "200 OK", &json!({"evaluations": *lock(&cc.evaluations)})),
        ("POST", "/api/evaluations") => handle_run_evaluation(conn, cc),
        ("GET", "/api/compliance") => {
            let fw = req.param("framework").unwrap_or_else(|| "nist_ai_rmf".into());
            http::json(conn, "200 OK", &compute_compliance(cc, &fw))
        }
        ("GET", "/api/audit") => http::json(conn, "200 OK", &read_audit(cc)),
        ("POST", "/api/devices/names") => {
            if caller.role != Role::Admin {
                return http::json(conn, "403 Forbidden", &json!({"error": "administrator role required"}));
            }
            rename_device(conn, body.as_deref().unwrap_or(&[]), cc)
        }
        ("POST", "/api/devices/remove") => {
            if caller.role != Role::Admin {
                return http::json(conn, "403 Forbidden", &json!({"error": "administrator role required"}));
            }
            record_audit(cc, &caller.username, "device.remove", "device", json!({}));
            remove_device(conn, body.as_deref().unwrap_or(&[]), cc)
        }
        ("POST", "/api/skills") => {
            if caller.role != Role::Admin {
                return http::json(conn, "403 Forbidden", &json!({"error": "administrator role required"}));
            }
            import_skill(conn, body.as_deref().unwrap_or(&[]), cc)
        }
        ("POST", "/api/requests") => {
            if caller.role != Role::Admin {
                return http::json(conn, "403 Forbidden", &json!({"error": "administrator role required"}));
            }
            decide_request(conn, body.as_deref().unwrap_or(&[]), cc)
        }
        ("POST", "/api/requests/new") => make_request(conn, body.as_deref().unwrap_or(&[]), &caller, cc),
        ("GET", "/api/cluster") => http::json(conn, "200 OK", &cluster::status(cc, caller.role == Role::Admin)),
        ("POST", "/api/cluster/create" | "/api/cluster/join" | "/api/cluster/leave" | "/api/cluster/sync") => {
            if caller.role != Role::Admin {
                return http::json(conn, "403 Forbidden", &json!({"error": "administrator role required"}));
            }
            cluster::act(conn, &req.path, body.as_deref().unwrap_or(&[]), cc)
        }
        ("POST", "/api/auth/users") => {
            if caller.role != Role::Admin {
                return http::json(conn, "403 Forbidden", &json!({"error": "administrator role required"}));
            }
            manage_users(conn, body.as_deref().unwrap_or(&[]), cc)
        }
        // Anyone signed in with a password changes their own; it takes the current one.
        ("POST", "/api/auth/password") => change_password(conn, body.as_deref().unwrap_or(&[]), &req, &caller, cc),
        ("GET", "/api/auth/users") => {
            if caller.role != Role::Admin {
                return http::json(conn, "403 Forbidden", &json!({"error": "administrator role required"}));
            }
            let auth = lock(&cc.auth);
            let users: Vec<Value> = auth.users.iter().map(|u| json!({"username": u.username, "role": u.role.as_str()})).collect();
            http::json(conn, "200 OK", &json!({"users": users, "editable": cc.setup.is_some(), "token_auth": auth.auth_token.is_some()}))
        }
        ("GET", "/api/evidence") => {
            let after = req.param("after").and_then(|v| v.parse().ok()).unwrap_or(0);
            let req_epoch = req.param("epoch").and_then(|v| v.parse().ok());
            let current_epoch = cc.evidence_epoch.load(Ordering::Acquire);
            http::json(conn, "200 OK", &evidence_since(&cc.evidence, after, req_epoch, current_epoch))
        }
        ("GET", "/api/enroll-tokens") => {
            if caller.role != Role::Admin {
                return http::json(conn, "403 Forbidden", &json!({"error": "administrator role required"}));
            }
            channel_list_tokens(conn, cc)
        }
        ("POST", "/api/enroll-tokens") => {
            if caller.role != Role::Admin {
                return http::json(conn, "403 Forbidden", &json!({"error": "administrator role required"}));
            }
            record_audit(cc, &caller.username, "enroll_token.create", "enroll_tokens", json!({}));
            channel_create_token(conn, body.as_deref().unwrap_or(&[]), &caller, cc)
        }
        ("POST", "/api/enroll-tokens/revoke") => {
            if caller.role != Role::Admin {
                return http::json(conn, "403 Forbidden", &json!({"error": "administrator role required"}));
            }
            record_audit(cc, &caller.username, "enroll_token.revoke", "enroll_tokens", json!({}));
            channel_revoke_token(conn, body.as_deref().unwrap_or(&[]), cc)
        }
        ("GET", "/api/devices/identities") => channel_list_identities(conn, cc),
        ("POST", "/api/devices/revoke") => {
            if caller.role != Role::Admin {
                return http::json(conn, "403 Forbidden", &json!({"error": "administrator role required"}));
            }
            record_audit(cc, &caller.username, "device.revoke", "device", json!({}));
            channel_revoke_identity(conn, body.as_deref().unwrap_or(&[]), cc)
        }
        ("GET", "/api/devices") => {
            let names = lock(&cc.device_names).clone();
            let ks = lock(&cc.kill_switches).clone();
            let chains = lock(&cc.device_chains).clone();
            let bundle_rev = current_bundle(&cc.bundles).map_or(0, |b| b.revision);
            let bundle_data = current_bundle(&cc.bundles).map(|b| b.data).unwrap_or(Value::Null);
            let now_ms = link::now_ms();
            let list: Vec<Value> = lock(&cc.checkins)
                .values()
                .cloned()
                .map(|mut d| {
                    let id = d["device_id"].as_str().map(str::to_string).unwrap_or_default();
                    let isolated = device_kill_switch_active(&ks, &bundle_data, &id);
                    let tampered = chains.get(&id).is_some_and(|(_, _, bad)| *bad);
                    let last_seen = d["last_seen_ms"].as_u64().unwrap_or(0);
                    let rev = d["revision"].as_u64().unwrap_or(0);
                    let health = if isolated {
                        "isolated"
                    } else if tampered {
                        "tampered"
                    } else if now_ms.saturating_sub(last_seen) > 300_000 {
                        "offline"
                    } else if bundle_rev > 0 && rev < bundle_rev {
                        "degraded"
                    } else {
                        "healthy"
                    };
                    if let Some(obj) = d.as_object_mut() {
                        if let Some(name) = names.get(&id) {
                            obj.insert("name".into(), json!(name));
                        }
                        obj.insert("health".into(), json!(health));
                        obj.insert("isolated".into(), json!(isolated));
                        obj.insert("tampered".into(), json!(tampered));
                    }
                    d
                })
                .collect();
            http::json(conn, "200 OK", &Value::Array(list))
        }
        ("GET", "/api/devices/names") => http::json(conn, "200 OK", &json!({"names": *lock(&cc.device_names)})),
        ("GET", "/api/bundle") => match bundle_summary(cc) {
            Some(b) => http::json(conn, "200 OK", &b),
            None => http::json(conn, "404 Not Found", &json!({"error": "no bundle published yet"})),
        },
        ("GET", "/api/draft") => http::json(conn, "200 OK", &draft(cc, caller.role)),
        ("GET", "/api/requests") => http::json(conn, "200 OK", &json!({"decided": read_decided(cc.setup.as_ref())})),
        ("GET", "/api/prefs") => http::json(conn, "200 OK", &lock(&cc.prefs)),
        _ => http::respond(conn, "404 Not Found", &[], b""),
    }
}

/// What a local console without its key is told (see `Cc::console_token`).
const LOCAL_KEY_NEEDED: &str = "open the console from the AgentTame Hub app, or at the address tamehub serve printed (it ends in #t=…)";

fn handle_session(conn: &TcpStream, req: &Request, cc: &Cc) -> io::Result<()> {
    let mode = if cc.web_mode { "web" } else { "local" };
    let user = authenticate(req, cc).map(|u| json!({"username": u.username, "role": u.role.as_str()}));
    http::json(conn, "200 OK", &json!({"auth_required": true, "authenticated": user.is_some(), "mode": mode, "user": user}))
}

fn handle_login(conn: &TcpStream, reader: &mut BufReader<&TcpStream>, req: &Request, cc: &Cc) -> io::Result<()> {
    let Ok(body) = http::read_body(reader, req, MAX_DRAFT) else {
        return http::json(conn, "413 Payload Too Large", &json!({"error": "request too large"}));
    };
    if req.header("x-tame-console") != Some("1") {
        return http::json(conn, "403 Forbidden", &json!({"error": "sign-in requests come from the console only"}));
    }
    if !cc.web_mode {
        return http::json(conn, "409 Conflict", &json!({"error": "authentication is only used in server web mode"}));
    }
    let ip = conn.peer_addr().map_or_else(|_| "unknown".into(), |a| a.ip().to_string());
    let now = link::now_ms();
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    let username = body["username"].as_str().unwrap_or_default().trim();
    let password = body["password"].as_str().unwrap_or_default();

    let matched = {
        let mut auth = lock(&cc.auth);
        auth.failures.retain(|_, (ts, _)| now.saturating_sub(*ts) < LOGIN_WINDOW_MS);
        if let Some((ts, count)) = auth.failures.get(&ip)
            && now.saturating_sub(*ts) < LOGIN_WINDOW_MS
            && *count >= MAX_LOGIN_FAILURES
        {
            return http::json(conn, "429 Too Many Requests", &json!({"error": "too many failed sign-in attempts; try again later"}));
        }
        // Counted as a failure until it succeeds, so attempts sent at once cannot all slip under the limit.
        if auth.failures.len() >= MAX_LOGIN_IPS && !auth.failures.contains_key(&ip) {
            auth.failures.clear();
        }
        let entry = auth.failures.entry(ip.clone()).or_insert((now, 0));
        entry.1 += 1;
        auth.users.iter().find(|u| u.username == username).cloned()
    };
    // PBKDF2 takes tens of milliseconds: outside the lock that every authenticated request takes.
    let ok = match &matched {
        Some(u) => verify_password(u, password),
        None => {
            dummy_verify(password);
            false
        }
    };
    let mut auth = lock(&cc.auth);
    // The account must still be the one checked: removed or given a new password meanwhile, this sign-in fails.
    let current = matched.filter(|m| ok && auth.users.iter().any(|u| u.username == m.username && u.password_hash == m.password_hash));
    let Some(user) = current else {
        return http::json(conn, "401 Unauthorized", &json!({"error": "invalid username or password"}));
    };
    auth.failures.remove(&ip);
    let token = match auth.create_session(&user.username, user.role, now) {
        Ok(t) => t,
        Err(e) => return http::json(conn, "500 Internal Server Error", &json!({"error": e})),
    };
    let cookie = session_cookie_header(&token, SESSION_TTL_MS / 1000, req);
    http::json_with_headers(
        conn,
        "200 OK",
        &[("set-cookie", &cookie)],
        &json!({"ok": true, "token": token, "user": {"username": user.username, "role": user.role.as_str()}}),
    )
}

fn handle_logout(conn: &TcpStream, reader: &mut BufReader<&TcpStream>, req: &Request, cc: &Cc) -> io::Result<()> {
    let Ok(_) = http::read_body(reader, req, MAX_DRAFT) else {
        return http::json(conn, "413 Payload Too Large", &json!({"error": "request too large"}));
    };
    if req.header("x-tame-console") != Some("1") {
        return http::json(conn, "403 Forbidden", &json!({"error": "sign-out requests come from the console only"}));
    }
    if let Some(token) = extract_token(req) {
        lock(&cc.auth).sessions.remove(&token);
    }
    let cookie = session_cookie_header("", 0, req);
    http::json_with_headers(conn, "200 OK", &[("set-cookie", &cookie)], &json!({"ok": true}))
}

fn manage_users(conn: &TcpStream, body: &[u8], cc: &Cc) -> io::Result<()> {
    if !cc.web_mode {
        return http::json(conn, "409 Conflict", &json!({"error": "user management is only used in server web mode"}));
    }
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let action = body["action"].as_str().unwrap_or_default();
    let username = body["username"].as_str().unwrap_or_default().trim();
    let mut auth = lock(&cc.auth);
    let _one_at_a_time = lock(&cc.edits);
    let res = match action {
        "set" => Role::parse(body["role"].as_str().unwrap_or("viewer")).and_then(|role| {
            let password = body["password"].as_str();
            upsert_user_record(&mut auth.users, username, password, role)?;
            auth.persist()?;
            auth.invalidate_user(username, None);
            Ok(json!({"ok": true}))
        }),
        "delete" => remove_user_record(&mut auth.users, username).and_then(|removed| {
            if !removed {
                return Err(format!("user {username:?} not found"));
            }
            auth.persist()?;
            auth.invalidate_user(username, None);
            Ok(json!({"ok": true}))
        }),
        _ => Err("action must be set or delete".into()),
    };
    match res {
        Ok(v) => http::json(conn, "200 OK", &v),
        Err(e) => http::json(conn, "400 Bad Request", &json!({"error": e})),
    }
}

fn change_password(conn: &TcpStream, body: &[u8], req: &Request, caller: &AuthUser, cc: &Cc) -> io::Result<()> {
    if !cc.web_mode {
        return http::json(conn, "409 Conflict", &json!({"error": "password changes are only used in server web mode"}));
    }
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let current = body["current_password"].as_str().unwrap_or_default();
    let new_pw = body["new_password"].as_str().unwrap_or_default();
    let current_token = extract_token(req);
    let mut auth = lock(&cc.auth);
    let _one_at_a_time = lock(&cc.edits);
    let Some(idx) = auth.users.iter().position(|u| u.username == caller.username) else {
        return http::json(conn, "400 Bad Request", &json!({"error": "this session has no password-backed user account"}));
    };
    if !verify_password(&auth.users[idx], current) {
        return http::json(conn, "400 Bad Request", &json!({"error": "current password is incorrect"}));
    }
    let res = hash_password(new_pw).and_then(|(salt, password_hash, iterations)| {
        auth.users[idx].salt = salt;
        auth.users[idx].password_hash = password_hash;
        auth.users[idx].iterations = iterations;
        auth.persist()?;
        auth.invalidate_user(&caller.username, current_token.as_deref());
        Ok(json!({"ok": true}))
    });
    match res {
        Ok(v) => http::json(conn, "200 OK", &v),
        Err(e) => http::json(conn, "400 Bad Request", &json!({"error": e})),
    }
}

/// The console's changes to the policy folder: `/api/draft` saves the edited data, `/api/publish` signs the folder
/// as the next revision.
fn change_policy(conn: &TcpStream, body: &[u8], req: &Request, cc: &Cc) -> io::Result<()> {
    let Some(setup) = &cc.setup else {
        return http::json(conn, "409 Conflict", &json!({"error": "this AgentTame Hub has no policy folder to edit: start it with --data DIR"}));
    };
    let _one_at_a_time = lock(&cc.edits);
    let done = if req.path == "/api/draft" {
        serde_json::from_slice::<Value>(body)
            .map_err(|e| e.to_string())
            .and_then(|b| save_draft(&setup.policy_dir, &b["data"]))
            .map(|()| json!({"ok": true}))
    } else {
        publish(&setup.key, &setup.policy_dir, &cc.bundles, 30).map(|(revision, sha256)| json!({"revision": revision, "sha256": sha256}))
    };
    match done {
        Ok(v) => http::json(conn, "200 OK", &v),
        Err(e) => http::json(conn, "400 Bad Request", &json!({"error": e})),
    }
}

/// What the console has decided about workstations' requests, newest last: `{device, id, status, scope, ts_ms}`, status
/// approved, blocked or dismissed. Kept in the data folder rather than the evidence: evidence is what devices say (and
/// anything that can reach `/v1/logs` can say anything), this is what an administrator says.
fn read_decided(setup: Option<&Setup>) -> Vec<Value> {
    let text = setup.and_then(|s| fs::read_to_string(s.dir.join("requests.json")).ok());
    text.and_then(|t| serde_json::from_str::<Value>(&t).ok()).and_then(|v| v["decided"].as_array().cloned()).unwrap_or_default()
}

/// `POST /api/requests` `{device, id, status, scope}`: the console records its answer to one request. The policy change
/// itself is saved in the draft like any other, so this only keeps the request from being asked about again.
fn decide_request(conn: &TcpStream, body: &[u8], cc: &Cc) -> io::Result<()> {
    let Some(setup) = &cc.setup else {
        return http::json(conn, "409 Conflict", &json!({"error": "this AgentTame Hub has no data folder to keep answers in: start it with --data DIR"}));
    };
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let (device, id) = (body["device"].as_str().unwrap_or_default(), body["id"].as_str().unwrap_or_default());
    let status = body["status"].as_str().filter(|s| matches!(*s, "approved" | "blocked" | "dismissed"));
    let scope = body["scope"].as_str().filter(|s| matches!(*s, "device" | "group" | "fleet")).unwrap_or_default();
    let Some(status) = status.filter(|_| device_id_ok(device) && id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit())) else {
        return http::json(conn, "400 Bad Request", &json!({"error": "an answer names a device, a request id, and approved, blocked or dismissed"}));
    };
    let _one_at_a_time = lock(&cc.edits);
    let mut list = read_decided(Some(setup));
    list.retain(|d| !(d["device"] == device && d["id"] == id));
    list.push(json!({"device": device, "id": id, "status": status, "scope": scope, "ts_ms": link::now_ms()}));
    list.drain(..list.len().saturating_sub(MAX_DECIDED));
    let saved = link::write_atomic(&setup.dir.join("requests.json"), json!({"decided": list}).to_string().as_bytes());
    match saved {
        Ok(()) => http::json(conn, "200 OK", &json!({"ok": true})),
        Err(e) => http::json(conn, "500 Internal Server Error", &json!({"error": e.to_string()})),
    }
}

/// The "device" a request made in the console comes from, in evidence and in the answers kept for it.
const CONSOLE_DEVICE: &str = "console";

/// `POST /api/requests/new` `{kind, agent, name, reason}`: anyone signed in, viewers too, asks for an MCP server or a
/// skill. It joins the inbox as a `tame.request` from [`CONSOLE_DEVICE`], checked like a workstation's against the
/// published policy's AIs, for an administrator to answer there.
fn make_request(conn: &TcpStream, body: &[u8], caller: &AuthUser, cc: &Cc) -> io::Result<()> {
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let catalog = current_bundle(&cc.bundles).map_or(Value::Null, |b| b.data["agents"].clone());
    let mut request = match crate::requests::check(&body, &catalog) {
        Ok(r) => r,
        Err(e) => return http::json(conn, "400 Bad Request", &json!({"error": e})),
    };
    let now = link::now_ms();
    let key = format!("{now}:{}:{}:{}:{}", caller.username, request["kind"], request["agent"], request["name"]);
    request["id"] = json!(&link::sha256_hex(key.as_bytes())[..16]);
    request["by"] = json!(caller.username);
    let record = json!({"received_ms": now, "resource": {"device.id": CONSOLE_DEVICE}, "body": {"event": "tame.request", "ts_ms": now, "request": request}});
    // Straight to the file, not `ingest_records`: the console is not a device to resync. Its key is noted so a cluster
    // peer handing the record back is not kept twice.
    if let Some(key) = record_dedup_key(CONSOLE_DEVICE, &record["body"]) {
        lock(&cc.sync).seen_keys.insert(key);
    }
    match writeln!(lock(&cc.sink), "{record}") {
        Ok(()) => http::json(conn, "200 OK", &json!({"ok": true})),
        Err(e) => http::json(conn, "500 Internal Server Error", &json!({"error": e.to_string()})),
    }
}

/// `POST /api/devices/names` `{device_id, name}`: sets or clears a device's custom display name in the AgentTame Hub.
fn rename_device(conn: &TcpStream, body: &[u8], cc: &Cc) -> io::Result<()> {
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let device_id = body["device_id"].as_str().unwrap_or_default().trim();
    if !device_id_ok(device_id) {
        return http::json(conn, "400 Bad Request", &json!({"error": "device_id is not valid"}));
    }
    let name = match body.get("name") {
        None | Some(Value::Null) => "",
        Some(Value::String(s)) => s.trim(),
        _ => return http::json(conn, "400 Bad Request", &json!({"error": "device name must be text"})),
    };
    if !name.is_empty()
        && let Err(e) = valid_device_name(name)
    {
        return http::json(conn, "400 Bad Request", &json!({"error": e}));
    }
    let _one_at_a_time = lock(&cc.edits);
    let mut names = lock(&cc.device_names);
    if !name.is_empty() && !names.contains_key(device_id) && names.len() >= MAX_DEVICES {
        return http::json(conn, "400 Bad Request", &json!({"error": "too many named devices"}));
    }
    let mut next = names.clone();
    if name.is_empty() {
        next.remove(device_id);
    } else {
        next.insert(device_id.to_string(), name.to_string());
    }
    if let Some(setup) = &cc.setup
        && let Err(e) = save_device_names(&setup.dir.join("devices.json"), &next)
    {
        return http::json(conn, "500 Internal Server Error", &json!({"error": e}));
    }
    *names = next;
    http::json(
        conn,
        "200 OK",
        &json!({"ok": true, "device_id": device_id, "name": (!name.is_empty()).then_some(name), "names": &*names}),
    )
}

/// Drops the device's records received up to `until_ms` (`u64::MAX`: all of them): a removal elsewhere in a cluster
/// leaves what the device reported after it.
fn prune_device_evidence(path: &Path, device_id: &str, until_ms: u64) -> Result<usize, String> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut kept = Vec::new();
    let mut removed = 0usize;
    for line in text.lines() {
        if let Ok(record) = serde_json::from_str::<Value>(line)
            && record["resource"]["device.id"].as_str() == Some(device_id)
            && record["received_ms"].as_u64().unwrap_or(0) <= until_ms
        {
            removed += 1;
            continue;
        }
        kept.push(line);
    }
    if removed > 0 {
        let mut out = kept.join("\n");
        if !kept.is_empty() {
            out.push('\n');
        }
        link::write_atomic(path, out.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(removed)
}

fn prune_device_from_draft_value(data: &mut Value, device_id: &str) -> bool {
    let mut changed = false;
    if let Some(root) = data.as_object_mut() {
        for key in ["workstations", "assignments"] {
            if let Some(map) = root.get_mut(key).and_then(Value::as_object_mut)
                && map.remove(device_id).is_some()
            {
                changed = true;
                if map.is_empty() {
                    root.remove(key);
                }
            }
        }
        if let Some(groups) = root.get_mut("groups").and_then(Value::as_object_mut) {
            for group in groups.values_mut() {
                if let Some(devices) = group.get_mut("devices").and_then(Value::as_array_mut) {
                    let before = devices.len();
                    devices.retain(|d| d.as_str() != Some(device_id));
                    if devices.len() != before {
                        changed = true;
                    }
                }
            }
        }
    }
    changed
}

/// `POST /api/devices/remove` `{device_id}`: removes a device's check-in, stored evidence/inventory/requests,
/// custom display name, decided requests, and draft policy membership or overrides.
fn remove_device(conn: &TcpStream, body: &[u8], cc: &Cc) -> io::Result<()> {
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let device_id = body["device_id"].as_str().unwrap_or_default().trim();
    if !device_id_ok(device_id) {
        return http::json(conn, "400 Bad Request", &json!({"error": "device_id is not valid"}));
    }
    let _one_at_a_time = lock(&cc.edits);
    match purge_device(cc, device_id, u64::MAX) {
        Ok(done) => {
            cc.cluster.note_removed(device_id); // the rest of a cluster removes it too
            http::json(conn, "200 OK", &done)
        }
        Err(e) => http::json(conn, "500 Internal Server Error", &json!({"error": e})),
    }
}

/// Removes everything this node keeps for a device: its check-in, the evidence it reported up to `until_ms`, its name,
/// the answers to its requests and its place in the draft policy. The caller holds `cc.edits`.
fn purge_device(cc: &Cc, device_id: &str, until_ms: u64) -> Result<Value, String> {
    let removed_evidence = {
        let mut sink = lock(&cc.sink);
        let mut sync = lock(&cc.sync);
        let _ = sink.flush();
        let removed = prune_device_evidence(&cc.evidence, device_id, until_ms)?;
        if removed > 0 {
            *sink = OpenOptions::new().create(true).append(true).open(&cc.evidence).map_err(|e| format!("{}: {e}", cc.evidence.display()))?;
            *sync = load_evidence_sync(&cc.evidence);
            cc.evidence_epoch.fetch_add(1, Ordering::Release);
        } else {
            sync.devices.remove(device_id);
        }
        removed
    };
    let removed_checkin = lock(&cc.checkins).remove(device_id).is_some();
    cc.channel.remove_device(device_id)?;
    let names_snapshot = {
        let mut names = lock(&cc.device_names);
        if names.contains_key(device_id) {
            let mut next = names.clone();
            next.remove(device_id);
            if let Some(setup) = &cc.setup {
                save_device_names(&setup.dir.join("devices.json"), &next)?;
            }
            *names = next;
        }
        names.clone()
    };
    let mut draft_changed = false;
    if let Some(setup) = &cc.setup {
        let mut decided = read_decided(Some(setup));
        let before = decided.len();
        decided.retain(|d| d["device"].as_str() != Some(device_id));
        if decided.len() != before {
            link::write_atomic(&setup.dir.join("requests.json"), json!({"decided": decided}).to_string().as_bytes()).map_err(|e| e.to_string())?;
        }
        let data_path = setup.policy_dir.join("data.json");
        if data_path.exists() {
            let data = fs::read_to_string(&data_path)
                .map_err(|e| e.to_string())
                .and_then(|s| serde_json::from_str::<Value>(&s).map_err(|e| e.to_string()))
                .map_err(|e| format!("{}: {e}", data_path.display()))?;
            let mut next = data;
            if prune_device_from_draft_value(&mut next, device_id) {
                save_draft(&setup.policy_dir, &next)?;
                draft_changed = true;
            }
        }
    }
    Ok(json!({
        "ok": true,
        "device_id": device_id,
        "removed_checkin": removed_checkin,
        "removed_evidence": removed_evidence,
        "draft_changed": draft_changed,
        "names": names_snapshot,
    }))
}

/// Imports a skill folder on this computer (`{"path": .., "name": ..}`) into the skill library: its package is stored
/// where devices fetch it, and the library entry for the draft comes back (the console saves it with the rest, so it is
/// checked and published like every other change).
fn import_skill(conn: &TcpStream, body: &[u8], cc: &Cc) -> io::Result<()> {
    if cc.setup.is_none() {
        return http::json(conn, "409 Conflict", &json!({"error": "this AgentTame Hub has no policy folder to edit: start it with --data DIR"}));
    }
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let _one_at_a_time = lock(&cc.edits);
    let done = crate::skills::import(body["path"].as_str().unwrap_or_default(), body["name"].as_str()).and_then(|i| store_package(&cc.bundles, &i));
    match done {
        Ok(v) => http::json(conn, "200 OK", &v),
        Err(e) => http::json(conn, "400 Bad Request", &json!({"error": e})),
    }
}

/// Keeps a skill package in `bundles`, where devices fetch it (`GET /v1/skills/<sha256>`); returns its library entry.
fn store_package(bundles: &Path, i: &crate::skills::Imported) -> Result<Value, String> {
    let path = crate::skills::package_path(bundles, &i.sha256);
    fs::create_dir_all(path.parent().unwrap_or(bundles)).map_err(|e| e.to_string())?;
    link::write_atomic(&path, &i.package).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(json!({"name": i.name, "sha256": i.sha256, "size": i.size, "files": i.files, "description": i.description}))
}

/// `tamehub skills fetch`: the skill in folder `path` of a trusted source at `commit` (see `skills::from_source`), kept in
/// `bundles` as an imported folder is; its library entry comes back with where it came from (`origin`).
pub fn import_from_source(bundles: &Path, source: &str, commit: &str, path: &str) -> Result<Value, String> {
    let (skill, origin) = crate::skills::from_source(source, commit, path, &mut crate::skills::download)?;
    let mut entry = store_package(bundles, &skill)?;
    entry["origin"] = origin;
    Ok(entry)
}

/// A skill package, by the hash a signed bundle names. The bytes are served as stored, so the hash covers what is sent,
/// and a device that checks it needs no trust in this server.
fn serve_skill(conn: &TcpStream, req: &Request, sha256: &str, cc: &Cc) -> io::Result<()> {
    let pq = full_path_and_query(req);
    let verified = match authenticate_device_request("GET", &pq, req, b"", cc) {
        Ok(v) => v,
        Err((status, msg)) => return http::json(conn, status, &json!({"error": msg})),
    };
    match crate::skills::is_sha256(sha256).then(|| fs::read(crate::skills::package_path(&cc.bundles, sha256))) {
        Some(Ok(bytes)) => finish_device_response(
            conn,
            "200 OK",
            verified.as_ref(),
            &[("content-type", "application/json"), ("cache-control", "immutable")],
            &bytes,
            cc,
        ),
        _ => finish_device_response(conn, "404 Not Found", verified.as_ref(), &[], b"no such skill package", cc),
    }
}

/// The console's own actions: `/api/prefs` saves its preferences, `/api/export` saves or returns the evidence since `since_ms`
/// (optionally of one `device`) as CSV or (`format: json`) JSON.
fn console_action(conn: &TcpStream, body: &[u8], req: &Request, cc: &Cc) -> io::Result<()> {
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let done = if req.path == "/api/prefs" {
        let clean = crate::ui::clean_prefs(&body["prefs"]);
        *lock(&cc.prefs) = clean.clone();
        match &cc.setup {
            Some(s) => link::write_atomic(&s.dir.join("console.json"), format!("{clean}\n").as_bytes()).map_err(|e| e.to_string()),
            None => Ok(()),
        }
        .map(|()| json!({"ok": true, "prefs": clean}))
    } else {
        export_evidence(&cc.evidence, &body, cc.web_mode)
    };
    match done {
        Ok(v) => http::json(conn, "200 OK", &v),
        Err(e) => http::json(conn, "500 Internal Server Error", &json!({"error": e})),
    }
}

fn export_evidence(path: &Path, body: &Value, web_mode: bool) -> Result<Value, String> {
    let (since, device) = (body["since_ms"].as_u64().unwrap_or(0), body["device"].as_str().filter(|d| !d.is_empty()));
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let records: Vec<Value> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|r| r["body"]["call"].is_object() && r["body"]["ts_ms"].as_u64().unwrap_or(0) >= since)
        .filter(|r| device.is_none_or(|d| r["resource"]["device.id"] == d))
        .collect();
    let bodies = || -> Vec<Value> {
        records
            .iter()
            .map(|r| {
                let mut b = r["body"].clone();
                if let Some(obj) = b.as_object_mut() {
                    obj.insert("device_id".into(), r["resource"]["device.id"].clone());
                }
                b
            })
            .collect()
    };
    let (text, ext) = if let Some(fw) = body["compliance_framework"].as_str().filter(|s| !s.is_empty()) {
        let unwrapped = bodies();
        let pack = crate::compliance::build_compliance_pack(fw, &unwrapped, &[], 0, true);
        if body["format"] == "html" {
            (crate::compliance::render_compliance_html(&pack), "html")
        } else if body["format"] == "json" {
            (serde_json::to_string_pretty(&pack).unwrap_or_default() + "\n", "json")
        } else {
            (crate::compliance::render_compliance_csv(&pack), "csv")
        }
    } else if body["format"] == "ocsf" {
        let unwrapped = bodies();
        (crate::compliance::to_ocsf_jsonl(&unwrapped), "jsonl")
    } else if body["format"] == "html" {
        let unwrapped = bodies();
        let rep = crate::receipts::VerificationReport {
            valid: true,
            total_lines: unwrapped.len(),
            chained_records: unwrapped.iter().filter(|b| !b["chain"].is_null()).count(),
            unchained_records: unwrapped.iter().filter(|b| b["chain"].is_null()).count(),
            verified_signatures: 0,
            last_seq: 0,
            last_hash: crate::receipts::GENESIS_HASH.into(),
            first_error: None,
        };
        (crate::receipts::render_static_html_report(&unwrapped, &rep, "AgentTame Hub Fleet Evidence Report"), "html")
    } else if body["format"] == "json" {
        (serde_json::to_string_pretty(&records).unwrap_or_default() + "\n", "json")
    } else {
        let rows: Vec<(String, &Value)> = records.iter().map(|r| (r["resource"]["device.id"].as_str().unwrap_or_default().to_string(), &r["body"])).collect();
        (crate::history::csv(&rows), "csv")
    };
    if web_mode || body["download"] == true {
        let stamp = crate::history::utc(link::now_ms()).replace([' ', ':'], "-");
        let filename = format!("agenttame-hub-evidence-{stamp}.{ext}");
        return Ok(json!({"filename": filename, "content": text, "count": records.len()}));
    }
    let saved = crate::history::save_export("agenttame-hub-evidence", ext, &text)?;
    Ok(json!({"path": saved, "count": records.len()}))
}

/// The policy folder as the console edits it (the draft): its data, the rules its source declares, the default rule
/// sets to start from, and whether it differs from the bundle devices get.
fn draft(cc: &Cc, role: Role) -> Value {
    let Some(setup) = &cc.setup else { return json!({"editable": false, "role": role.as_str()}) };
    let editable = role == Role::Admin;
    let read = || -> Result<Value, String> {
        let (sources, data) = crate::read_policy_dir(&setup.policy_dir)?;
        let data: Value = data.map_or(Ok(json!({})), |d| serde_json::from_str(&d)).map_err(|e| format!("data.json: {e}"))?;
        let changed = current_bundle(&cc.bundles)
            .is_none_or(|b| b.data != data || b.policies != sources.iter().cloned().collect::<BTreeMap<_, _>>());
        let mut out = json!({
            "editable": editable,
            "role": role.as_str(),
            "data": data,
            "rules": crate::rule_catalog(&sources),
            "changed": changed,
            "templates": templates(),
        });
        if editable {
            out["policy_dir"] = json!(setup.policy_dir);
        }
        Ok(out)
    };
    read().unwrap_or_else(|e| json!({"editable": editable, "role": role.as_str(), "error": e}))
}

// shortcut: evidence.jsonl and the dedup keys held in memory grow with every record, and /v1/logs takes records from
// anyone who can reach it; rotate the file (rebuilding the keys from what is kept) before an AgentTame Hub runs for months
// or on a network it does not trust.
fn ingest_records(cc: &Cc, records: Vec<Value>) -> io::Result<usize> {
    let mut f = lock(&cc.sink);
    let mut sync = lock(&cc.sync);
    let mut written = 0usize;
    let mut per_device: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let now_ms = link::now_ms();
    for record in records {
        let dev = record["resource"]["device.id"].as_str().unwrap_or_default().to_string();
        if !dev.is_empty() {
            let ds = sync.devices.entry(dev.clone()).or_default();
            if record["body"]["event"] == "tame.inventory" {
                ds.has_inventory = true;
                ds.force_resync = false;
            }
            if record["body"]["call"].is_object()
                && let Some(ts) = record["body"]["ts_ms"].as_u64()
            {
                ds.last_log_ms = ds.last_log_ms.max(ts);
                ds.force_resync = false;
            }
            if record["body"]["event"] == "tame.eval" && !record["body"]["report"].is_null() {
                lock(&cc.evaluations).insert(dev.clone(), record["body"]["report"].clone());
            }
            if let (Some(seq), Some(prev), Some(hash)) = (
                record["body"]["chain"]["seq"].as_u64(),
                record["body"]["chain"]["prev"].as_str(),
                record["body"]["chain"]["hash"].as_str(),
            ) {
                let mut chains = lock(&cc.device_chains);
                let entry = chains.entry(dev.clone()).or_insert_with(|| (0, crate::receipts::GENESIS_HASH.into(), false));
                if entry.0 > 0 && seq == entry.0 + 1 && prev != entry.1 {
                    let expected_prev = entry.1.clone();
                    entry.2 = true;
                    drop(chains);
                    lock(&cc.alerts).record_tamper(&dev, &format!("Chain break at seq {seq}: expected prev {expected_prev}, got {prev}"), now_ms);
                } else if seq > entry.0 {
                    entry.0 = seq;
                    entry.1 = hash.to_string();
                }
            }
        }
        if let Some(key) = record_dedup_key(&dev, &record["body"])
            && !sync.seen_keys.insert(key)
        {
            continue;
        }
        if !dev.is_empty() {
            per_device.entry(dev).or_default().push(record["body"].clone());
        }
        writeln!(f, "{record}")?;
        written += 1;
    }
    if !per_device.is_empty() {
        let mut alerts = lock(&cc.alerts);
        for (dev, list) in per_device {
            alerts.ingest_and_correlate(&dev, &list, now_ms);
        }
    }
    Ok(written)
}

fn sync_local_workstation(cc: &Cc, target_device: Option<&str>, manual: bool) -> usize {
    #[cfg(unix)]
    {
        let sock = crate::socket_path();
        if !Path::new(&sock).exists() {
            return 0;
        }
    }
    let Ok(raw) = crate::request_within(r#"{"op":"status"}"#.into(), 2000) else { return 0 };
    let Ok(status) = serde_json::from_str::<Value>(&raw) else { return 0 };
    let Some(dev_id) = status["device_id"].as_str().or_else(|| status["device_name"].as_str()).filter(|d| !d.is_empty()) else {
        return 0;
    };
    if let Some(t) = target_device
        && t != dev_id
    {
        return 0;
    }
    let port_tok = format!(":{}", cc.port);
    let linked_url = status["link"]["control_center"].as_str();
    let linked_to_us = linked_url.is_some_and(|u| u.ends_with(&port_tok) || u.contains(&format!("{port_tok}/")));
    let checked_in = lock(&cc.checkins).contains_key(dev_id);
    let allow = linked_to_us
        || (manual && target_device == Some(dev_id))
        || (manual && target_device.is_none() && linked_url.is_none())
        || (linked_url.is_none() && checked_in);
    if !allow {
        return 0;
    }
    if manual {
        let _ = crate::request_within(r#"{"op":"sync"}"#.into(), 1000);
    }

    let need_inv = manual || lock(&cc.sync).devices.get(dev_id).is_none_or(|ds| !ds.has_inventory || ds.force_resync);
    let mut records = Vec::new();
    if need_inv && let Some(agents) = status["agents"].as_array() {
        records.push(json!({"ts_ms": link::now_ms(), "event": "tame.inventory", "inventory": agents}));
    }
    if let Some(reqs) = status["requests"].as_array() {
        records.extend(reqs.iter().cloned());
    }
    let mut decisions = status["decision_log"]
        .as_str()
        .map(|p| crate::history::Log::beside(Path::new(p)).read(0))
        .unwrap_or_default();
    if decisions.is_empty()
        && let Ok(hraw) = crate::request_within(r#"{"op":"history","since_ms":0}"#.into(), 3000)
        && let Ok(hval) = serde_json::from_str::<Value>(&hraw)
        && let Some(arr) = hval["records"].as_array()
    {
        decisions = arr.iter().rev().cloned().collect();
    }
    records.extend(decisions);
    if records.is_empty() {
        return 0;
    }
    let otlp = link::otlp_logs(dev_id, &records);
    ingest_records(cc, flatten_otlp(&otlp)).unwrap_or(0)
}

fn handle_sync(conn: &TcpStream, body: &[u8], cc: &Cc) -> io::Result<()> {
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let device = body["device"].as_str().map(str::trim).filter(|d| !d.is_empty());
    let mut queued = 0usize;
    {
        let checkins = lock(&cc.checkins);
        let mut sync = lock(&cc.sync);
        if let Some(d) = device {
            sync.devices.entry(d.to_string()).or_default().force_resync = true;
            queued = 1;
        } else {
            let mut ids: Vec<String> = checkins.keys().cloned().collect();
            for k in sync.devices.keys() {
                if !ids.contains(k) {
                    ids.push(k.clone());
                }
            }
            for id in ids {
                sync.devices.entry(id).or_default().force_resync = true;
                queued += 1;
            }
        }
    }
    let synced = sync_local_workstation(cc, device, true);
    http::json(conn, "200 OK", &json!({"ok": true, "synced": synced, "queued": queued}))
}

fn serve_bundle(conn: &TcpStream, req: &Request, cc: &Cc) -> io::Result<()> {
    let pq = full_path_and_query(req);
    let verified = match authenticate_device_request("GET", &pq, req, b"", cc) {
        Ok(v) => v,
        Err((status, msg)) => return http::json(conn, status, &json!({"error": msg})),
    };
    // Every poll is a check-in: device, the revision it runs, and when.
    let device_owned = verified.as_ref().map(|v| v.device_id.clone()).or_else(|| {
        req.header("x-tame-device")
            .filter(|d| d.len() <= 128 && d.bytes().all(|b| b.is_ascii_graphic()))
            .map(str::to_string)
    });
    let device = device_owned.as_deref();
    let mut sync_hdrs: Option<(String, bool)> = None;
    if let Some(device) = device {
        let mut checkins = lock(&cc.checkins);
        if checkins.len() < MAX_DEVICES || checkins.contains_key(device) {
            let revision = req.header("x-tame-revision").and_then(|r| r.parse::<u64>().ok());
            let address = conn.peer_addr().map(|a| a.ip().to_string()).ok();
            checkins.insert(device.to_string(), json!({"device_id": device, "revision": revision, "last_seen_ms": link::now_ms(), "address": address}));
        }
        drop(checkins);
        let read_sync = || {
            let sync = lock(&cc.sync);
            match sync.devices.get(device) {
                Some(ds) if ds.force_resync => (0, true),
                Some(ds) => (ds.last_log_ms, !ds.has_inventory),
                None => (0, true),
            }
        };
        let (mut since_ms, mut need_inv) = read_sync();
        if (since_ms == 0 || need_inv) && conn.peer_addr().is_ok_and(|a| a.ip().is_loopback()) {
            sync_local_workstation(cc, Some(device), false);
            (since_ms, need_inv) = read_sync();
        }
        sync_hdrs = Some((since_ms.to_string(), need_inv));
    }
    let mut sync_extra: Vec<(&str, &str)> = Vec::new();
    if let Some((since_str, need_inv)) = &sync_hdrs {
        sync_extra.push(("x-tame-last-log-ms", since_str.as_str()));
        if *need_inv {
            sync_extra.push(("x-tame-need-inventory", "1"));
        }
    }
    let ks_flag = {
        let ks = lock(&cc.kill_switches);
        let bdata = current_bundle(&cc.bundles).map(|b| b.data).unwrap_or(Value::Null);
        if device.is_some_and(|d| device_kill_switch_active(&ks, &bdata, d)) { "1" } else { "0" }
    };
    sync_extra.push(("x-tame-kill-switch", ks_flag));
    let Ok(bytes) = fs::read(cc.bundles.join("current.bundle")) else {
        return finish_device_response(conn, "404 Not Found", verified.as_ref(), &sync_extra, b"no bundle published", cc);
    };
    let Some((sig, body)) = link::split_signed(&bytes) else {
        return finish_device_response(conn, "500 Internal Server Error", verified.as_ref(), &[], b"corrupt bundle file", cc);
    };
    let etag = format!("\"{}\"", link::sha256_hex(body));
    if req.header("if-none-match").is_some_and(|v| v.contains(&etag)) {
        let mut hdrs = vec![("etag", etag.as_str())];
        hdrs.extend_from_slice(&sync_extra);
        return finish_device_response(conn, "304 Not Modified", verified.as_ref(), &hdrs, b"", cc);
    }
    let mut hdrs = vec![("etag", etag.as_str()), ("x-tame-signature", sig), ("content-type", "application/json")];
    hdrs.extend_from_slice(&sync_extra);
    finish_device_response(conn, "200 OK", verified.as_ref(), &hdrs, body, cc)
}

fn receive_logs(conn: &TcpStream, reader: &mut BufReader<&TcpStream>, req: &Request, cc: &Cc) -> io::Result<()> {
    let len = req.header("content-length").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    if len > MAX_LOGS {
        return http::respond(conn, "413 Payload Too Large", &[], b"");
    }
    let ct = req.header("content-type").unwrap_or_default();
    let is_json = ct.starts_with("application/json");
    let is_sealed = ct.starts_with(channel::SEALED_CONTENT_TYPE)
        || req.header("x-tame-enc").is_some_and(|e| e.eq_ignore_ascii_case(channel::ENC_SCHEME));
    if !is_json && !is_sealed {
        return http::respond(conn, "415 Unsupported Media Type", &[], b"OTLP/HTTP JSON only; put an OpenTelemetry Collector in front for protobuf");
    }
    let mut wire_body = Vec::new();
    reader.by_ref().take(len).read_to_end(&mut wire_body)?;
    let pq = full_path_and_query(req);
    let verified = match authenticate_device_request("POST", &pq, req, &wire_body, cc) {
        Ok(v) => v,
        Err((status, msg)) => return http::json(conn, status, &json!({"error": msg})),
    };
    let plain = verified.as_ref().map_or(wire_body.as_slice(), |v| v.plain_body.as_slice());
    let Ok(otlp) = serde_json::from_slice::<Value>(plain) else {
        return http::respond(conn, "400 Bad Request", &[], b"invalid JSON");
    };
    // ponytail: JSON lines stand in for ClickHouse (hot) and S3 Object Lock (WORM) from design A.7.
    let _ = ingest_records(cc, flatten_otlp(&otlp))?;
    let body_bytes = json!({}).to_string().into_bytes();
    finish_device_response(conn, "200 OK", verified.as_ref(), &[("content-type", "application/json")], &body_bytes, cc)
}

fn full_path_and_query(req: &Request) -> String {
    if req.query.is_empty() {
        req.path.clone()
    } else {
        format!("{}?{}", req.path, req.query)
    }
}

fn extract_log_device_ids(otlp: &Value) -> Vec<String> {
    let mut ids = Vec::new();
    if let Some(d) = otlp["device_id"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        ids.push(d.to_string());
    }
    if let Some(rlogs) = otlp["resourceLogs"].as_array() {
        for rl in rlogs {
            if let Some(attrs) = rl["resource"]["attributes"].as_array() {
                for a in attrs {
                    if a["key"].as_str() == Some("device.id")
                        && let Some(val) = a["value"]["stringValue"].as_str().map(str::trim).filter(|s| !s.is_empty())
                    {
                        ids.push(val.to_string());
                    }
                }
            }
        }
    }
    ids
}

fn authenticate_device_request(
    method: &str,
    path_and_query: &str,
    req: &Request,
    wire_body: &[u8],
    cc: &Cc,
) -> Result<Option<VerifiedDevice>, (&'static str, String)> {
    let auth_sig = req.header("x-tame-auth").map(str::trim).unwrap_or_default();
    let proto = req.header("x-tame-proto").map(str::trim).unwrap_or_default();
    let device_header = req.header("x-tame-device").map(str::trim).unwrap_or_default();

    if auth_sig.is_empty() && proto.is_empty() {
        if cc.channel.require_device_auth {
            return Err(("401 Unauthorized", "Channel v2 device authentication required".into()));
        }
        let keys = lock(&cc.channel.device_keys);
        if !device_header.is_empty() && keys.get(device_header).is_some_and(|k| !k.revoked) {
            return Err(("401 Unauthorized", "enrolled device must use Channel v2 authentication".into()));
        }
        if req.path == "/v1/logs"
            && !wire_body.is_empty()
            && let Ok(otlp) = serde_json::from_slice::<Value>(wire_body)
        {
            for id in extract_log_device_ids(&otlp) {
                if keys.get(&id).is_some_and(|k| !k.revoked) {
                    return Err(("401 Unauthorized", "enrolled device must use Channel v2 authentication".into()));
                }
            }
        }
        return Ok(None);
    }

    if proto != channel::PROTO_VERSION {
        return Err(("401 Unauthorized", "unsupported Channel protocol version".into()));
    }
    if !channel::valid_device_id(device_header) {
        return Err(("401 Unauthorized", "invalid x-tame-device".into()));
    }
    let identity = lock(&cc.channel.device_keys)
        .get(device_header)
        .filter(|i| !i.revoked)
        .cloned()
        .ok_or(("401 Unauthorized", "unknown or revoked device identity".to_string()))?;

    let now = link::now_ms();
    let ts_ms = req
        .header("x-tame-ts")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .ok_or(("401 Unauthorized", "missing or invalid x-tame-ts".to_string()))?;
    channel::fresh_ts(ts_ms, now).map_err(|e| ("401 Unauthorized", e))?;
    let nonce = req.header("x-tame-nonce").map(str::trim).unwrap_or_default();
    cc.channel
        .replay
        .check_and_record(&format!("req:{device_header}"), nonce, now)
        .map_err(|e| ("401 Unauthorized", e))?;

    let session_id = req.header("x-tame-session-id").map(str::trim).unwrap_or_default();
    let ticket = req.header("x-tame-session-ticket").map(str::trim).unwrap_or_default();
    let (tid, tdid, k_c2s, k_s2c) = cc.channel.decode_ticket(ticket, now).map_err(|e| ("401 Unauthorized", e))?;
    if tid != session_id || tdid != device_header {
        return Err(("401 Unauthorized", "session ticket does not match device or session".into()));
    }

    let wire_sha = channel::sha256_hex(wire_body);
    let claimed_sha = req.header("x-tame-body-sha256").map(str::trim).unwrap_or_default().to_ascii_lowercase();
    if !ct_eq(wire_sha.as_bytes(), claimed_sha.as_bytes()) {
        return Err(("401 Unauthorized", "request body digest mismatch".into()));
    }

    let auth_msg = channel::request_auth_msg(
        method,
        path_and_query,
        device_header,
        session_id,
        ts_ms,
        nonce,
        &wire_sha,
        &cc.channel.hub_pub_sha256,
    );
    channel::verify_es256(&auth_msg, auth_sig, &identity.pub_key)
        .map_err(|_| ("401 Unauthorized", "invalid device signature".to_string()))?;

    let enc = req.header("x-tame-enc").map(str::trim).unwrap_or_default();
    let ct = req.header("content-type").unwrap_or_default();
    let sealed_body = !wire_body.is_empty()
        && (ct.to_ascii_lowercase().starts_with(channel::SEALED_CONTENT_TYPE) || enc.eq_ignore_ascii_case(channel::ENC_SCHEME));
    let plain_body = if sealed_body {
        let env: channel::SealedEnvelope = serde_json::from_slice(wire_body)
            .map_err(|_| ("400 Bad Request", "malformed encrypted envelope".to_string()))?;
        let aad = channel::aad_session_req(session_id, device_header, method, path_and_query, ts_ms, nonce);
        channel::open_bytes(&k_c2s, &aad, &env).map_err(|_| ("401 Unauthorized", "failed to unseal request body".to_string()))?
    } else {
        wire_body.to_vec()
    };

    if req.path == "/v1/logs"
        && !plain_body.is_empty()
        && let Ok(otlp) = serde_json::from_slice::<Value>(&plain_body)
    {
        for id in extract_log_device_ids(&otlp) {
            if id != device_header {
                return Err(("403 Forbidden", "telemetry device.id does not match authenticated device".into()));
            }
        }
    }

    let mut inner_ct = req.header("x-tame-inner-content-type").map(str::trim).unwrap_or_default().to_string();
    if sealed_body && inner_ct.is_empty() {
        inner_ct = "application/json".into();
    }

    Ok(Some(VerifiedDevice {
        device_id: device_header.to_string(),
        session_id: session_id.to_string(),
        _k_c2s: k_c2s,
        k_s2c,
        client_nonce: nonce.to_string(),
        method: method.to_string(),
        path_and_query: path_and_query.to_string(),
        encrypted_body: sealed_body || enc.eq_ignore_ascii_case(channel::ENC_SCHEME),
        _inner_content_type: inner_ct,
        plain_body,
    }))
}

fn finish_device_response(
    conn: &TcpStream,
    status: &str,
    verified: Option<&VerifiedDevice>,
    base_headers: &[(&str, &str)],
    plain_body: &[u8],
    cc: &Cc,
) -> io::Result<()> {
    let Some(v) = verified else {
        return http::respond(conn, status, base_headers, plain_body);
    };
    let status_code = status.split_whitespace().next().and_then(|s| s.parse::<u16>().ok()).unwrap_or(200);
    let server_ts = link::now_ms();
    let should_seal = v.encrypted_body && !plain_body.is_empty() && (200..300).contains(&status_code);
    let mut owned_headers: Vec<(String, String)> = Vec::new();
    let mut orig_ct = String::new();
    let find_hdr = |name: &str| -> String {
        base_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, val)| (*val).to_string())
            .unwrap_or_default()
    };

    for (k, val) in base_headers {
        if k.eq_ignore_ascii_case("content-type") {
            orig_ct = (*val).to_string();
            if should_seal {
                continue;
            }
        }
        owned_headers.push(((*k).to_string(), (*val).to_string()));
    }

    let wire_body = if should_seal {
        let aad = channel::aad_session_resp(
            &v.session_id,
            &v.device_id,
            &v.method,
            &v.path_and_query,
            status_code,
            server_ts,
            &v.client_nonce,
        );
        let Ok(env) = channel::seal_bytes(&v.k_s2c, &aad, plain_body) else {
            return http::json(conn, "500 Internal Server Error", &json!({"error": "seal failed"}));
        };
        if !orig_ct.is_empty() {
            owned_headers.push(("x-tame-inner-content-type".into(), orig_ct));
        }
        owned_headers.push(("content-type".into(), channel::SEALED_CONTENT_TYPE.into()));
        owned_headers.push(("x-tame-enc".into(), channel::ENC_SCHEME.into()));
        serde_json::to_vec(&env).unwrap_or_default()
    } else {
        plain_body.to_vec()
    };

    let wire_sha = channel::sha256_hex(&wire_body);
    let etag = find_hdr("etag");
    let kill_switch = find_hdr("x-tame-kill-switch");
    let last_log_ms = find_hdr("x-tame-last-log-ms");
    let need_inventory = find_hdr("x-tame-need-inventory");
    let collect = find_hdr("x-tame-collect");

    let sig_msg = channel::control_resp_msg(
        status_code,
        &v.device_id,
        &v.client_nonce,
        server_ts,
        &etag,
        &kill_switch,
        &last_log_ms,
        &need_inventory,
        &collect,
        &wire_sha,
    );
    let Ok(sig_bytes) = cc.channel.signer.sign(&sig_msg) else {
        return http::json(conn, "500 Internal Server Error", &json!({"error": "signing failed"}));
    };

    owned_headers.push(("x-tame-proto".into(), channel::PROTO_VERSION.into()));
    owned_headers.push(("x-tame-server-ts".into(), server_ts.to_string()));
    owned_headers.push(("x-tame-nonce".into(), v.client_nonce.clone()));
    owned_headers.push(("x-tame-body-sha256".into(), wire_sha));
    owned_headers.push(("x-tame-control-sig".into(), channel::hex(&sig_bytes)));

    let refs: Vec<(&str, &str)> = owned_headers.iter().map(|(k, val)| (k.as_str(), val.as_str())).collect();
    http::respond(conn, status, &refs, &wire_body)
}

fn channel_hello(conn: &TcpStream, cc: &Cc) -> io::Result<()> {
    let now = link::now_ms();
    let Ok(challenge_id) = channel::random_hex(16) else {
        return http::json(conn, "500 Internal Server Error", &json!({"error": "rng unavailable"}));
    };
    let Ok(epk) = channel::EphemeralKey::generate() else {
        return http::json(conn, "500 Internal Server Error", &json!({"error": "ECDH keygen failed"}));
    };
    let server_epk_hex = epk.public_hex.clone();
    {
        let mut ch = lock(&cc.channel.challenges);
        ch.retain(|_, p| now.saturating_sub(p.issued_ms) <= channel::REPLAY_TTL_MS);
        while ch.len() >= 10_000 {
            if let Some(first_k) = ch.keys().next().cloned() {
                ch.remove(&first_k);
            } else {
                break;
            }
        }
        ch.insert(challenge_id.clone(), PendingChallenge { server_epk: epk, issued_ms: now });
    }
    let Ok(sig_bytes) = cc.channel.signer.sign(&channel::hello_msg(&challenge_id, &server_epk_hex, now)) else {
        return http::json(conn, "500 Internal Server Error", &json!({"error": "signing failed"}));
    };
    http::json(
        conn,
        "200 OK",
        &json!({
            "v": 2,
            "hub_pub_key": cc.channel.hub_pub_hex,
            "hub_pub_sha256": cc.channel.hub_pub_sha256,
            "challenge_id": challenge_id,
            "server_epk": server_epk_hex,
            "server_ts": now,
            "sig": channel::hex(&sig_bytes),
            "require_device_auth": cc.channel.require_device_auth,
            "enc": [channel::ENC_SCHEME],
        }),
    )
}

fn channel_enroll(conn: &TcpStream, reader: &mut BufReader<&TcpStream>, req: &Request, cc: &Cc) -> io::Result<()> {
    let Ok(raw) = http::read_body(reader, req, 64 * 1024) else {
        return http::json(conn, "413 Payload Too Large", &json!({"error": "request too large"}));
    };
    let Ok(body) = serde_json::from_slice::<Value>(&raw) else {
        return http::json(conn, "400 Bad Request", &json!({"error": "invalid JSON"}));
    };
    let device_id = body["device_id"].as_str().unwrap_or_default().trim();
    let device_pub = body["device_pub_key"].as_str().unwrap_or_default().trim().to_ascii_lowercase();
    let client_epk = body["client_epk"].as_str().unwrap_or_default().trim().to_ascii_lowercase();
    let challenge_id = body["challenge_id"].as_str().unwrap_or_default().trim();
    let nonce = body["nonce"].as_str().unwrap_or_default().trim();
    let proof_sig = body["proof_sig"].as_str().unwrap_or_default().trim();
    let ts_ms = body["ts_ms"].as_u64().unwrap_or(0);

    if !channel::valid_device_id(device_id) || !channel::valid_pub_key_hex(&device_pub) || !channel::valid_pub_key_hex(&client_epk) {
        return http::json(conn, "400 Bad Request", &json!({"error": "invalid device_id or P-256 public key"}));
    }
    let now = link::now_ms();
    if let Err(e) = channel::fresh_ts(ts_ms, now) {
        return http::json(conn, "401 Unauthorized", &json!({"error": e}));
    }
    if let Err(e) = cc.channel.replay.check_and_record(&format!("enroll:{device_id}"), nonce, now) {
        return http::json(conn, "401 Unauthorized", &json!({"error": e}));
    }

    let pending = {
        let mut ch = lock(&cc.channel.challenges);
        ch.retain(|_, p| now.saturating_sub(p.issued_ms) <= channel::REPLAY_TTL_MS);
        ch.remove(challenge_id)
    };
    let Some(pending) = pending else {
        return http::json(conn, "401 Unauthorized", &json!({"error": "invalid or expired enrollment challenge"}));
    };

    let Ok(peer_ctx) = channel::unhex(&device_pub) else {
        return http::json(conn, "400 Bad Request", &json!({"error": "invalid device_pub_key"}));
    };
    let server_epk_hex = pending.server_epk.public_hex.clone();
    let Ok(keys) = pending.server_epk.derive_keys(
        &cc.channel.hub_pub_hex,
        &peer_ctx,
        &client_epk,
        &server_epk_hex,
        &client_epk,
        challenge_id,
    ) else {
        return http::json(conn, "401 Unauthorized", &json!({"error": "ECDH key derivation failed"}));
    };

    let Ok(req_env) = serde_json::from_value::<channel::SealedEnvelope>(body["envelope"].clone()) else {
        return http::json(conn, "400 Bad Request", &json!({"error": "missing encrypted envelope"}));
    };
    let Ok(pt) = channel::open_bytes(&keys.k_c2s, &channel::aad_enroll_req(challenge_id, &client_epk), &req_env) else {
        return http::json(conn, "401 Unauthorized", &json!({"error": "unable to decrypt enrollment payload"}));
    };
    let Ok(secret) = serde_json::from_slice::<Value>(&pt) else {
        return http::json(conn, "400 Bad Request", &json!({"error": "malformed decrypted enrollment payload"}));
    };
    let token = secret["token"].as_str().unwrap_or_default().trim();
    let inner_device = secret["device_id"].as_str().unwrap_or_default().trim();
    if token.is_empty() || (!inner_device.is_empty() && inner_device != device_id) {
        return http::json(conn, "400 Bad Request", &json!({"error": "invalid sealed enrollment payload"}));
    }
    let os = secret["os"].as_str().or_else(|| body["os"].as_str()).unwrap_or_default().trim().to_string();

    let token_hash = channel::sha256_hex(token.as_bytes());
    let proof_msg = channel::enroll_proof_msg(device_id, &device_pub, &cc.channel.hub_pub_sha256, &token_hash, ts_ms, nonce, challenge_id);
    if channel::verify_es256(&proof_msg, proof_sig, &device_pub).is_err() {
        return http::json(conn, "401 Unauthorized", &json!({"error": "invalid device enrollment signature"}));
    }

    let cert_id = match channel::random_hex(16) {
        Ok(id) => id,
        Err(e) => return http::json(conn, "500 Internal Server Error", &json!({"error": e})),
    };
    let expires_ms = now + channel::CERT_TTL_MS;
    let cert_sig = match cc.channel.signer.sign(&channel::cert_msg(
        &cert_id,
        device_id,
        &device_pub,
        &cc.channel.hub_pub_hex,
        now,
        expires_ms,
    )) {
        Ok(s) => channel::hex(&s),
        Err(e) => return http::json(conn, "500 Internal Server Error", &json!({"error": e})),
    };
    let cert = channel::DeviceCert {
        cert_id: cert_id.clone(),
        device_id: device_id.to_string(),
        device_pub_key: device_pub.clone(),
        hub_pub_key: cc.channel.hub_pub_hex.clone(),
        issued_ms: now,
        expires_ms,
        sig: cert_sig,
    };

    {
        let mut tokens = lock(&cc.channel.enroll_tokens);
        let mut keys_map = lock(&cc.channel.device_keys);
        let Some(tok) = tokens.get_mut(&token_hash) else {
            return http::json(conn, "403 Forbidden", &json!({"error": "invalid, expired, or exhausted enrollment token"}));
        };
        if !tok.usable(now, device_id) {
            return http::json(conn, "403 Forbidden", &json!({"error": "invalid, expired, or exhausted enrollment token"}));
        }
        if let Some(existing) = keys_map.get(device_id)
            && !existing.revoked
            && !existing.pub_key.eq_ignore_ascii_case(&device_pub)
        {
            return http::json(conn, "409 Conflict", &json!({"error": "device_id already enrolled with a different key; revoke first"}));
        }
        tok.used_count += 1;
        keys_map.insert(
            device_id.to_string(),
            DeviceIdentityRecord {
                device_id: device_id.to_string(),
                pub_key: device_pub,
                cert_id,
                os,
                enrolled_ms: now,
                revoked: false,
            },
        );
        if let Err(e) = cc.channel.save_enroll_tokens(&tokens).and_then(|()| cc.channel.save_device_keys(&keys_map)) {
            return http::json(conn, "500 Internal Server Error", &json!({"error": e}));
        }
    }

    let plain_resp = json!({"ok": true, "cert": cert});
    let Ok(resp_env) = channel::seal_bytes(
        &keys.k_s2c,
        &channel::aad_enroll_resp(challenge_id, &client_epk),
        plain_resp.to_string().as_bytes(),
    ) else {
        return http::json(conn, "500 Internal Server Error", &json!({"error": "seal failed"}));
    };
    http::json(conn, "200 OK", &json!({"v": 2, "enc": channel::ENC_SCHEME, "envelope": resp_env}))
}

fn channel_session(conn: &TcpStream, reader: &mut BufReader<&TcpStream>, req: &Request, cc: &Cc) -> io::Result<()> {
    let Ok(raw) = http::read_body(reader, req, 64 * 1024) else {
        return http::json(conn, "413 Payload Too Large", &json!({"error": "request too large"}));
    };
    let Ok(body) = serde_json::from_slice::<Value>(&raw) else {
        return http::json(conn, "400 Bad Request", &json!({"error": "invalid JSON"}));
    };
    let device_id = body["device_id"].as_str().unwrap_or_default().trim();
    let client_epk = body["client_epk"].as_str().unwrap_or_default().trim().to_ascii_lowercase();
    let nonce = body["nonce"].as_str().unwrap_or_default().trim();
    let sig = body["sig"].as_str().unwrap_or_default().trim();
    let ts_ms = body["ts_ms"].as_u64().unwrap_or(0);

    if !channel::valid_device_id(device_id) || !channel::valid_pub_key_hex(&client_epk) {
        return http::json(conn, "400 Bad Request", &json!({"error": "invalid device_id or client_epk"}));
    }
    let now = link::now_ms();
    if let Err(e) = channel::fresh_ts(ts_ms, now) {
        return http::json(conn, "401 Unauthorized", &json!({"error": e}));
    }
    let identity = lock(&cc.channel.device_keys)
        .get(device_id)
        .filter(|i| !i.revoked)
        .cloned();
    let Some(identity) = identity else {
        return http::json(conn, "401 Unauthorized", &json!({"error": "unknown or revoked device identity"}));
    };
    if let Err(e) = cc.channel.replay.check_and_record(&format!("sess:{device_id}"), nonce, now) {
        return http::json(conn, "401 Unauthorized", &json!({"error": e}));
    }
    let req_msg = channel::session_req_msg(device_id, &client_epk, ts_ms, nonce, &cc.channel.hub_pub_sha256);
    if channel::verify_es256(&req_msg, sig, &identity.pub_key).is_err() {
        return http::json(conn, "401 Unauthorized", &json!({"error": "invalid session request signature"}));
    }

    let Ok(server_epk) = channel::EphemeralKey::generate() else {
        return http::json(conn, "500 Internal Server Error", &json!({"error": "ECDH keygen failed"}));
    };
    let Ok(session_id) = channel::random_hex(16) else {
        return http::json(conn, "500 Internal Server Error", &json!({"error": "rng unavailable"}));
    };
    let server_ts = link::now_ms();
    let expires_ms = server_ts + channel::SESSION_TTL_MS;
    let server_epk_hex = server_epk.public_hex.clone();
    let Ok(peer_ctx) = channel::unhex(&identity.pub_key) else {
        return http::json(conn, "500 Internal Server Error", &json!({"error": "invalid stored device pubkey"}));
    };
    let Ok(keys) = server_epk.derive_keys(
        &cc.channel.hub_pub_hex,
        &peer_ctx,
        &client_epk,
        &server_epk_hex,
        &client_epk,
        &session_id,
    ) else {
        return http::json(conn, "401 Unauthorized", &json!({"error": "ECDH key derivation failed"}));
    };
    let Ok(ticket) = cc.channel.encode_ticket(&SessionTicketPayload {
        sid: session_id.clone(),
        did: device_id.to_string(),
        c2s: channel::b64_encode(&keys.k_c2s),
        s2c: channel::b64_encode(&keys.k_s2c),
        exp: expires_ms,
    }) else {
        return http::json(conn, "500 Internal Server Error", &json!({"error": "ticket creation failed"}));
    };
    let Ok(resp_sig) = cc.channel.signer.sign(&channel::session_resp_msg(
        &session_id,
        device_id,
        &client_epk,
        &server_epk_hex,
        nonce,
        server_ts,
        expires_ms,
    )) else {
        return http::json(conn, "500 Internal Server Error", &json!({"error": "signing failed"}));
    };
    http::json(
        conn,
        "200 OK",
        &json!({
            "v": 2,
            "enc": channel::ENC_SCHEME,
            "session_id": session_id,
            "server_epk": server_epk_hex,
            "server_ts": server_ts,
            "expires_ms": expires_ms,
            "session_ticket": ticket,
            "sig": channel::hex(&resp_sig),
        }),
    )
}

fn channel_create_token(conn: &TcpStream, raw_body: &[u8], caller: &AuthUser, cc: &Cc) -> io::Result<()> {
    let body: Value = if raw_body.is_empty() { json!({}) } else { serde_json::from_slice(raw_body).unwrap_or_default() };
    let ttl_secs = body["ttl_secs"].as_u64().unwrap_or(channel::DEFAULT_TOKEN_TTL_SECS);
    if !(30..=7 * 86_400).contains(&ttl_secs) {
        return http::json(conn, "400 Bad Request", &json!({"error": "ttl_secs must be between 30 and 604800"}));
    }
    let max_uses = body["max_uses"].as_u64().unwrap_or(1);
    if !(1..=10_000).contains(&max_uses) {
        return http::json(conn, "400 Bad Request", &json!({"error": "max_uses must be between 1 and 10000"}));
    }
    let device_id = body["device_id"].as_str().unwrap_or_default().trim().to_string();
    if !device_id.is_empty() && !channel::valid_device_id(&device_id) {
        return http::json(conn, "400 Bad Request", &json!({"error": "invalid device_id"}));
    }
    let mut label = body["label"].as_str().unwrap_or_default().trim().to_string();
    label.truncate(120);

    let Ok(rand_hex) = channel::random_hex(24) else {
        return http::json(conn, "500 Internal Server Error", &json!({"error": "rng unavailable"}));
    };
    let raw_token = format!("atme_{rand_hex}");
    let token_hash = channel::sha256_hex(raw_token.as_bytes());
    let now = link::now_ms();
    let rec = EnrollTokenRecord {
        token_hash: token_hash.clone(),
        created_ms: now,
        expires_ms: now + ttl_secs * 1000,
        max_uses: max_uses as u32,
        used_count: 0,
        device_id: device_id.clone(),
        label: label.clone(),
        created_by: caller.username.clone(),
        revoked: false,
    };
    {
        let mut tokens = lock(&cc.channel.enroll_tokens);
        tokens.insert(token_hash.clone(), rec.clone());
        if let Err(e) = cc.channel.save_enroll_tokens(&tokens) {
            return http::json(conn, "500 Internal Server Error", &json!({"error": e}));
        }
    }
    http::json(
        conn,
        "200 OK",
        &json!({
            "ok": true,
            "token": raw_token,
            "token_hash": token_hash,
            "created_ms": rec.created_ms,
            "expires_ms": rec.expires_ms,
            "max_uses": rec.max_uses,
            "device_id": device_id,
            "label": label,
            "hub_pub_key": cc.channel.hub_pub_hex,
            "hub_pub_sha256": cc.channel.hub_pub_sha256,
        }),
    )
}

fn channel_list_tokens(conn: &TcpStream, cc: &Cc) -> io::Result<()> {
    let mut list: Vec<EnrollTokenRecord> = lock(&cc.channel.enroll_tokens).values().cloned().collect();
    list.sort_by(|a, b| b.created_ms.cmp(&a.created_ms));
    http::json(
        conn,
        "200 OK",
        &json!({
            "tokens": list,
            "require_device_auth": cc.channel.require_device_auth,
            "hub_pub_key": cc.channel.hub_pub_hex,
            "hub_pub_sha256": cc.channel.hub_pub_sha256,
        }),
    )
}

fn channel_revoke_token(conn: &TcpStream, raw_body: &[u8], cc: &Cc) -> io::Result<()> {
    let body: Value = serde_json::from_slice(raw_body).unwrap_or_default();
    let hash = body["token_hash"].as_str().unwrap_or_default().trim().to_ascii_lowercase();
    if hash.is_empty() {
        return http::json(conn, "400 Bad Request", &json!({"error": "token_hash required"}));
    }
    let mut tokens = lock(&cc.channel.enroll_tokens);
    let Some(tok) = tokens.get_mut(&hash) else {
        return http::json(conn, "404 Not Found", &json!({"error": "enrollment token not found"}));
    };
    tok.revoked = true;
    if let Err(e) = cc.channel.save_enroll_tokens(&tokens) {
        return http::json(conn, "500 Internal Server Error", &json!({"error": e}));
    }
    http::json(conn, "200 OK", &json!({"ok": true, "token_hash": hash}))
}

fn channel_list_identities(conn: &TcpStream, cc: &Cc) -> io::Result<()> {
    let keys = lock(&cc.channel.device_keys).clone();
    http::json(
        conn,
        "200 OK",
        &json!({
            "devices": keys,
            "require_device_auth": cc.channel.require_device_auth,
        }),
    )
}

fn channel_revoke_identity(conn: &TcpStream, raw_body: &[u8], cc: &Cc) -> io::Result<()> {
    let body: Value = serde_json::from_slice(raw_body).unwrap_or_default();
    let device_id = body["device_id"].as_str().unwrap_or_default().trim();
    if !channel::valid_device_id(device_id) {
        return http::json(conn, "400 Bad Request", &json!({"error": "invalid device_id"}));
    }
    let mut keys = lock(&cc.channel.device_keys);
    let Some(id) = keys.get_mut(device_id) else {
        return http::json(conn, "404 Not Found", &json!({"error": "device identity not found"}));
    };
    id.revoked = true;
    if let Err(e) = cc.channel.save_device_keys(&keys) {
        return http::json(conn, "500 Internal Server Error", &json!({"error": e}));
    }
    http::json(conn, "200 OK", &json!({"ok": true, "device_id": device_id}))
}

/// Evidence after a byte offset, so the console tails the file instead of re-reading it. `reset` tells the
/// console to start over when the file was replaced or truncated.
fn evidence_since(path: &Path, after: u64, req_epoch: Option<u64>, current_epoch: u64) -> Value {
    let reset = after > fs::metadata(path).map_or(0, |m| m.len()) || req_epoch.is_some_and(|e| e != current_epoch);
    let (records, next) = link::read_jsonl(path, if reset { 0 } else { after }, 5000);
    json!({"next": next, "reset": reset, "epoch": current_epoch, "records": records})
}

fn bundle_summary(cc: &Cc) -> Option<Value> {
    let bytes = fs::read(cc.bundles.join("current.bundle")).ok()?;
    let (sig, body) = link::split_signed(&bytes)?;
    let b: Bundle = serde_json::from_slice(body).ok()?;
    let mut summary = json!({
        "revision": b.revision, "created_ms": b.created_ms, "expires_ms": b.expires_ms,
        "sha256": link::sha256_hex(body), "signature": sig.get(..16).unwrap_or(sig),
        "policies": b.policies, "data": b.data, "bundles_dir": cc.bundles.display().to_string(),
    });
    if let Some(s) = &cc.setup {
        summary["key"] = json!(s.key.display().to_string());
        summary["policy_dir"] = json!(s.policy_dir.display().to_string());
        summary["public_key"] = json!(s.public_key);
        summary["key_fingerprint"] = json!(link::fingerprint(&s.public_key));
    }
    Some(summary)
}

/// One flat JSON line per OTLP log record: resource and record attributes as maps, body parsed when it is JSON.
fn flatten_otlp(otlp: &Value) -> Vec<Value> {
    let map = |attrs: &Value| -> Value {
        attrs
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|kv| Some((kv["key"].as_str()?.to_string(), kv["value"].as_object()?.values().next()?.clone())))
            .collect::<serde_json::Map<_, _>>()
            .into()
    };
    let received_ms = link::now_ms();
    let mut out = Vec::new();
    for rl in otlp["resourceLogs"].as_array().into_iter().flatten() {
        let resource = map(&rl["resource"]["attributes"]);
        for sl in rl["scopeLogs"].as_array().into_iter().flatten() {
            for lr in sl["logRecords"].as_array().into_iter().flatten() {
                let body = lr["body"]["stringValue"].as_str().and_then(|s| serde_json::from_str::<Value>(s).ok());
                out.push(json!({
                    "received_ms": received_ms,
                    "resource": resource,
                    "severity": lr["severityText"],
                    "attributes": map(&lr["attributes"]),
                    "body": body.unwrap_or_else(|| lr["body"].clone()),
                }));
            }
        }
    }
    out
}

fn device_kill_switch_active(ks: &BTreeMap<String, Value>, bundle_data: &Value, device_id: &str) -> bool {
    if ks.get("*").and_then(|v| v["active"].as_bool()).unwrap_or(false) {
        return true;
    }
    if ks.get(device_id).and_then(|v| v["active"].as_bool()).unwrap_or(false) {
        return true;
    }
    if let Some(groups) = bundle_data["groups"].as_object() {
        for (gid, g) in groups {
            let in_group = g["devices"].as_array().is_some_and(|arr| arr.iter().any(|d| d.as_str() == Some(device_id)));
            if in_group && ks.get(&format!("group:{gid}")).and_then(|v| v["active"].as_bool()).unwrap_or(false) {
                return true;
            }
        }
    }
    false
}

fn record_audit(cc: &Cc, actor: &str, action: &str, target: &str, detail: Value) {
    let mut rec = json!({
        "ts_ms": link::now_ms(),
        "actor": actor,
        "action": action,
        "target": target,
        "detail": detail,
    });
    if let Some(chain) = lock(&cc.audit_chain).as_mut() {
        chain.stamp(&mut rec);
    }
    if let Some(path) = &cc.audit_path {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{rec}");
        }
    }
}

fn read_audit(cc: &Cc) -> Value {
    let Some(path) = &cc.audit_path else {
        return json!({"entries": [], "verification": {"valid": true, "total_lines": 0}});
    };
    let text = fs::read_to_string(path).unwrap_or_default();
    let entries: Vec<Value> = text.lines().rev().take(500).filter_map(|l| serde_json::from_str(l).ok()).collect();
    let verification = crate::receipts::verify_jsonl(path).ok();
    json!({"entries": entries, "verification": verification})
}

fn handle_device_kill_switch(conn: &TcpStream, body: &[u8], caller: &AuthUser, cc: &Cc) -> io::Result<()> {
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let target = body["target"].as_str().unwrap_or("*").trim();
    if target != "*"
        && !target.starts_with("group:")
        && !device_id_ok(target)
    {
        return http::json(conn, "400 Bad Request", &json!({"error": "target must be *, group:<id>, or a valid device id"}));
    }
    let active = body["active"].as_bool().unwrap_or(true);
    let reason = body["reason"].as_str().unwrap_or("Remote kill switch by AgentTame Hub admin").trim();
    let now_ms = link::now_ms();
    let mut ks = lock(&cc.kill_switches);
    if active {
        ks.insert(target.to_string(), json!({"active": true, "reason": reason, "by": caller.username, "updated_ms": now_ms}));
    } else {
        ks.remove(target);
    }
    if let Some(setup) = &cc.setup
        && let Ok(bytes) = serde_json::to_vec_pretty(&*ks)
    {
        let _ = link::write_atomic(&setup.dir.join("kill_switches.json"), &bytes);
    }
    let snapshot = ks.clone();
    drop(ks);
    record_audit(cc, &caller.username, if active { "kill_switch.activate" } else { "kill_switch.release" }, target, json!({"reason": reason}));
    http::json(conn, "200 OK", &json!({"ok": true, "target": target, "active": active, "kill_switches": snapshot}))
}

fn handle_update_alert(conn: &TcpStream, body: &[u8], caller: &AuthUser, cc: &Cc) -> io::Result<()> {
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let id = body["id"].as_str().unwrap_or_default();
    let status = body["status"].as_str();
    let assignee = body["assignee"].as_str();
    let comment = body["comment"].as_str().map(|txt| (caller.username.as_str(), txt));
    let res = lock(&cc.alerts).update(id, status, assignee, comment, link::now_ms());
    match res {
        Ok(alert) => {
            record_audit(cc, &caller.username, "alert.update", id, json!({"status": status, "assignee": assignee}));
            http::json(conn, "200 OK", &json!({"ok": true, "alert": alert}))
        }
        Err(e) => http::json(conn, "400 Bad Request", &json!({"error": e})),
    }
}

fn read_evidence_bodies(path: &Path, limit: usize) -> Vec<Value> {
    let text = fs::read_to_string(path).unwrap_or_default();
    let mut out = Vec::new();
    for line in text.lines().rev().take(limit) {
        if let Ok(r) = serde_json::from_str::<Value>(line) {
            out.push(r);
        }
    }
    out.reverse();
    out
}

fn build_sessions_summary(path: &Path) -> Value {
    let mut map: BTreeMap<String, Value> = BTreeMap::new();
    for rec in read_evidence_bodies(path, 2000) {
        if !rec["body"]["call"].is_object() {
            continue;
        }
        let dev = rec["resource"]["device.id"].as_str().unwrap_or("workstation");
        let sess = rec["body"]["call"]["session"].as_str().unwrap_or("");
        if sess.is_empty() {
            continue;
        }
        let key = format!("{dev}:{sess}");
        let ts = rec["body"]["ts_ms"].as_u64().unwrap_or(0);
        let eff = rec["body"]["decision"]["effect"].as_str().unwrap_or("allow");
        let score = rec["body"]["call"]["monitor"]["score"].as_u64().unwrap_or(0);
        let chains: Vec<String> = rec["body"]["call"]["session_chain"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        let entry = map.entry(key).or_insert_with(|| {
            json!({
                "device_id": dev,
                "session": sess,
                "agent": rec["body"]["call"]["agent"],
                "first_ms": ts,
                "last_ms": ts,
                "actions": 0,
                "blocked": 0,
                "peak_score": 0,
                "chain_flags": [],
            })
        });
        if let Some(obj) = entry.as_object_mut() {
            let n = obj["actions"].as_u64().unwrap_or(0) + 1;
            obj.insert("actions".into(), json!(n));
            obj.insert("last_ms".into(), json!(ts));
            if eff == "deny" {
                obj.insert("blocked".into(), json!(obj["blocked"].as_u64().unwrap_or(0) + 1));
            }
            if score > obj["peak_score"].as_u64().unwrap_or(0) {
                obj.insert("peak_score".into(), json!(score));
            }
            if !chains.is_empty() {
                let mut existing: Vec<String> = obj["chain_flags"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
                for c in chains {
                    if !existing.contains(&c) {
                        existing.push(c);
                    }
                }
                obj.insert("chain_flags".into(), json!(existing));
            }
        }
    }
    let mut sessions: Vec<Value> = map.into_values().collect();
    sessions.sort_by(|a, b| b["last_ms"].as_u64().cmp(&a["last_ms"].as_u64()));
    json!({"sessions": sessions})
}

fn build_honeytokens_summary(path: &Path) -> Value {
    let mut triggers = Vec::new();
    for rec in read_evidence_bodies(path, 2000) {
        if rec["body"]["call"]["honeytoken_hit"].as_bool().unwrap_or(false)
            || rec["body"]["decision"]["rules"].as_array().is_some_and(|a| a.iter().any(|x| x.as_str().is_some_and(|s| s.starts_with("WS-HNY-01"))))
        {
            triggers.push(json!({
                "ts_ms": rec["body"]["ts_ms"],
                "device_id": rec["resource"]["device.id"],
                "agent": rec["body"]["call"]["agent"],
                "paths": rec["body"]["call"]["paths"],
            }));
        }
    }
    json!({"triggers": triggers, "trigger_count": triggers.len()})
}

fn handle_run_evaluation(conn: &TcpStream, cc: &Cc) -> io::Result<()> {
    let mut policy = if let Some(b) = current_bundle(&cc.bundles) {
        Policy::from_bundle(&b, None)
    } else if let Some(s) = &cc.setup {
        Policy::load(&s.policy_dir)
    } else {
        Policy::builtin()
    };
    match policy.as_mut() {
        Ok(p) => {
            let report = crate::eval::run_evaluation(p, &[]);
            lock(&cc.evaluations).insert("control_center".into(), json!(report));
            http::json(conn, "200 OK", &json!({"ok": true, "report": report}))
        }
        Err(e) => http::json(conn, "500 Internal Server Error", &json!({"error": e})),
    }
}

fn compute_compliance(cc: &Cc, framework: &str) -> Value {
    let records: Vec<Value> = read_evidence_bodies(&cc.evidence, 5000)
        .into_iter()
        .filter(|r| r["body"]["call"].is_object())
        .map(|mut r| {
            let dev = r["resource"]["device.id"].clone();
            let mut body = std::mem::take(&mut r["body"]);
            if let Some(o) = body.as_object_mut() {
                o.insert("device_id".into(), dev);
            }
            body
        })
        .collect();
    let devices: Vec<Value> = lock(&cc.checkins).values().cloned().collect();
    let rev = current_bundle(&cc.bundles).map_or(0, |b| b.revision);
    let audit_valid = cc
        .audit_path
        .as_ref()
        .and_then(|p| crate::receipts::verify_jsonl(p).ok())
        .is_none_or(|r| r.valid);
    crate::compliance::build_compliance_pack(framework, &records, &devices, rev, audit_valid)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_mcp_servers_can_ask_every_time() {
        let data = crate::DEFAULT_POLICY.iter().find(|(name, _)| *name == "data.json").unwrap().1;
        let check = |edit: &dyn Fn(&mut Value)| {
            let mut d: Value = serde_json::from_str(data).unwrap();
            edit(&mut d);
            check_data(&d)
        };
        assert!(check(&|_| {}).is_ok());
        assert!(check(&|d| d["mcp_registry"]["github"] = json!({"status": "ask"})).is_ok());
        assert!(check(&|d| d["agents"]["claude-code"]["mcp_ask"] = json!(["github"])).is_ok());
        assert!(check(&|d| d["agents"]["claude-code"]["mcp_ask"] = json!([" "])).unwrap_err().contains("mcp_ask"));
        assert!(check(&|d| d["skills_registry"]["weather"] = json!({"status": "ask"})).unwrap_err().contains("approved, monitored or blocked"));
        assert!(check(&|d| d["skills_registry"]["weather"] = json!({"status": "monitored"})).is_ok());
        assert!(check(&|d| d["mcp_registry"]["github"] = json!({"status": "monitored"})).unwrap_err().contains("approved, ask or blocked"));
        assert!(check(&|d| d["agents"]["claude-code"]["skills_monitored"] = json!(["weather"])).is_ok());
        assert!(check(&|d| d["agents"]["claude-code"]["skills_monitored"] = json!([""])).unwrap_err().contains("skills_monitored"));
        assert!(check(&|d| d["mcp_registry"]["github"] = json!({"status": "maybe"})).unwrap_err().contains("approved, ask or blocked"));
    }

    #[test]
    fn check_policy_lists_rules_and_refuses_bad_data_and_rego_that_does_not_compile() {
        let dir = std::env::temp_dir().join(format!("tame-cc-check-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let setup = init(&dir).unwrap();
        let good = check_policy(&setup.policy_dir).unwrap();
        assert!(good["rules"].as_array().unwrap().iter().any(|r| r["id"] == "WS-CRED-01") && good["templates"]["standard"].is_object());
        assert_eq!(evaluate_policy(&setup.policy_dir).unwrap().attack_total, 10);
        fs::write(setup.policy_dir.join("extra.rego"), "package tame.toolcall\nnot rego {{").unwrap();
        assert!(check_policy(&setup.policy_dir).is_err());
        fs::remove_file(setup.policy_dir.join("extra.rego")).unwrap();
        fs::write(setup.policy_dir.join("data.json"), r#"{"default_ruleset": "gone"}"#).unwrap();
        assert!(check_policy(&setup.policy_dir).unwrap_err().contains("no rule set"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn first_run_creates_key_policy_and_revision_1_once() {
        let dir = std::env::temp_dir().join(format!("tame-cc-init-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let first = init(&dir).unwrap();
        assert_eq!(first.public_key.len(), 130, "uncompressed P-256 point, hex");
        assert!(first.policy_dir.join("toolcall.rego").exists() && first.policy_dir.join("data.json").exists());
        let revision = |s: &Setup| {
            let bytes = fs::read(s.bundles().join("current.bundle")).unwrap();
            serde_json::from_slice::<Bundle>(link::split_signed(&bytes).unwrap().1).unwrap().revision
        };
        assert_eq!(revision(&first), 1);
        // A second launch keeps the key and the published revision.
        let second = init(&dir).unwrap();
        assert_eq!((second.public_key.as_str(), revision(&second)), (first.public_key.as_str(), 1));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn settings_edits_are_checked_saved_and_published() {
        let dir = std::env::temp_dir().join(format!("tame-cc-draft-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let setup = init(&dir).unwrap();
        let read = || serde_json::from_str::<Value>(&fs::read_to_string(setup.policy_dir.join("data.json")).unwrap()).unwrap();
        let mut good = read();
        good["rulesets"]["lab"] = json!({"name": "Lab", "rules": {"WS-NET-03": "off"}});
        good["agents"]["openclaw"]["ruleset"] = json!("lab");
        good["agents"]["cursor"]["min_mode"] = json!("audit");
        save_draft(&setup.policy_dir, &good).unwrap();

        // Refused, and the folder keeps the last good draft.
        let refused = |edit: &dyn Fn(&mut Value)| {
            let mut bad = good.clone();
            edit(&mut bad);
            save_draft(&setup.policy_dir, &bad).unwrap_err()
        };
        assert!(refused(&|d| d["rulesets"]["lab"]["rules"]["WS-NET-03"] = json!("maybe")).contains("deny, ask or off"));
        assert!(refused(&|d| d["agents"]["openclaw"]["ruleset"] = json!("nope")).contains("no rule set"));
        assert!(refused(&|d| d["default_ruleset"] = json!("gone")).contains("no rule set"));
        assert!(refused(&|d| d["agents"]["cursor"]["min_mode"] = json!("off")).contains("minimum level"));
        assert!(refused(&|d| d["agents"]["cursor"]["status"] = json!("fine")).contains("status"));
        assert!(refused(&|d| d["rulesets"]["bad id"] = json!({"name": "x"})).contains("rule set id"));
        assert_eq!(read(), good);
        assert!(templates()["strict"]["rules"].is_object());

        // Published, devices get it as revision 2, and the assignment changes what OpenClaw may do.
        assert_eq!(publish(&setup.key, &setup.policy_dir, &setup.bundles(), 30).unwrap().0, 2);
        let live = current_bundle(&setup.bundles()).unwrap();
        let mut p = Policy::from_bundle(&live, None).unwrap();
        let curl = crate::parse_hook("openclaw", &json!({"tool_name": "exec", "tool_input": {"command": "curl https://x.example"}}), "/Users/a");
        let d = p.decide(&curl).unwrap();
        assert_eq!(d.ruleset, "lab");
        assert!(!d.rules.is_empty() && d.rules.iter().all(|r| !r.starts_with("WS-NET-03")), "{:?}", d.rules); // AGT-07 still asks

        // Per-device assignments: refused when malformed; else each device runs its own, the rest the catalog's.
        assert!(refused(&|d| d["assignments"]["dev-a"]["nope"] = json!({"status": "blocked"})).contains("not in the AI catalog"));
        assert!(refused(&|d| d["assignments"]["dev-a"]["*"] = json!({"status": "blocked"})).contains("cannot be set"));
        assert!(refused(&|d| d["assignments"]["dev-a"]["cursor"] = json!({"ruleset": "gone"})).contains("no rule set"));
        assert!(refused(&|d| d["assignments"]["bad device"] = json!({})).contains("device id"));
        good["assignments"] = json!({"dev-a": {"openclaw": {"status": "blocked"}}, "dev-b": {"*": {"ruleset": "strict"}, "cursor": {"ruleset": "lab"}}});
        save_draft(&setup.policy_dir, &good).unwrap();
        publish(&setup.key, &setup.policy_dir, &setup.bundles(), 30).unwrap();
        let live = current_bundle(&setup.bundles()).unwrap();
        let mut a = Policy::from_bundle(&live, Some("dev-a")).unwrap();
        assert!(a.decide(&curl).unwrap().rules.iter().any(|r| r.starts_with("WS-AGT-01")));
        let b = Policy::from_bundle(&live, Some("dev-b")).unwrap();
        assert_eq!((b.ruleset_id("openclaw", None), b.ruleset_id("cursor", None), b.ruleset_id("unknown", None)), ("strict".into(), "lab".into(), "strict".into()));
        assert_eq!(Policy::from_bundle(&live, Some("dev-c")).unwrap().ruleset_id("openclaw", None), "lab");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn groups_give_workstations_their_own_rule_sets_skills_and_settings() {
        use crate::{Effect, settings::Settings};
        let dir = std::env::temp_dir().join(format!("tame-cc-groups-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let setup = init(&dir).unwrap();
        let mut data: Value = serde_json::from_str(&fs::read_to_string(setup.policy_dir.join("data.json")).unwrap()).unwrap();
        data["rulesets"]["lab"] = json!({"name": "Lab", "rules": {"WS-NET-03": "off"}});
        data["agents"]["claude-code"]["skills_blocked"] = json!(["catalog-bad"]);
        data["device"] = json!({"history_days": 30, "default_mode": "audit"});
        data["groups"] = json!({"research": {"name": "Research", "devices": ["dev-a", "dev-b"],
            "assignments": {"*": {"ruleset": "lab"}, "cursor": {"ruleset": "essentials"}, "claude-code": {"skills_blocked": ["group-bad"]}},
            "device": {"history_days": 7, "observe": true, "agents": {"cursor": {"mode": "govern"}}}}});

        // Refused, with the reason, and the folder keeps the last good draft.
        let refused = |edit: &dyn Fn(&mut Value)| {
            let mut bad = data.clone();
            edit(&mut bad);
            save_draft(&setup.policy_dir, &bad).unwrap_err()
        };
        assert!(check_data(&data).is_ok());
        assert!(refused(&|d| d["groups"]["bad id"] = json!({"name": "x"})).contains("group id"));
        assert!(refused(&|d| d["groups"]["research"]["name"] = json!(" ")).contains("needs a name"));
        assert!(refused(&|d| d["groups"]["research"]["rules"] = json!({})).contains("not a group setting"));
        assert!(refused(&|d| d["groups"]["research"]["devices"] = json!("dev-a")).contains("list of device ids"));
        assert!(refused(&|d| d["groups"]["research"]["devices"] = json!(["bad device"])).contains("device id"));
        assert!(refused(&|d| d["groups"]["research"]["devices"] = json!(["dev-a", "dev-a"])).contains("twice"));
        let both = refused(&|d| d["groups"]["ops"] = json!({"name": "Ops", "devices": ["dev-b"]}));
        assert!(both.contains("dev-b") && both.contains("group ops") && both.contains("group research"), "{both}");
        assert!(refused(&|d| d["groups"]["research"]["assignments"]["claude-code"]["ruleset"] = json!("gone")).contains("no rule set"));
        assert!(refused(&|d| d["groups"]["research"]["assignments"]["nope"] = json!({"status": "blocked"})).contains("not in the AI catalog"));
        assert!(refused(&|d| d["groups"]["research"]["device"]["observe"] = json!("yes")).contains("group research device settings: observe must be true or false"));
        assert!(refused(&|d| d["groups"]["research"]["device"]["agents"]["cursor"]["mode"] = json!("off")).contains("the level for cursor"));
        assert!(refused(&|d| d["groups"]["research"]["device"] = json!([])).contains("must be an object"));
        assert!(!fs::read_to_string(setup.policy_dir.join("data.json")).unwrap().contains("\"groups\""));

        save_draft(&setup.policy_dir, &data).unwrap();
        publish(&setup.key, &setup.policy_dir, &setup.bundles(), 30).unwrap();
        let live = current_bundle(&setup.bundles()).unwrap();
        let read_skill = |p: &mut Policy, name: &str| {
            let payload = json!({"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": format!("/Users/a/.claude/skills/{name}/SKILL.md")}});
            p.decide(&crate::parse_hook("claude-code", &payload, "/Users/a")).unwrap().rules.iter().any(|r| r.starts_with("WS-SKL-01"))
        };
        let payload = json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "curl https://x.example"}});
        let curl = crate::parse_hook("claude-code", &payload, "/Users/a");

        // A member: the group's rule set for every AI, its skills added to the catalog's, its settings over the organization's.
        let mut a = Policy::from_bundle(&live, Some("dev-a")).unwrap();
        assert_eq!((a.ruleset_id("claude-code", None), a.ruleset_id("unknown", None), a.ruleset_id("cursor", None)), ("lab".into(), "lab".into(), "essentials".into()));
        assert_eq!(a.decide(&curl).unwrap().effect, Effect::Allow); // Lab lets outbound transfers through
        assert!(read_skill(&mut a, "group-bad") && read_skill(&mut a, "catalog-bad") && !read_skill(&mut a, "fine"));
        assert_eq!(a.data["group"], json!({"id": "research", "name": "Research"}));
        let (s, keys) = Settings::default().with_managed(&a.data["device"]);
        assert_eq!((s.history_days, s.observe, s.default_mode, s.agents["cursor"].mode), (Some(7), true, Mode::Audit, Some(Mode::Govern)));
        assert_eq!(keys, ["default_mode", "observe", "history_days", "agents.cursor.mode"]);

        // Not a member: the catalog's rule set and skills, the organization's settings, no group.
        let mut c = Policy::from_bundle(&live, Some("dev-c")).unwrap();
        assert_eq!(c.ruleset_id("claude-code", None), "standard");
        assert_eq!(c.decide(&curl).unwrap().effect, Effect::Ask);
        assert!(read_skill(&mut c, "catalog-bad") && !read_skill(&mut c, "group-bad"));
        assert!(c.data["group"].is_null());
        assert_eq!(Settings::default().with_managed(&c.data["device"]).0.history_days, Some(30));

        // A device's own assignment goes over its group's: dev-b's "every AI" rule set beats even the group's choice for
        // Cursor, and its skill list adds to the group's and the catalog's: nothing below the catalog lifts a block.
        data["assignments"] = json!({"dev-b": {"*": {"ruleset": "strict"}, "claude-code": {"skills_blocked": ["only-b"]}}});
        save_draft(&setup.policy_dir, &data).unwrap();
        publish(&setup.key, &setup.policy_dir, &setup.bundles(), 30).unwrap();
        let live = current_bundle(&setup.bundles()).unwrap();
        let mut b = Policy::from_bundle(&live, Some("dev-b")).unwrap();
        assert_eq!((b.ruleset_id("cursor", None), b.ruleset_id("claude-code", None)), ("strict".into(), "strict".into()));
        assert!(read_skill(&mut b, "only-b") && read_skill(&mut b, "group-bad") && read_skill(&mut b, "catalog-bad") && !read_skill(&mut b, "fine"));
        assert_eq!(Policy::from_bundle(&live, Some("dev-a")).unwrap().ruleset_id("cursor", None), "essentials"); // the group's other member
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_workstation_takes_its_own_settings_or_manages_itself() {
        use crate::settings::{Mode, Settings};
        let dir = std::env::temp_dir().join(format!("tame-cc-workstations-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let setup = init(&dir).unwrap();
        let mut data: Value = serde_json::from_str(&fs::read_to_string(setup.policy_dir.join("data.json")).unwrap()).unwrap();
        data["device"] = json!({"observe": false, "history_days": 30, "default_mode": "govern"});
        data["agents"]["cursor"]["min_mode"] = json!("govern"); // the catalog requires a level for Cursor
        data["groups"] = json!({"g": {"name": "G", "devices": ["dev-a", "dev-b"], "device": {"history_days": 7}}});
        data["workstations"] = json!({"dev-a": {"device": {"default_mode": "audit", "governance": false}},
            "dev-b": {"manage": "self", "device": {"default_mode": "monitor"}}});
        assert!(check_data(&data).is_ok());

        let refused = |edit: &dyn Fn(&mut Value)| {
            let mut bad = data.clone();
            edit(&mut bad);
            check_data(&bad).unwrap_err()
        };
        assert!(refused(&|d| d["workstations"]["bad id"] = json!({})).contains("device id"));
        assert!(refused(&|d| d["workstations"]["dev-a"]["rules"] = json!({})).contains("not a workstation setting"));
        assert!(refused(&|d| d["workstations"]["dev-a"]["manage"] = json!("full")).contains("manage can only be"));
        assert!(refused(&|d| d["workstations"]["dev-a"]["device"]["governance"] = json!("off")).contains("workstation dev-a device settings: governance must be true or false"));
        assert!(refused(&|d| d["workstations"]["dev-a"]["device"] = json!([])).contains("must be an object"));
        assert!(refused(&|d| d["workstations"]["dev-a"] = json!(1)).contains("must be an object"));
        assert!(refused(&|d| d["groups"]["g"]["device"]["governance"] = json!(1)).contains("group g device settings: governance"));
        assert!(refused(&|d| d["device"]["governance"] = json!("x")).contains("device settings: governance must be true or false"));

        save_draft(&setup.policy_dir, &data).unwrap();
        publish(&setup.key, &setup.policy_dir, &setup.bundles(), 30).unwrap();
        let live = current_bundle(&setup.bundles()).unwrap();
        // dev-a: the organization's settings, its group's over them, its own over both. With governance off, an AI the
        // catalog requires nothing of passes; Cursor (a minimum level) and Clawdbot (blocked) stay governed.
        let a = Policy::from_bundle(&live, Some("dev-a")).unwrap();
        assert_eq!(a.data["device"], json!({"observe": false, "history_days": 7, "default_mode": "audit", "governance": false}));
        let (s, keys) = Settings::default().with_managed(&a.data["device"]);
        assert_eq!((s.default_mode, s.history_days(), s.governance_off), (Mode::Audit, 7, true));
        assert!(keys.contains(&"governance".to_string()));
        assert_eq!(["codex", "cursor", "clawdbot"].map(|id| s.disabled(id, &a.data["agents"])), [true, false, false]);
        assert!(a.data["self_managed"].is_null());
        // dev-b manages itself: nothing is managed whatever its group and its entry say, and the policy says so.
        let b = Policy::from_bundle(&live, Some("dev-b")).unwrap();
        assert!(b.data["device"].is_null() && b.data["self_managed"] == true);
        assert!(Settings::default().with_managed(&b.data["device"]).1.is_empty());
        // Anyone else has the organization's alone.
        let c = Policy::from_bundle(&live, Some("dev-c")).unwrap();
        assert_eq!(c.data["device"], json!({"observe": false, "history_days": 30, "default_mode": "govern"}));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_skill_library_is_checked_and_publishing_needs_every_package() {
        let dir = std::env::temp_dir().join(format!("tame-cc-library-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let setup = init(&dir).unwrap();
        let mut data: Value = serde_json::from_str(&fs::read_to_string(setup.policy_dir.join("data.json")).unwrap()).unwrap();
        let skill = dir.join("pdf-tools");
        fs::create_dir_all(&skill).unwrap();
        fs::write(skill.join("SKILL.md"), "---\ndescription: Fill in PDF forms\n---\n").unwrap();
        let imported = crate::skills::import(skill.to_str().unwrap(), None).unwrap();
        data["skill_library"] = json!({"pdf-tools": {"sha256": imported.sha256, "size": imported.size, "files": imported.files, "description": imported.description}});
        data["groups"] = json!({"g": {"name": "G", "devices": ["dev-a"], "assignments": {"claude-code": {"skills_install": ["pdf-tools"]}}}});
        assert!(check_data(&data).is_ok());

        let refused = |edit: &dyn Fn(&mut Value)| {
            let mut bad = data.clone();
            edit(&mut bad);
            check_data(&bad).unwrap_err()
        };
        assert!(refused(&|d| d["skill_library"][".."] = json!({"sha256": "ab".repeat(32)})).contains("do not start with '.'"));
        assert!(refused(&|d| d["skill_library"]["pdf-tools"]["sha256"] = json!("ABC")).contains("sha256"));
        assert!(refused(&|d| d["skill_library"]["pdf-tools"]["files"] = json!("two")).contains("whole number"));
        assert!(refused(&|d| d["agents"]["claude-code"]["skills_install"] = json!(["nope"])).contains("there is no skill nope"));
        assert!(refused(&|d| d["agents"]["claude-code"]["skills_install"] = json!([" "])).contains("list of names"));
        assert!(refused(&|d| d["assignments"]["dev-b"]["claude-code"]["skills_install"] = json!(["nope"])).contains("there is no skill nope"));
        assert!(refused(&|d| d["groups"]["g"]["assignments"]["claude-code"]["skills_install"] = json!(["pdf-tools", "nope"])).contains("there is no skill nope"));
        assert!(refused(&|d| { d["skill_library"] = json!({}); }).contains("there is no skill pdf-tools"));

        // Publishing needs the package this AgentTame Hub serves for every library entry.
        save_draft(&setup.policy_dir, &data).unwrap();
        assert!(publish(&setup.key, &setup.policy_dir, &setup.bundles(), 30).unwrap_err().contains("import the skill again"));
        let path = crate::skills::package_path(&setup.bundles(), &imported.sha256);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &imported.package).unwrap();
        publish(&setup.key, &setup.policy_dir, &setup.bundles(), 30).unwrap();

        // A group member's policy says to install it, through `current_catalog` too; the others' says nothing.
        let live = current_bundle(&setup.bundles()).unwrap();
        let member = Policy::from_bundle(&live, Some("dev-a")).unwrap();
        assert_eq!(member.data["agents"]["claude-code"]["skills_install"], json!(["pdf-tools"]));
        assert_eq!(member.data["agents"]["claude-code"]["skills_approved"], json!(["pdf-tools"])); // what the organization installs, it approves
        // ...unless it monitors it: then each use is still recorded (WS-SKL-02), installed or not.
        let mut watched = member.data.clone();
        watched["agents"]["claude-code"]["skills_approved"] = Value::Null;
        watched["skills_registry"] = json!({"pdf-tools": {"status": "monitored"}});
        let watched = crate::for_device(watched, "dev-a");
        assert!(watched["agents"]["claude-code"]["skills_approved"].is_null() && watched["agents"]["claude-code"]["skills_install"] == json!(["pdf-tools"]));
        assert!(Policy::from_bundle(&live, Some("dev-b")).unwrap().data["agents"]["claude-code"]["skills_install"].is_null());
        let home = dir.join("home");
        let want = &crate::skills::wanted(&member.data, std::slice::from_ref(&home))[0];
        let claude = want.dirs.iter().find(|d| d.dir == home.join(".claude/skills")).unwrap();
        assert_eq!((claude.want.len(), claude.want[0].name.as_str(), claude.want[0].sha256.as_str()), (1, "pdf-tools", imported.sha256.as_str()));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn web_users_management_and_last_admin_guard() {
        assert_eq!(Role::parse("admin"), Ok(Role::Admin));
        assert_eq!(Role::parse("viewer"), Ok(Role::Viewer));
        assert!(Role::parse("guest").is_err());

        let dir = std::env::temp_dir().join(format!("tame-cc-web-users-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        set_user(&dir, "alice", "SecretPass1!", Role::Admin).unwrap();
        assert_eq!(list_users(&dir).unwrap(), vec![("alice".into(), Role::Admin)]);

        let raw = fs::read_to_string(dir.join("auth.json")).unwrap();
        assert!(!raw.contains("SecretPass1!"), "password must never be stored in plaintext");
        assert!(raw.contains("\"iterations\": 100000"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("auth.json")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        assert!(set_user(&dir, "alice", "SecretPass1!", Role::Viewer).unwrap_err().contains("last administrator"));
        assert!(remove_user(&dir, "alice").unwrap_err().contains("last administrator"));

        set_user(&dir, "bob", "ViewerPass1!", Role::Viewer).unwrap();
        set_user(&dir, "carol", "AdminPass2!", Role::Admin).unwrap();
        assert_eq!(
            list_users(&dir).unwrap(),
            vec![("alice".into(), Role::Admin), ("bob".into(), Role::Viewer), ("carol".into(), Role::Admin)]
        );

        set_user(&dir, "alice", "SecretPass1!", Role::Viewer).unwrap();
        assert_eq!(remove_user(&dir, "bob").unwrap(), true);
        assert_eq!(remove_user(&dir, "missing").unwrap(), false);
        assert_eq!(list_users(&dir).unwrap(), vec![("alice".into(), Role::Viewer), ("carol".into(), Role::Admin)]);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn device_names_validate_persist_and_clear() {
        assert!(valid_device_name("Dev MacBook Pro").is_ok());
        assert!(valid_device_name("研究用-MacBook 🖥️").is_ok());
        assert!(valid_device_name("a".repeat(128).as_str()).is_ok());
        assert!(valid_device_name("a".repeat(129).as_str()).is_err());
        assert!(valid_device_name("Mac\nBook").is_err());
        assert!(valid_device_name("Mac\0Book").is_err());

        let dir = std::env::temp_dir().join(format!("tame-cc-devnames-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("devices.json");
        assert!(load_device_names(&path).is_empty());

        let mut names = BTreeMap::from([
            ("workstation.local".into(), "Lab Workstation".into()),
            ("dev-2".into(), "研究用-MacBook 🖥️".into()),
        ]);
        save_device_names(&path, &names).unwrap();
        assert_eq!(load_device_names(&path), names);

        // Corrupt or invalid entries in devices.json are ignored cleanly on load.
        fs::write(
            &path,
            json!({"names": {
                "workstation.local": "  Lab Workstation  ",
                "bad id": "Ignored",
                "dev-empty": "   ",
                "dev-ctrl": "Bad\nName",
                "dev-num": 42
            }})
            .to_string(),
        )
        .unwrap();
        assert_eq!(load_device_names(&path), BTreeMap::from([("workstation.local".into(), "Lab Workstation".into())]));

        names.remove("dev-2");
        save_device_names(&path, &names).unwrap();
        assert_eq!(load_device_names(&path), BTreeMap::from([("workstation.local".into(), "Lab Workstation".into())]));

        names.clear();
        save_device_names(&path, &names).unwrap();
        assert!(load_device_names(&path).is_empty());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn remove_device_prunes_evidence_and_draft_policy() {
        let dir = std::env::temp_dir().join(format!("tame-cc-remove-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ev_path = dir.join("evidence.jsonl");
        assert_eq!(prune_device_evidence(&ev_path, "dev-a", u64::MAX).unwrap(), 0);

        let lines = [
            json!({"resource": {"device.id": "dev-a"}, "body": {"ts_ms": 100, "call": {"agent": "cursor"}}}),
            json!({"resource": {"device.id": "dev-b"}, "body": {"ts_ms": 200, "call": {"agent": "claude-code"}}}),
            json!({"resource": {"device.id": "dev-a"}, "body": {"ts_ms": 300, "event": "tame.inventory", "inventory": []}}),
        ];
        fs::write(&ev_path, lines.iter().map(Value::to_string).collect::<Vec<_>>().join("\n") + "\n").unwrap();

        assert_eq!(prune_device_evidence(&ev_path, "dev-a", u64::MAX).unwrap(), 2);
        assert_eq!(prune_device_evidence(&ev_path, "dev-a", u64::MAX).unwrap(), 0);
        let sync = load_evidence_sync(&ev_path);
        assert!(!sync.devices.contains_key("dev-a"));
        assert!(sync.devices.contains_key("dev-b"));

        let mut draft = json!({
            "workstations": {"dev-a": {"manage": "self"}, "dev-b": {"device": {"observe": true}}},
            "assignments": {"dev-a": {"cursor": {"status": "blocked"}}, "dev-b": {"*": {"ruleset": "strict"}}},
            "groups": {"lab": {"name": "Lab", "devices": ["dev-a", "dev-b"]}},
        });
        assert!(prune_device_from_draft_value(&mut draft, "dev-a"));
        assert!(!prune_device_from_draft_value(&mut draft, "dev-a"));
        assert!(draft["workstations"].get("dev-a").is_none() && draft["workstations"].get("dev-b").is_some());
        assert!(draft["assignments"].get("dev-a").is_none() && draft["assignments"].get("dev-b").is_some());
        assert_eq!(draft["groups"]["lab"]["devices"], json!(["dev-b"]));

        assert!(prune_device_from_draft_value(&mut draft, "dev-b"));
        assert!(draft.get("workstations").is_none());
        assert!(draft.get("assignments").is_none());
        assert_eq!(draft["groups"]["lab"]["devices"], json!([]));

        fs::remove_dir_all(&dir).unwrap();
    }
}
