//! A cluster of AgentTame Hubs. Every node keeps its own data folder and works alone; nodes that can reach one another
//! pull from each other every few seconds and converge: eventual consistency, last writer wins.
//!
//! What replicates:
//! * Registers: `policy`, `name:<device>` and `answer:<device>:<id>`. One value per key, stamped `(version, datetime,
//!   node id)` ([`Stamp`]). A node adopts a peer's value only when its stamp is strictly greater, and keeps the stamp it
//!   was given (stamping again on adoption would have two nodes hand a value back and forth for ever). A local change is
//!   found by hashing what the node holds against what it stamped last ([`observe`]), so every way of changing the data
//!   folder counts: the console's, or `tamehub publish`.
//! * `policy` is the PUBLISHED policy (rule files and data), never the bundle: each node signs with its own key and its
//!   workstations pin that key. Adopting writes the policy folder and publishes it here under this node's own revision.
//! * Device check-ins (newest `last_seen_ms` wins), device removals (a datetime per device: evidence and check-ins from
//!   after it bring the device back) and evidence (each node's evidence file read from a byte offset and deduplicated,
//!   so a record reaches a node by any route, once).
//!
//! Not replicated: users and passwords, console preferences, unpublished drafts and signing keys. A workstation stays
//! with the node it is linked to (and the key that node signs with); it does not fail over to another node.
//! Nodes should keep roughly the same clock (NTP): datetimes break ties between concurrent edits and tell whether a
//! device was removed before or after its latest evidence.
//!
//! Peers talk over `/v1/cluster/*` on the listener, with the cluster's shared secret in `x-tame-cluster`. That is plain
//! HTTP unless something in front adds TLS, and evidence is sensitive: keep it on a network you trust.
//! Lock order: `cc.edits`, then the cluster state, then the stores (names, check-ins, evidence). No network I/O under any of them.

use std::thread;

use super::*;
use crate::skills;

const MAX_NODES: usize = 64;
const MAX_NAME: usize = 64;
/// The largest request or reply: a policy with its rule files, or a chunk of evidence.
const BODY_MAX: u64 = 16 << 20;
const REPLY_MAX: u64 = 64 << 20;
const CALL_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_INTERVAL_MS: u64 = 5000;
/// What `evidence_since` returns at most in one call.
const EVIDENCE_CHUNK: usize = 5000;
/// The hash of a deleted value.
const TOMB: &str = "-";

/// Orders two writes of one key: the higher version, then the later datetime, then the greater node id (so two nodes
/// always agree which of two writes made at once wins).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Stamp {
    pub ver: u64,
    pub ts_ms: u64,
    pub node: String,
}

/// What this node last stamped for a key, and the hash of the value that stamp is for (`TOMB` once deleted).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reg {
    pub stamp: Stamp,
    pub hash: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Member {
    pub name: String,
    pub url: String,
    pub ts_ms: u64,
    #[serde(default)]
    pub removed: bool,
}

/// Where this node has read a peer's evidence up to.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Cursor {
    after: u64,
    epoch: Option<u64>,
}

/// This node's side of the cluster, kept in `<data>/cluster.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    pub node_id: String,
    pub name: String,
    /// Where the other nodes reach this one.
    pub url: String,
    pub secret: String,
    /// Every node the cluster has had, this one included; a removed one stays, as a tombstone.
    pub members: BTreeMap<String, Member>,
    pub regs: BTreeMap<String, Reg>,
    /// Devices removed, and when.
    #[serde(default)]
    pub removed: BTreeMap<String, u64>,
    #[serde(default)]
    cursors: BTreeMap<String, Cursor>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Entry {
    stamp: Stamp,
    #[serde(default)]
    value: Value,
}

/// What this node knows of a peer from its own attempts: not shared.
#[derive(Clone, Default)]
struct PeerStatus {
    last_try_ms: u64,
    last_ok_ms: u64,
    /// Whether the latest attempt reached the peer.
    ok: bool,
    error: String,
    root: String,
    info: Value,
    evidence: u64,
}

#[derive(Default)]
pub struct Inner {
    cfg: Option<Config>,
    status: BTreeMap<String, PeerStatus>,
    /// The last notable thing that happened to this node's membership or data, for the console.
    event: String,
}

pub struct Cluster {
    path: Option<PathBuf>,
    inner: Mutex<Inner>,
    /// One round at a time, whoever starts it.
    round: Mutex<()>,
    interval_ms: u64,
}

impl Cluster {
    pub fn load(setup: Option<&Setup>) -> Cluster {
        let path = setup.map(|s| s.dir.join("cluster.json"));
        let cfg = path.as_ref().and_then(|p| fs::read_to_string(p).ok()).and_then(|t| {
            serde_json::from_str::<Config>(&t).map_err(|e| eprintln!("tamehub: cluster.json: {e}: starting outside a cluster")).ok()
        });
        let interval_ms = std::env::var("TAMEHUB_CLUSTER_INTERVAL_MS").ok().and_then(|v| v.parse::<u64>().ok()).filter(|ms| *ms >= 50);
        Cluster { path, inner: Mutex::new(Inner { cfg, ..Inner::default() }), round: Mutex::new(()), interval_ms: interval_ms.unwrap_or(DEFAULT_INTERVAL_MS) }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        lock(&self.inner)
    }

    fn secret(&self) -> Option<String> {
        self.lock().cfg.as_ref().map(|c| c.secret.clone())
    }

    fn save(&self, inner: &Inner) -> Result<(), String> {
        let Some(path) = &self.path else { return Ok(()) };
        match &inner.cfg {
            Some(cfg) => write_private(path, (serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())? + "\n").as_bytes()),
            None => match fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(format!("{}: {e}", path.display())),
                _ => Ok(()),
            },
        }
    }

    /// Writes the state down; a failure is shown in the console rather than stopping a round.
    fn persist(&self, g: &mut Inner) {
        if let Err(e) = self.save(g) {
            g.event = format!("Not saved: {e}");
        }
    }

    /// The console removed a device here: the other nodes remove it too (see [`adopt`]). Call with `cc.edits` held.
    pub fn note_removed(&self, device: &str) {
        let mut g = self.lock();
        if let Some(cfg) = g.cfg.as_mut() {
            cfg.removed.insert(device.to_string(), link::now_ms());
            self.persist(&mut g);
        }
    }
}

// ---------------------------------------------------------------------------------------------- pure merge rules

fn hash_of(v: &Value) -> String {
    link::sha256_hex(v.to_string().as_bytes())[..16].to_string()
}

/// Stamps what changed since the last look: `view` is every value this node holds now. A new key gets `first_ver`
/// (a joining node uses 0, so the cluster's values outrank what it came with), a changed one the next version, and a key
/// that is gone is stamped as deleted. Returns whether anything was stamped.
pub fn observe(cfg: &mut Config, view: &BTreeMap<String, Value>, now: u64, first_ver: u64) -> bool {
    let me = cfg.node_id.clone();
    let mut changed = false;
    for (key, value) in view {
        let hash = hash_of(value);
        match cfg.regs.get_mut(key) {
            Some(reg) if reg.hash == hash => {}
            Some(reg) => {
                *reg = Reg { stamp: Stamp { ver: reg.stamp.ver + 1, ts_ms: now, node: me.clone() }, hash };
                changed = true;
            }
            None => {
                cfg.regs.insert(key.clone(), Reg { stamp: Stamp { ver: first_ver, ts_ms: now, node: me.clone() }, hash });
                changed = true;
            }
        }
    }
    for (key, reg) in &mut cfg.regs {
        if reg.hash != TOMB && !view.contains_key(key) {
            *reg = Reg { stamp: Stamp { ver: reg.stamp.ver + 1, ts_ms: now, node: me.clone() }, hash: TOMB.into() };
            changed = true;
        }
    }
    changed
}

pub fn digest(cfg: &Config) -> BTreeMap<String, Stamp> {
    cfg.regs.iter().map(|(k, r)| (k.clone(), r.stamp.clone())).collect()
}

/// Two nodes with the same root hold the same registers.
pub fn root(digest: &BTreeMap<String, Stamp>) -> String {
    link::sha256_hex(serde_json::to_string(digest).unwrap_or_default().as_bytes())[..16].to_string()
}

fn known_key(key: &str) -> bool {
    key == "policy" || key.starts_with("name:") || key.starts_with("answer:")
}

/// What this node holds a strictly newer stamp for than `theirs` says, with the values.
fn newer(cfg: &Config, view: &BTreeMap<String, Value>, theirs: &BTreeMap<String, Stamp>) -> BTreeMap<String, Entry> {
    let mut out = BTreeMap::new();
    for (key, reg) in &cfg.regs {
        if theirs.get(key).is_some_and(|t| *t >= reg.stamp) {
            continue;
        }
        let value = if reg.hash == TOMB { Value::Null } else if let Some(v) = view.get(key) { v.clone() } else { continue };
        out.insert(key.clone(), Entry { stamp: reg.stamp.clone(), value });
    }
    out
}

/// The entries of a peer this node should take: known keys whose stamp is strictly greater than its own.
fn wanted<'a>(cfg: &Config, entries: &'a BTreeMap<String, Entry>) -> Vec<(&'a String, &'a Entry)> {
    entries.iter().filter(|(k, e)| known_key(k) && cfg.regs.get(*k).is_none_or(|r| e.stamp > r.stamp)).collect()
}

/// Records that this node now holds `held` (None: nothing) for `key` as of `stamp`, the stamp of whoever wrote it.
fn take(cfg: &mut Config, key: &str, stamp: &Stamp, held: Option<&Value>) {
    cfg.regs.insert(key.to_string(), Reg { stamp: stamp.clone(), hash: held.map_or_else(|| TOMB.to_string(), hash_of) });
}

/// Takes in the members a peer lists: the later word about a node wins. Returns whether anything changed.
fn merge_members(cfg: &mut Config, theirs: &BTreeMap<String, Member>) -> bool {
    let mut changed = false;
    for (id, m) in theirs {
        let fine = valid_id(id) && valid_name(&m.name).is_ok() && valid_url(&m.url).is_ok();
        let known = cfg.members.get(id);
        if fine && known.is_none_or(|mine| m.ts_ms > mine.ts_ms) && (known.is_some() || cfg.members.len() < MAX_NODES) {
            cfg.members.insert(id.clone(), m.clone());
            changed = true;
        }
    }
    changed
}

/// Whether `record` is evidence of a device removed at or after it was received.
fn gated(removed: &BTreeMap<String, u64>, record: &Value) -> bool {
    let device = record["resource"]["device.id"].as_str().unwrap_or_default();
    removed.get(device).is_some_and(|ts| record["received_ms"].as_u64().unwrap_or(0) <= *ts)
}

fn valid_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(format!("a name is 1 to {MAX_NAME} characters of plain text"));
    }
    Ok(name.to_string())
}

/// Where a node is reached: `http(s)://host:port`, no trailing slash.
fn valid_url(url: &str) -> Result<String, String> {
    let url = url.trim().trim_end_matches('/');
    let scheme = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://")).unwrap_or_default();
    if scheme.is_empty() || url.len() > 200 || !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains(['?', '#']) {
        return Err("an address looks like http://host:8480".into());
    }
    Ok(url.to_string())
}

/// A node as it introduces itself: `(id, name, url)`.
fn valid_node(v: &Value) -> Result<(String, String, String), String> {
    let id = v["node_id"].as_str().filter(|i| valid_id(i)).ok_or("a node has a 16 character id")?;
    Ok((id.to_string(), valid_name(v["name"].as_str().unwrap_or_default())?, valid_url(v["url"].as_str().unwrap_or_default())?))
}

// ------------------------------------------------------------------------------------- this node's data, as registers

fn published_policy(cc: &Cc) -> Option<Value> {
    current_bundle(&cc.bundles).map(|b| json!({"policies": b.policies, "data": b.data}))
}

/// Everything this node holds that replicates, by key.
fn local_view(cc: &Cc) -> BTreeMap<String, Value> {
    let mut view = BTreeMap::new();
    view.extend(published_policy(cc).map(|p| ("policy".to_string(), p)));
    for (id, name) in lock(&cc.device_names).iter() {
        view.insert(format!("name:{id}"), json!(name));
    }
    for d in read_decided(cc.setup.as_ref()) {
        view.insert(format!("answer:{}:{}", d["device"].as_str().unwrap_or_default(), d["id"].as_str().unwrap_or_default()), d);
    }
    view
}

/// Writes one adopted value into this node's own store; returns a note for the console, if any. Call with `cc.edits` held.
fn apply(cc: &Cc, key: &str, value: &Value) -> Result<Option<String>, String> {
    if key == "policy" {
        return adopt_policy(cc, value);
    }
    if let Some(id) = key.strip_prefix("name:") {
        return apply_name(cc, id, value).map(|()| None);
    }
    apply_answer(cc, key, value).map(|()| None)
}

fn apply_name(cc: &Cc, id: &str, value: &Value) -> Result<(), String> {
    if !device_id_ok(id) {
        return Err("not a device id".into());
    }
    let mut names = lock(&cc.device_names);
    let mut next = names.clone();
    match value.as_str().map(str::trim) {
        None if value.is_null() => drop(next.remove(id)),
        Some("") => drop(next.remove(id)),
        Some(name) => {
            valid_device_name(name)?;
            if !next.contains_key(id) && next.len() >= MAX_DEVICES {
                return Err("too many named devices".into());
            }
            next.insert(id.to_string(), name.to_string());
        }
        None => return Err("a name is text".into()),
    }
    if let Some(setup) = &cc.setup {
        save_device_names(&setup.dir.join("devices.json"), &next)?;
    }
    *names = next;
    Ok(())
}

fn apply_answer(cc: &Cc, key: &str, value: &Value) -> Result<(), String> {
    let setup = cc.setup.as_ref().ok_or("this AgentTame Hub has no data folder")?;
    let (device, id) = key.strip_prefix("answer:").and_then(|k| k.rsplit_once(':')).ok_or("not an answer key")?;
    if !device_id_ok(device) || id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("not an answer key".into());
    }
    let mut list = read_decided(Some(setup));
    list.retain(|d| !(d["device"] == device && d["id"] == id));
    if !value.is_null() {
        let fine = value["device"] == device
            && value["id"] == id
            && matches!(value["status"].as_str(), Some("approved" | "blocked" | "dismissed"))
            && matches!(value["scope"].as_str(), Some("device" | "group" | "fleet" | ""))
            && value["ts_ms"].is_u64();
        if !fine {
            return Err("not an answer".into());
        }
        list.push(json!({"device": device, "id": id, "status": value["status"], "scope": value["scope"], "ts_ms": value["ts_ms"]}));
    }
    list.drain(..list.len().saturating_sub(MAX_DECIDED));
    link::write_atomic(&setup.dir.join("requests.json"), json!({"decided": list}).to_string().as_bytes()).map_err(|e| e.to_string())
}

/// A rule file's name: plain, ending `.rego`, so a peer can never name a path.
fn rego_name(name: &str) -> bool {
    let stem = name.strip_suffix(".rego").unwrap_or_default();
    !stem.is_empty() && name.len() <= 100 && !stem.starts_with('.') && stem.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Makes a peer's published policy this node's: the policy folder is rewritten and published here, so this node signs it
/// and its own workstations take it. Nothing is written unless the policy compiles. An unpublished draft is first kept
/// under `<data>/cluster-backup/`.
// shortcut: the whole policy is one register, so edits made at once on two nodes keep the later whole; merge per key
// (rule set, group, device) when that loses real work.
fn adopt_policy(cc: &Cc, value: &Value) -> Result<Option<String>, String> {
    let setup = cc.setup.as_ref().ok_or("this AgentTame Hub has no data folder")?;
    let published = current_bundle(&cc.bundles);
    if published.as_ref().is_some_and(|b| json!({"policies": b.policies, "data": b.data}) == *value) {
        return Ok(None);
    }
    let files = value["policies"].as_object().ok_or("the policy has no rule files")?;
    let mut sources = Vec::new();
    for (name, text) in files {
        if !rego_name(name) {
            return Err(format!("{name:?} is not a rule file name"));
        }
        sources.push((name.clone(), text.as_str().ok_or("a rule file is text")?.to_string()));
    }
    if !value["data"].is_object() {
        return Err("the policy has no data".into());
    }
    let data = serde_json::to_string_pretty(&value["data"]).map_err(|e| e.to_string())? + "\n";
    Policy::from_sources(sources.clone(), Some(&data))?;
    let note = backup_draft(setup, published.as_ref())?;
    for (name, body) in &sources {
        link::write_atomic(&setup.policy_dir.join(name), body.as_bytes()).map_err(|e| format!("{name}: {e}"))?;
    }
    for entry in fs::read_dir(&setup.policy_dir).map_err(|e| e.to_string())?.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".rego") && !files.contains_key(&name) {
            fs::remove_file(entry.path()).map_err(|e| format!("{name}: {e}"))?;
        }
    }
    link::write_atomic(&setup.policy_dir.join("data.json"), data.as_bytes()).map_err(|e| format!("data.json: {e}"))?;
    publish(&setup.key, &setup.policy_dir, &cc.bundles, 30)?;
    Ok(note)
}

/// Keeps the draft `data.json` when it is not what is published, because adopting a policy replaces it.
fn backup_draft(setup: &Setup, published: Option<&Bundle>) -> Result<Option<String>, String> {
    let Ok(old) = fs::read_to_string(setup.policy_dir.join("data.json")) else { return Ok(None) };
    let unpublished = match (serde_json::from_str::<Value>(&old), published) {
        (Ok(draft), Some(b)) => draft != b.data,
        _ => false,
    };
    if !unpublished {
        return Ok(None);
    }
    let dir = setup.dir.join("cluster-backup");
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let file = dir.join(format!("data-{}.json", link::now_ms()));
    fs::write(&file, old).map_err(|e| format!("{}: {e}", file.display()))?;
    Ok(Some(format!("Your unpublished draft was kept in {}.", file.display())))
}

/// Gets the skill packages a peer's policy lists that this node lacks, checking each against the hash the policy gives.
fn fetch_skills(cc: &Cc, agent: &ureq::Agent, url: &str, secret: &str, policy: &Value) -> Result<(), String> {
    for (name, entry) in policy["data"]["skill_library"].as_object().into_iter().flatten() {
        let sha = entry["sha256"].as_str().unwrap_or_default();
        let path = skills::package_path(&cc.bundles, sha);
        if !skills::is_sha256(sha) || path.is_file() {
            continue; // a bad entry is refused when the policy is published
        }
        let mut resp = agent.get(&format!("{url}/v1/skills/{sha}")).header("x-tame-cluster", secret).call().map_err(|e| format!("skill {name}: {e}"))?;
        if resp.status().as_u16() != 200 {
            return Err(format!("skill {name}: {url} answered HTTP {}", resp.status().as_u16()));
        }
        let bytes = resp.body_mut().with_config().limit(skills::MAX_PACKAGE).read_to_vec().map_err(|e| format!("skill {name}: {e}"))?;
        skills::verify(&bytes, sha).map_err(|e| format!("skill {name}: {e}"))?;
        fs::create_dir_all(path.parent().unwrap_or(&cc.bundles)).map_err(|e| e.to_string())?;
        // Another peer's round may have stored the same package a moment ago: then it is there, which is all that is wanted.
        if let Err(e) = link::write_atomic(&path, &bytes)
            && !path.is_file()
        {
            return Err(format!("skill {name}: {}: {e}", path.display()));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------- serving peers

fn call(agent: &ureq::Agent, base: &str, path: &str, secret: &str, body: Option<&Value>) -> Result<(u16, Value), String> {
    let url = format!("{base}{path}");
    let mut resp = match body {
        Some(b) => agent.post(&url).header("x-tame-cluster", secret).header("content-type", "application/json").send(b.to_string()),
        None => agent.get(&url).header("x-tame-cluster", secret).call(),
    }
    .map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().with_config().limit(REPLY_MAX).read_to_string().map_err(|e| e.to_string())?;
    Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
}

/// This node as it tells the others and the console.
fn node_info(cc: &Cc, cfg: &Config) -> Value {
    json!({
        "node_id": cfg.node_id,
        "name": cfg.name,
        "url": cfg.url,
        "revision": current_bundle(&cc.bundles).map(|b| b.revision),
        // Only the devices that poll this node: the others are check-ins taken from a peer.
        "devices": lock(&cc.checkins).values().filter(|c| c.get("node").is_none()).count(),
        "key": cc.setup.as_ref().map(|s| link::fingerprint(&s.public_key)),
        "policy": cfg.regs.get("policy").map(|r| &r.stamp),
        "now_ms": link::now_ms(),
    })
}

/// `/v1/cluster/{join,sync,leave}` and `GET /v1/cluster/evidence`: another node, on the cluster's secret.
pub fn serve(conn: &TcpStream, reader: &mut BufReader<&TcpStream>, req: &Request, cc: &Cc) -> io::Result<()> {
    let secret = cc.cluster.secret();
    let known = matches!((&secret, req.header("x-tame-cluster")), (Some(s), Some(h)) if ct_eq(h.as_bytes(), s.as_bytes()));
    // The body is read before any refusal, so the answer is not lost to a reset; a stranger's is read only up to a small bound.
    let body = if req.method == "POST" {
        match http::read_body(reader, req, if known { BODY_MAX } else { 64 << 10 }) {
            Ok(b) => b,
            Err(_) => return http::json(conn, "413 Payload Too Large", &json!({"error": "request too large"})),
        }
    } else {
        Vec::new()
    };
    if secret.is_none() {
        return http::json(conn, "409 Conflict", &json!({"error": "this AgentTame Hub is not in a cluster"}));
    }
    if !known {
        return http::json(conn, "401 Unauthorized", &json!({"error": "the cluster secret is wrong"}));
    }
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    let (status, out) = match req.path.as_str() {
        "/v1/cluster/join" => serve_join(cc, &body),
        "/v1/cluster/sync" => serve_sync(cc, &body),
        "/v1/cluster/leave" => serve_leave(cc, &body),
        _ => {
            let after = req.param("after").and_then(|v| v.parse().ok()).unwrap_or(0);
            let epoch = req.param("epoch").and_then(|v| v.parse().ok());
            ("200 OK", evidence_since(&cc.evidence, after, epoch, cc.evidence_epoch.load(Ordering::Acquire)))
        }
    };
    http::json(conn, status, &out)
}

fn not_in_cluster() -> (&'static str, Value) {
    ("409 Conflict", json!({"error": "this AgentTame Hub is not in a cluster"}))
}

fn serve_join(cc: &Cc, body: &Value) -> (&'static str, Value) {
    let (id, name, url) = match valid_node(&body["node"]) {
        Ok(n) => n,
        Err(e) => return ("400 Bad Request", json!({"error": e})),
    };
    let mut g = cc.cluster.lock();
    let Some(cfg) = g.cfg.as_mut() else { return not_in_cluster() };
    if !cfg.members.contains_key(&id) && cfg.members.len() >= MAX_NODES {
        return ("409 Conflict", json!({"error": format!("a cluster has at most {MAX_NODES} nodes")}));
    }
    cfg.members.insert(id, Member { name: name.clone(), url, ts_ms: link::now_ms(), removed: false });
    let reply = json!({"node": node_info(cc, cfg), "members": cfg.members});
    g.event = format!("{name} joined");
    cc.cluster.persist(&mut g);
    ("200 OK", reply)
}

fn serve_leave(cc: &Cc, body: &Value) -> (&'static str, Value) {
    let mut g = cc.cluster.lock();
    let Some(cfg) = g.cfg.as_mut() else { return not_in_cluster() };
    let id = body["node_id"].as_str().unwrap_or_default();
    let Some(member) = cfg.members.get_mut(id).filter(|_| id != cfg.node_id) else {
        return ("404 Not Found", json!({"error": "no such node"}));
    };
    (member.removed, member.ts_ms) = (true, link::now_ms());
    let name = member.name.clone();
    g.event = format!("{name} left");
    cc.cluster.persist(&mut g);
    ("200 OK", json!({"ok": true}))
}

/// What this node has that the requester lacks: registers (by the stamps in its digest), check-ins (by `last_seen_ms`),
/// the removals it knows of, and the members, so every node hears of every other.
fn serve_sync(cc: &Cc, body: &Value) -> (&'static str, Value) {
    let from = match valid_node(&body["node"]) {
        Ok(n) => n,
        Err(e) => return ("400 Bad Request", json!({"error": e})),
    };
    let theirs: BTreeMap<String, Stamp> = serde_json::from_value(body["digest"].clone()).unwrap_or_default();
    let seen: BTreeMap<String, u64> = serde_json::from_value(body["checkins"].clone()).unwrap_or_default();
    let mut g = cc.cluster.lock();
    let Some(cfg) = g.cfg.as_mut() else { return not_in_cluster() };
    if cfg.members.get(&from.0).is_some_and(|m| m.removed) {
        return ("403 Forbidden", json!({"error": "removed"}));
    }
    let now = link::now_ms();
    let mut changed = false;
    if !cfg.members.contains_key(&from.0) && cfg.members.len() < MAX_NODES {
        cfg.members.insert(from.0, Member { name: from.1, url: from.2, ts_ms: now, removed: false });
        changed = true;
    }
    let view = local_view(cc);
    changed |= observe(cfg, &view, now, 1);
    let checkins: BTreeMap<String, Value> = lock(&cc.checkins)
        .iter()
        .filter(|(id, c)| c["last_seen_ms"].as_u64().unwrap_or(0) > seen.get(*id).copied().unwrap_or(0))
        .map(|(id, c)| (id.clone(), c.clone()))
        .collect();
    let reply = json!({
        "node": node_info(cc, cfg),
        "members": cfg.members,
        "root": root(&digest(cfg)),
        "entries": newer(cfg, &view, &theirs),
        "checkins": checkins,
        "removed": cfg.removed,
    });
    if changed {
        cc.cluster.persist(&mut g);
    }
    ("200 OK", reply)
}

// ------------------------------------------------------------------------------------------------ pulling from peers

#[derive(Deserialize)]
struct Reply {
    node: Value,
    #[serde(default)]
    members: BTreeMap<String, Member>,
    #[serde(default)]
    root: String,
    #[serde(default)]
    entries: BTreeMap<String, Entry>,
    #[serde(default)]
    checkins: BTreeMap<String, Value>,
    #[serde(default)]
    removed: BTreeMap<String, u64>,
}

#[derive(Default)]
struct Outcome {
    /// What could not be taken from this peer, to show in the console.
    problems: Vec<String>,
    notes: Vec<String>,
    adopted: usize,
    evidence: usize,
}

fn mark(cc: &Cc, id: &str, f: impl FnOnce(&mut PeerStatus)) {
    f(cc.cluster.lock().status.entry(id.to_string()).or_default());
}

fn leave_local(cc: &Cc, why: &str) {
    let mut g = cc.cluster.lock();
    g.cfg = None;
    g.status.clear();
    g.event = why.to_string();
    cc.cluster.persist(&mut g);
}

/// One pull from one peer: registers, check-ins, removals and members, then its evidence.
fn sync_peer(cc: &Cc, agent: &ureq::Agent, id: &str, url: &str) -> Result<Outcome, String> {
    let (secret, request) = {
        let g = cc.cluster.lock();
        let cfg = g.cfg.as_ref().ok_or("not in a cluster")?;
        let seen: BTreeMap<String, u64> = lock(&cc.checkins).iter().map(|(d, c)| (d.clone(), c["last_seen_ms"].as_u64().unwrap_or(0))).collect();
        let node = json!({"node_id": cfg.node_id, "name": cfg.name, "url": cfg.url});
        (cfg.secret.clone(), json!({"node": node, "digest": digest(cfg), "checkins": seen}))
    };
    let (status, reply) = call(agent, url, "/v1/cluster/sync", &secret, Some(&request))?;
    match status {
        200 => {}
        401 => return Err("the cluster secret is wrong".into()),
        403 if reply["error"] == "removed" => {
            leave_local(cc, "Removed from the cluster by another node");
            return Err("this node was removed from the cluster".into());
        }
        s => return Err(format!("HTTP {s}: {}", reply["error"].as_str().unwrap_or("no answer"))),
    }
    let mut reply: Reply = serde_json::from_value(reply).map_err(|e| format!("not a cluster reply: {e}"))?;
    let mut out = Outcome::default();
    // Skill packages come first: they are fetched over the network, and nothing is locked here.
    if let Some(policy) = reply.entries.get("policy")
        && let Err(e) = fetch_skills(cc, agent, url, &secret, &policy.value)
    {
        out.problems.push(format!("policy: {e}"));
        reply.entries.remove("policy");
    }
    adopt(cc, id, &reply, &mut out);
    match pull_evidence(cc, agent, id, url, &secret) {
        Ok(n) => out.evidence = n,
        Err(e) => out.problems.push(format!("evidence: {e}")),
    }
    mark(cc, id, |s| {
        (s.ok, s.last_ok_ms, s.root, s.info) = (true, link::now_ms(), reply.root.clone(), reply.node.clone());
        s.error = out.problems.join("; ");
        s.evidence += out.evidence as u64;
    });
    Ok(out)
}

/// Takes in what a peer sent, in one go under `cc.edits` and the cluster state, so a local edit cannot slip between a value
/// being written and its stamp being kept.
fn adopt(cc: &Cc, peer: &str, r: &Reply, out: &mut Outcome) {
    let _edit = lock(&cc.edits);
    let mut g = cc.cluster.lock();
    let Some(cfg) = g.cfg.as_mut() else { return };
    let view = local_view(cc);
    let mut changed = observe(cfg, &view, link::now_ms(), 1); // local edits first: one made since the last look outranks the peer's older value
    changed |= merge_members(cfg, &r.members);
    for (device, ts) in &r.removed {
        if !device_id_ok(device) || *ts <= cfg.removed.get(device).copied().unwrap_or(0) || cfg.removed.len() >= MAX_DEVICES {
            continue;
        }
        changed = true;
        cfg.removed.insert(device.clone(), *ts);
        let alive = lock(&cc.checkins).get(device).and_then(|c| c["last_seen_ms"].as_u64()).is_some_and(|seen| seen > *ts);
        if !alive && let Err(e) = purge_device(cc, device, *ts) {
            out.problems.push(format!("removing {device}: {e}"));
        }
    }
    let mut taken = Vec::new();
    for (key, entry) in wanted(cfg, &r.entries) {
        match apply(cc, key, &entry.value) {
            Ok(note) => {
                out.notes.extend(note);
                taken.push((key, &entry.stamp));
            }
            Err(e) => out.problems.push(format!("{key}: {e}")),
        }
    }
    let held = local_view(cc); // what is there now is what was stamped, whatever the value looked like on the way in
    for (key, stamp) in &taken {
        take(cfg, key, stamp, held.get(*key));
    }
    out.adopted = taken.len();
    changed |= out.adopted > 0;
    merge_checkins(cc, cfg, peer, &r.checkins);
    let name = cfg.members.get(peer).map_or("a peer", |m| m.name.as_str()).to_string();
    let gone = cfg.members.get(&cfg.node_id).is_some_and(|m| m.removed);
    if gone {
        g.cfg = None;
        g.status.clear();
        g.event = "Removed from the cluster".into();
    } else if out.adopted > 0 || !out.notes.is_empty() {
        let kept = out.notes.join(" ");
        g.event = format!("Took {} change{} from {name}. {kept}", out.adopted, if out.adopted == 1 { "" } else { "s" }).trim().to_string();
    }
    if changed || gone {
        cc.cluster.persist(&mut g);
    }
}

/// Check-ins from a peer, newest wins; a removed device's older ones are left out. A device that polls another node keeps
/// its origin (`node`, and `via`, that node's name): the revision it runs is in that node's numbering, so it is kept as
/// `node_revision` and `revision` is left empty here, and this node does not count the device as its own.
fn merge_checkins(cc: &Cc, cfg: &Config, peer: &str, theirs: &BTreeMap<String, Value>) {
    let mut mine = lock(&cc.checkins);
    for (id, c) in theirs {
        let seen = c["last_seen_ms"].as_u64().unwrap_or(0);
        let held = mine.get(id).map(|m| m["last_seen_ms"].as_u64().unwrap_or(0));
        let room = held.is_some() || mine.len() < MAX_DEVICES;
        if !(device_id_ok(id) && seen > 0 && room && held.is_none_or(|h| seen > h) && !cfg.removed.get(id).is_some_and(|ts| seen <= *ts)) {
            continue;
        }
        let origin = c["node"].as_str().filter(|n| valid_id(n)).unwrap_or(peer);
        let revision = c["node_revision"].as_u64().or_else(|| c["revision"].as_u64());
        let mut entry = json!({"device_id": id, "revision": revision, "last_seen_ms": seen, "address": c["address"].as_str()});
        if origin != cfg.node_id {
            let via = c["via"].as_str().and_then(|v| valid_name(v).ok()).or_else(|| cfg.members.get(origin).map(|m| m.name.clone()));
            entry["node"] = json!(origin);
            entry["via"] = json!(via.unwrap_or_else(|| origin[..6].to_string()));
            entry["node_revision"] = json!(revision);
            entry["revision"] = Value::Null;
        }
        mine.insert(id.clone(), entry);
    }
}

/// Reads a peer's evidence file from where it was left off. What this node already has is dropped by `ingest_records`.
// shortcut: a peer's file holds what it pulled from the others too, so each record crosses the network once per other
// node; serve only what the peer ingested itself (full mesh) when clusters grow past a handful of nodes.
fn pull_evidence(cc: &Cc, agent: &ureq::Agent, id: &str, url: &str, secret: &str) -> Result<usize, String> {
    let mut total = 0;
    let mut moved = false;
    let done = (|| {
        for _ in 0..1000 {
            let cursor = cc.cluster.lock().cfg.as_ref().and_then(|c| c.cursors.get(id).cloned()).unwrap_or_default();
            let epoch = cursor.epoch.map_or_else(String::new, |e| format!("&epoch={e}"));
            let (status, reply) = call(agent, url, &format!("/v1/cluster/evidence?after={}{epoch}", cursor.after), secret, None)?;
            if status != 200 {
                return Err(format!("HTTP {status}"));
            }
            let next = reply["next"].as_u64().ok_or("no offset in the reply")?;
            let records = reply["records"].as_array().cloned().unwrap_or_default();
            let count = records.len();
            let removed = cc.cluster.lock().cfg.as_ref().map(|c| c.removed.clone()).unwrap_or_default();
            let fresh = records.into_iter().filter(|r| r.is_object() && !gated(&removed, r)).collect();
            total += ingest_records(cc, fresh).map_err(|e| e.to_string())?;
            let epoch = reply["epoch"].as_u64();
            match cc.cluster.lock().cfg.as_mut() {
                Some(cfg) => moved |= cfg.cursors.insert(id.to_string(), Cursor { after: next, epoch }).is_none_or(|old| (old.after, old.epoch) != (next, epoch)),
                None => return Ok(()),
            }
            if count < EVIDENCE_CHUNK {
                break;
            }
        }
        Ok(())
    })();
    if moved {
        let mut g = cc.cluster.lock();
        cc.cluster.persist(&mut g);
    }
    done.map(|()| total)
}

fn run_round(cc: &Cc) {
    let peers: Vec<(String, String)> = {
        let mut g = cc.cluster.lock();
        let Some(cfg) = g.cfg.as_mut() else { return };
        if observe(cfg, &local_view(cc), link::now_ms(), 1) {
            cc.cluster.persist(&mut g);
        }
        let cfg = g.cfg.as_ref().expect("checked above");
        cfg.members.iter().filter(|(id, m)| **id != cfg.node_id && !m.removed).map(|(id, m)| (id.clone(), m.url.clone())).collect()
    };
    let agent = link::http_agent(CALL_TIMEOUT);
    // One thread per peer, so a node that does not answer holds up only itself.
    thread::scope(|scope| {
        for (id, url) in &peers {
            let agent = &agent;
            scope.spawn(move || {
                mark(cc, id, |s| s.last_try_ms = link::now_ms());
                if let Err(e) = sync_peer(cc, agent, id, url) {
                    mark(cc, id, |s| (s.ok, s.error) = (false, e));
                }
            });
        }
    });
}

/// One round now, or none when another is running (the periodic one).
fn round(cc: &Cc, wait: bool) {
    let guard = if wait { Some(lock(&cc.cluster.round)) } else { cc.cluster.round.try_lock().ok() };
    if guard.is_some() {
        run_round(cc);
    }
}

/// Pulls from every other node, every interval, for as long as the process runs.
pub fn spawn(cc: Arc<Cc>) {
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_millis(cc.cluster.interval_ms));
            round(&cc, false);
        }
    });
}

// ------------------------------------------------------------------------------------------------------- the console

type Failure = (&'static str, String);

fn conflict(why: &str) -> Failure {
    ("409 Conflict", why.to_string())
}

/// `GET /api/cluster`: this node, and every node it knows with what this node last saw of it. The secret goes to administrators only.
pub fn status(cc: &Cc, admin: bool) -> Value {
    let mut g = cc.cluster.lock();
    let inner = &mut *g;
    let Some(cfg) = inner.cfg.as_mut() else { return json!({"available": cc.setup.is_some(), "enabled": false}) };
    if observe(cfg, &local_view(cc), link::now_ms(), 1) {
        cc.cluster.persist(&mut g);
    }
    let inner = &*g;
    let Some(cfg) = inner.cfg.as_ref() else { return json!({"available": true, "enabled": false}) };
    let my_root = root(&digest(cfg));
    let nodes: Vec<Value> = cfg
        .members
        .iter()
        .map(|(id, m)| {
            let me = *id == cfg.node_id;
            let seen = inner.status.get(id).cloned().unwrap_or_default();
            let info = if me { node_info(cc, cfg) } else { seen.info.clone() };
            let state = match (me, m.removed) {
                (_, true) => "removed",
                (true, _) => "self",
                _ if seen.last_try_ms == 0 => "unknown",
                _ if seen.ok => "online",
                _ => "offline",
            };
            json!({
                "node_id": id, "name": m.name, "url": m.url, "self": me, "removed": m.removed, "state": state,
                "last_sync_ms": seen.last_ok_ms, "last_error": seen.error, "evidence": seen.evidence,
                "in_sync": me || (seen.ok && seen.root == my_root),
                "revision": info["revision"], "devices": info["devices"], "policy": info["policy"], "key": info["key"],
            })
        })
        .collect();
    let mut out = json!({
        "available": true, "enabled": true, "node_id": cfg.node_id, "name": cfg.name, "url": cfg.url, "root": my_root,
        "interval_ms": cc.cluster.interval_ms, "event": inner.event, "nodes": nodes,
    });
    if admin {
        out["secret"] = json!(cfg.secret);
    }
    out
}

/// `POST /api/cluster/{create,join,leave,sync}` (administrators): answers with the cluster's status.
pub fn act(conn: &TcpStream, path: &str, body: &[u8], cc: &Cc) -> io::Result<()> {
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let done = match path {
        "/api/cluster/create" => create(cc, &body),
        "/api/cluster/join" => join(cc, &body),
        "/api/cluster/leave" => leave(cc, &body),
        _ => match cc.cluster.secret() {
            Some(_) => Ok(round(cc, true)),
            None => Err(conflict("this AgentTame Hub is not in a cluster")),
        },
    };
    match done {
        Ok(()) => http::json(conn, "200 OK", &status(cc, true)),
        Err((code, error)) => http::json(conn, code, &json!({"error": error})),
    }
}

/// The name and the address the other nodes reach this node at, from the console's form.
fn identity(cc: &Cc, body: &Value, address: &str) -> Result<(String, String), Failure> {
    if cc.setup.is_none() {
        return Err(conflict("a cluster needs this AgentTame Hub's data folder: start it with --data DIR"));
    }
    let name = body["name"].as_str().map(str::trim).filter(|n| !n.is_empty()).map_or_else(crate::os::hostname, str::to_string);
    let name = valid_name(&name).map_err(|e| ("400 Bad Request", e))?;
    let default = format!("http://127.0.0.1:{}", cc.port);
    let url = valid_url(body[address].as_str().filter(|u| !u.trim().is_empty()).unwrap_or(&default)).map_err(|e| ("400 Bad Request", e))?;
    Ok((name, url))
}

fn new_node_id() -> Result<String, Failure> {
    random_bytes(8).map(|b| link::hex(&b)).map_err(|e| ("500 Internal Server Error", e))
}

fn create(cc: &Cc, body: &Value) -> Result<(), Failure> {
    let (name, url) = identity(cc, body, "url")?;
    let (node_id, secret) = (new_node_id()?, random_bytes(32).map(|b| link::hex(&b)).map_err(|e| ("500 Internal Server Error", e))?);
    let now = link::now_ms();
    let mut g = cc.cluster.lock();
    if g.cfg.is_some() {
        return Err(conflict("this AgentTame Hub is in a cluster already: leave it first"));
    }
    let members = BTreeMap::from([(node_id.clone(), Member { name: name.clone(), url: url.clone(), ts_ms: now, removed: false })]);
    let mut cfg = Config { node_id, name, url, secret, members, regs: BTreeMap::new(), removed: BTreeMap::new(), cursors: BTreeMap::new() };
    observe(&mut cfg, &local_view(cc), now, 1);
    g.cfg = Some(cfg);
    g.status.clear();
    g.event = "Started a cluster".into();
    g.cc_save(&cc.cluster)
}

/// Joins the cluster of the node at `url`. This node comes in as a newcomer: what it already holds ranks below the
/// cluster's, so its policy, names and answers are replaced by the cluster's where both have them.
fn join(cc: &Cc, body: &Value) -> Result<(), Failure> {
    let (name, url) = identity(cc, body, "advertise")?;
    let peer = valid_url(body["url"].as_str().unwrap_or_default()).map_err(|e| ("400 Bad Request", format!("the other node's {e}")))?;
    let secret = body["secret"].as_str().map(str::trim).filter(|s| !s.is_empty() && s.len() <= 200).ok_or(("400 Bad Request", "give the cluster's secret".to_string()))?;
    if cc.cluster.lock().cfg.is_some() {
        return Err(conflict("this AgentTame Hub is in a cluster already: leave it first"));
    }
    let node_id = new_node_id()?;
    let me = json!({"node_id": node_id, "name": name, "url": url});
    let (status, reply) = call(&link::http_agent(CALL_TIMEOUT), &peer, "/v1/cluster/join", secret, Some(&json!({"node": me})))
        .map_err(|e| ("502 Bad Gateway", format!("cannot reach {peer}: {e}")))?;
    match status {
        200 => {}
        401 => return Err(("400 Bad Request", "the cluster secret is wrong".into())),
        s => return Err(("502 Bad Gateway", format!("{peer} answered HTTP {s}: {}", reply["error"].as_str().unwrap_or("no reason given")))),
    }
    let members: BTreeMap<String, Member> = serde_json::from_value(reply["members"].clone()).map_err(|e| ("502 Bad Gateway", format!("not a cluster reply: {e}")))?;
    let now = link::now_ms();
    {
        let mut g = cc.cluster.lock();
        if g.cfg.is_some() {
            return Err(conflict("this AgentTame Hub is in a cluster already: leave it first"));
        }
        let mut cfg = Config { node_id: node_id.clone(), name: name.clone(), url: url.clone(), secret: secret.to_string(), members: BTreeMap::new(), regs: BTreeMap::new(), removed: BTreeMap::new(), cursors: BTreeMap::new() };
        merge_members(&mut cfg, &members);
        cfg.members.insert(node_id, Member { name, url, ts_ms: now, removed: false });
        observe(&mut cfg, &local_view(cc), now, 0);
        g.cfg = Some(cfg);
        g.status.clear();
        g.event = "Joined a cluster".into();
        g.cc_save(&cc.cluster)?;
    }
    round(cc, true); // so the console shows the cluster's data at once
    Ok(())
}

/// This node leaves (no `node_id`, or its own), or an administrator removes a node that is gone (its `node_id`).
fn leave(cc: &Cc, body: &Value) -> Result<(), Failure> {
    let (me, secret, peers) = {
        let g = cc.cluster.lock();
        let cfg = g.cfg.as_ref().ok_or_else(|| conflict("this AgentTame Hub is not in a cluster"))?;
        let peers: Vec<String> = cfg.members.iter().filter(|(id, m)| **id != cfg.node_id && !m.removed).map(|(_, m)| m.url.clone()).collect();
        (cfg.node_id.clone(), cfg.secret.clone(), peers)
    };
    match body["node_id"].as_str().filter(|id| !id.is_empty() && *id != me) {
        Some(other) => {
            let mut g = cc.cluster.lock();
            let cfg = g.cfg.as_mut().ok_or_else(|| conflict("this AgentTame Hub is not in a cluster"))?;
            let member = cfg.members.get_mut(other).ok_or(("404 Not Found", "no such node".to_string()))?;
            (member.removed, member.ts_ms) = (true, link::now_ms());
            let name = member.name.clone();
            g.event = format!("Removed {name}");
            g.cc_save(&cc.cluster)
        }
        None => {
            // Best effort: tell the others now rather than leaving them to find out; one that does not answer is not waited for long.
            let agent = link::http_agent(Duration::from_secs(5));
            thread::scope(|scope| {
                for url in &peers {
                    let (agent, secret, me) = (&agent, &secret, &me);
                    scope.spawn(move || call(agent, url, "/v1/cluster/leave", secret, Some(&json!({"node_id": me}))));
                }
            });
            leave_local(cc, "Left the cluster");
            Ok(())
        }
    }
}

impl Inner {
    /// Saves, saying why when it cannot.
    fn cc_save(&mut self, cluster: &Cluster) -> Result<(), Failure> {
        cluster.save(self).map_err(|e| ("500 Internal Server Error", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str) -> Config {
        Config { node_id: id.into(), name: id.into(), url: "http://127.0.0.1:1".into(), secret: "s".into(), members: BTreeMap::new(), regs: BTreeMap::new(), removed: BTreeMap::new(), cursors: BTreeMap::new() }
    }

    /// A node reduced to what the merge rules touch: its stamps and the values they are for.
    struct Sim {
        cfg: Config,
        view: BTreeMap<String, Value>,
    }

    impl Sim {
        fn new(id: &str) -> Sim {
            Sim { cfg: node(id), view: BTreeMap::new() }
        }

        fn set(&mut self, key: &str, value: Value, now: u64) {
            self.view.insert(key.into(), value);
            observe(&mut self.cfg, &self.view, now, 1);
        }

        fn unset(&mut self, key: &str, now: u64) {
            self.view.remove(key);
            observe(&mut self.cfg, &self.view, now, 1);
        }

        /// What `adopt` does with a pull from `peer`, minus the stores.
        fn pull(&mut self, peer: &mut Sim, now: u64) {
            observe(&mut peer.cfg, &peer.view, now, 1);
            let entries = newer(&peer.cfg, &peer.view, &digest(&self.cfg));
            observe(&mut self.cfg, &self.view, now, 1);
            for (key, entry) in wanted(&self.cfg, &entries).into_iter().map(|(k, e)| (k.clone(), e.clone())) {
                if entry.value.is_null() {
                    self.view.remove(&key);
                } else {
                    self.view.insert(key.clone(), entry.value.clone());
                }
                take(&mut self.cfg, &key, &entry.stamp, self.view.get(&key));
            }
        }
    }

    fn converge(a: &mut Sim, b: &mut Sim, now: u64) {
        for _ in 0..2 {
            a.pull(b, now);
            b.pull(a, now);
        }
        assert_eq!(a.view, b.view);
        assert_eq!(root(&digest(&a.cfg)), root(&digest(&b.cfg)));
    }

    #[test]
    fn a_stamp_orders_by_version_then_datetime_then_node() {
        let s = |ver, ts_ms, node: &str| Stamp { ver, ts_ms, node: node.into() };
        assert!(s(2, 10, "a") > s(1, 99, "z"), "the version outranks the datetime");
        assert!(s(1, 20, "a") > s(1, 10, "z"), "the later datetime outranks the node");
        assert!(s(1, 10, "b") > s(1, 10, "a"), "a tie goes to the greater node id");
    }

    #[test]
    fn observe_stamps_only_what_changed_and_marks_deletions() {
        let mut cfg = node("a");
        let mut view = BTreeMap::from([("name:x".to_string(), json!("Mac"))]);
        assert!(observe(&mut cfg, &view, 100, 1));
        assert_eq!(cfg.regs["name:x"].stamp, Stamp { ver: 1, ts_ms: 100, node: "a".into() });
        assert!(!observe(&mut cfg, &view, 200, 1), "nothing changed, nothing stamped");
        view.insert("name:x".into(), json!("Laptop"));
        assert!(observe(&mut cfg, &view, 300, 1));
        assert_eq!(cfg.regs["name:x"].stamp, Stamp { ver: 2, ts_ms: 300, node: "a".into() });
        view.clear();
        assert!(observe(&mut cfg, &view, 400, 1));
        assert_eq!((cfg.regs["name:x"].stamp.ver, cfg.regs["name:x"].hash.as_str()), (3, TOMB));
        assert!(!observe(&mut cfg, &view, 500, 1), "a deletion is stamped once");
    }

    #[test]
    fn nodes_converge_and_adopting_does_not_stamp_again() {
        let (mut a, mut b) = (Sim::new("a"), Sim::new("b"));
        a.set("policy", json!({"v": 1}), 100);
        a.set("name:x", json!("Mac"), 110);
        converge(&mut a, &mut b, 200);
        let adopted = b.cfg.regs["policy"].stamp.clone();
        assert_eq!(adopted, a.cfg.regs["policy"].stamp, "the origin's stamp travels unchanged");
        // Looking again changes nothing, on either side: no ping-pong.
        for _ in 0..3 {
            assert!(!observe(&mut b.cfg, &b.view, 300, 1) && !observe(&mut a.cfg, &a.view, 300, 1));
            converge(&mut a, &mut b, 300);
        }
        assert_eq!(b.cfg.regs["policy"].stamp, adopted);
        // A change on b reaches a; so does a deletion.
        b.set("name:x", json!("Laptop"), 400);
        converge(&mut a, &mut b, 410);
        assert_eq!(a.view["name:x"], json!("Laptop"));
        a.unset("name:x", 500);
        converge(&mut a, &mut b, 510);
        assert!(!b.view.contains_key("name:x"));
    }

    #[test]
    fn writes_made_at_once_agree_on_one_winner_whichever_node_looks_first() {
        for first_a in [true, false] {
            let (mut a, mut b) = (Sim::new("a"), Sim::new("b"));
            a.set("policy", json!("base"), 100);
            converge(&mut a, &mut b, 110);
            // Both change it while apart; b's write is the later one, so it wins on both nodes.
            a.set("policy", json!("from a"), 200);
            b.set("policy", json!("from b"), 250);
            if first_a {
                a.pull(&mut b, 300);
            } else {
                b.pull(&mut a, 300);
            }
            converge(&mut a, &mut b, 310);
            assert_eq!(a.view["policy"], json!("from b"));
            // The same datetime: the greater node id wins.
            a.set("policy", json!("a again"), 400);
            b.set("policy", json!("b again"), 400);
            converge(&mut a, &mut b, 410);
            assert_eq!(a.view["policy"], json!("b again"));
        }
    }

    #[test]
    fn a_newcomer_ranks_below_the_cluster_and_a_version_beats_a_later_clock() {
        let mut creator = Sim::new("a");
        creator.set("policy", json!("cluster"), 100);
        let mut newcomer = Sim::new("b");
        newcomer.view.insert("policy".into(), json!("newcomer's own"));
        newcomer.view.insert("name:y".into(), json!("only here"));
        observe(&mut newcomer.cfg, &newcomer.view, 5000, 0); // joined at ver 0, with a clock far ahead
        converge(&mut creator, &mut newcomer, 6000);
        assert_eq!(newcomer.view["policy"], json!("cluster"));
        assert_eq!(creator.view["name:y"], json!("only here"), "what only the newcomer has still spreads");
    }

    #[test]
    fn only_known_keys_and_greater_stamps_are_wanted() {
        let mut cfg = node("a");
        cfg.regs.insert("name:x".into(), Reg { stamp: Stamp { ver: 2, ts_ms: 10, node: "a".into() }, hash: "h".into() });
        let entry = |ver| Entry { stamp: Stamp { ver, ts_ms: 10, node: "a".into() }, value: json!("v") };
        let entries = BTreeMap::from([("name:x".to_string(), entry(2)), ("name:y".to_string(), entry(1)), ("secret:z".to_string(), entry(9))]);
        let keys: Vec<_> = wanted(&cfg, &entries).into_iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["name:y"], "an equal stamp is not newer, and an unknown key is not ours to write");
    }

    #[test]
    fn evidence_of_a_removed_device_is_dropped_until_it_reports_again() {
        let removed = BTreeMap::from([("dev-a".to_string(), 1000)]);
        let record = |device: &str, at: u64| json!({"resource": {"device.id": device}, "received_ms": at});
        assert!(gated(&removed, &record("dev-a", 1000)) && gated(&removed, &record("dev-a", 5)));
        assert!(!gated(&removed, &record("dev-a", 1001)) && !gated(&removed, &record("dev-b", 5)));
    }

    #[test]
    fn peers_cannot_name_paths_or_odd_addresses() {
        assert!(rego_name("toolcall.rego") && rego_name("my-rules_2.rego"));
        assert!(!rego_name("../x.rego") && !rego_name("a/b.rego") && !rego_name(".rego") && !rego_name("x.json") && !rego_name(".hidden.rego"));
        assert_eq!(valid_url(" http://10.0.0.5:8480/ ").unwrap(), "http://10.0.0.5:8480");
        assert!(valid_url("ftp://x").is_err() && valid_url("http://").is_err() && valid_url("http://a b").is_err() && valid_url("http://a?x=1").is_err());
        assert!(valid_node(&json!({"node_id": "0123456789abcdef", "name": "Mac", "url": "http://m:1"})).is_ok());
        assert!(valid_node(&json!({"node_id": "short", "name": "Mac", "url": "http://m:1"})).is_err());
    }
}
