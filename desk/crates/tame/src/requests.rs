//! What a person on a workstation asks their organization for: an MCP server or a skill they want approved.
//!
//! A request goes to `tamed` (`{"op":"request",..}`, sent by `tame ui`). The daemon takes who is asking from the kernel,
//! checks the request ([`check`]), keeps it ([`Store`]) so the person can see what they asked for, and queues it for
//! the AgentTame Hub as a `tame.request` event, like any other evidence. An administrator there approves or blocks the
//! item in policy, and the person sees the answer in the policy their device runs next: there is no reply channel to
//! trust.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use serde_json::{Value, json};

use crate::history::Log;
use crate::link;

pub const MAX_NAME: usize = 128;
pub const MAX_REASON: usize = 500;
/// Most requests one person can send in a day.
pub const MAX_PER_DAY: usize = 50;
const DAY_MS: u64 = 86_400_000;
/// How long a workstation lists a person's requests.
const KEPT_MS: u64 = 90 * DAY_MS;
const MAX_KEPT: usize = 1000;

/// A request as sent, checked: `{kind, agent, name, reason}`. `catalog` is the policy's `agents`: a request is for an AI
/// in it, an MCP server by the name its tool calls carry, or a skill by its folder name.
pub fn check(req: &Value, catalog: &Value) -> Result<Value, String> {
    let kind = req["kind"].as_str().filter(|k| matches!(*k, "mcp" | "skill")).ok_or("ask for an MCP server or a skill")?;
    let agent = req["agent"].as_str().filter(|a| catalog.get(*a).is_some_and(Value::is_object)).ok_or("choose which AI it is for")?;
    let text = |key: &str, max: usize| {
        let t = req[key].as_str().unwrap_or_default().trim();
        if t.chars().count() > max || t.chars().any(|c| c.is_control() && c != '\n') {
            return Err(format!("the {key} is plain text of up to {max} characters"));
        }
        Ok(t.to_string())
    };
    let name = text("name", MAX_NAME)?;
    if name.is_empty() || name.contains('\n') {
        return Err("give its name".into());
    }
    Ok(json!({"kind": kind, "agent": agent, "name": name, "reason": text("reason", MAX_REASON)?}))
}

/// The requests this device's people sent, newest last: each is the `tame.request` record that went to the AgentTame Hub.
/// Kept in a log beside the settings (`requests.jsonl`), so they survive a restart.
pub struct Store {
    log: Log,
    list: Mutex<VecDeque<Value>>,
}

impl Store {
    pub fn open(settings: &Path) -> Store {
        let log = Log::named(settings, "requests");
        let list = log.read(link::now_ms().saturating_sub(KEPT_MS)).into_iter().collect();
        Store { log, list: Mutex::new(list) }
    }

    /// Keeps a checked request from `uid` and returns its record, or says why it is refused: the same thing asked
    /// within a day is the same request, and one person only sends so many.
    pub fn add(&self, uid: u32, request: Value, now_ms: u64) -> Result<Value, String> {
        let mut list = lock(&self.list);
        let mine = |r: &&Value| r.pointer("/request/uid").and_then(Value::as_u64) == Some(u64::from(uid));
        let recent = |r: &&Value| now_ms.saturating_sub(r["ts_ms"].as_u64().unwrap_or(0)) < DAY_MS;
        if list.iter().filter(mine).filter(recent).any(|r| ["kind", "agent", "name"].iter().all(|k| r["request"][*k] == request[*k])) {
            return Err("you asked for that already: it is waiting for your administrator".into());
        }
        if list.iter().filter(mine).filter(recent).count() >= MAX_PER_DAY {
            return Err(format!("that is {MAX_PER_DAY} requests today: wait for your administrator to answer"));
        }
        let key = format!("{now_ms}:{uid}:{}:{}:{}", request["kind"], request["agent"], request["name"]);
        let (mut request, id) = (request, link::sha256_hex(key.as_bytes()));
        request["id"] = json!(&id[..16]);
        request["uid"] = json!(uid);
        let record = json!({"ts_ms": now_ms, "event": "tame.request", "request": request});
        self.log.append(&record);
        if list.len() >= MAX_KEPT {
            list.pop_front();
        }
        list.push_back(record.clone());
        Ok(record)
    }

    /// The requests a status caller may see, newest first: root sees everyone's, a user their own, and a caller the
    /// kernel could not attribute none.
    pub fn visible(&self, caller_uid: Option<u32>) -> Vec<Value> {
        let Some(uid) = caller_uid else { return Vec::new() };
        let list = lock(&self.list);
        list.iter().rev().filter(|r| uid == 0 || r.pointer("/request/uid").and_then(Value::as_u64) == Some(u64::from(uid))).take(200).cloned().collect()
    }

    pub fn all(&self) -> Vec<Value> {
        lock(&self.list).iter().cloned().collect()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asks(kind: &str, agent: &str, name: &str) -> Value {
        json!({"kind": kind, "agent": agent, "name": name, "reason": "I need it for the release"})
    }

    #[test]
    fn a_request_names_an_ai_in_the_catalog_and_plain_text() {
        let catalog = json!({"claude-code": {"name": "Claude Code"}});
        let ok = check(&asks("mcp", "claude-code", " ccd_turn "), &catalog).unwrap();
        assert_eq!((ok["kind"].as_str(), ok["name"].as_str(), ok["reason"].as_str()), (Some("mcp"), Some("ccd_turn"), Some("I need it for the release")));
        assert!(check(&asks("skill", "claude-code", "pdf-tools"), &catalog).is_ok());
        let refused = |req: Value| check(&req, &catalog).unwrap_err();
        assert!(refused(asks("tool", "claude-code", "x")).contains("MCP server or a skill"));
        assert!(refused(asks("mcp", "nope", "x")).contains("which AI"));
        assert!(refused(asks("mcp", "", "x")).contains("which AI"));
        assert!(refused(asks("mcp", "claude-code", "  ")).contains("name"));
        assert!(refused(asks("mcp", "claude-code", "a\nb")).contains("name"));
        assert!(refused(asks("mcp", "claude-code", &"x".repeat(MAX_NAME + 1))).contains("128"));
        assert!(refused(json!({"kind": "mcp", "agent": "claude-code", "name": "x", "reason": "a\u{7}b"})).contains("reason"));
        assert!(refused(json!({"kind": "mcp", "agent": "claude-code", "name": "x", "reason": "r".repeat(MAX_REASON + 1)})).contains("500"));
        // A reason may run over lines; it is only ever shown as text.
        assert!(check(&json!({"kind": "mcp", "agent": "claude-code", "name": "x", "reason": "a\nb"}), &catalog).is_ok());
    }

    #[test]
    fn requests_are_kept_per_person_without_repeats_and_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("tame-requests-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let settings = dir.join("settings.json");
        let store = Store::open(&settings);
        let now = link::now_ms();
        let first = store.add(501, asks("mcp", "claude-code", "ccd_turn"), now).unwrap();
        assert_eq!((first["event"].as_str(), first["request"]["uid"].as_u64(), first["request"]["id"].as_str().map(str::len)), (Some("tame.request"), Some(501), Some(16)));
        // The same thing again today is the same request; tomorrow, or from someone else, it is not.
        assert!(store.add(501, asks("mcp", "claude-code", "ccd_turn"), now + 1000).unwrap_err().contains("already"));
        assert!(store.add(502, asks("mcp", "claude-code", "ccd_turn"), now + 1000).is_ok());
        assert!(store.add(501, asks("skill", "claude-code", "ccd_turn"), now + 1000).is_ok()); // another kind
        assert!(store.add(501, asks("mcp", "claude-code", "ccd_turn"), now + 2 * DAY_MS).is_ok());
        // Each person sees their own, newest first; root sees all; an unattributed caller sees none.
        assert_eq!(store.visible(Some(502)).len(), 1);
        assert_eq!(store.visible(Some(501)).len(), 3);
        assert_eq!(store.visible(Some(501))[0]["ts_ms"].as_u64(), Some(now + 2 * DAY_MS));
        assert_eq!(store.visible(Some(0)).len(), 4);
        assert!(store.visible(None).is_empty());
        // One person only sends so many in a day.
        for i in 0..MAX_PER_DAY {
            let _ = store.add(600, asks("mcp", "claude-code", &format!("s{i}")), now + 10_000);
        }
        assert!(store.add(600, asks("mcp", "claude-code", "one-more"), now + 10_000).unwrap_err().contains("50"));
        // A restart keeps them.
        let again = Store::open(&settings);
        assert_eq!(again.visible(Some(0)).len(), store.visible(Some(0)).len());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
