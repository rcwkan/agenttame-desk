//! Kill Switch, Human Approval Queue, Session Grants, and One-Approval Undo (FR-1.4, FR-6.1–6.3, FR-9.9, FR-9.17).

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{ToolCall, link};

const GRANT_ONCE_TTL_MS: u64 = 5 * 60 * 1000;
const GRANT_SESSION_TTL_MS: u64 = 12 * 3600 * 1000;
const PENDING_TTL_MS: u64 = 2 * 60 * 1000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KillSwitchState {
    pub active: bool,
    pub reason: String,
    pub source: String, // "cli" | "ui" | "console" | "file"
    pub updated_ms: u64,
}

pub fn kill_switch_file(base_dir: &Path) -> PathBuf {
    base_dir.join("KILL_SWITCH")
}

/// Check both in-memory/state and offline file flag (`<base_dir>/KILL_SWITCH`).
pub fn is_kill_switch_active(state: &KillSwitchState, base_dir: &Path) -> (bool, String, String) {
    let flag = kill_switch_file(base_dir);
    if flag.exists() {
        let reason = fs::read_to_string(&flag)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Local KILL_SWITCH file present".into());
        return (true, reason, "file".into());
    }
    if state.active {
        return (true, state.reason.clone(), state.source.clone());
    }
    (false, String::new(), String::new())
}

pub fn set_kill_switch_file(base_dir: &Path, active: bool, reason: &str) -> Result<(), String> {
    let flag = kill_switch_file(base_dir);
    if active {
        fs::create_dir_all(base_dir).map_err(|e| e.to_string())?;
        let text = if reason.trim().is_empty() { "Kill switch activated\n" } else { reason };
        link::write_atomic(&flag, text.as_bytes()).map_err(|e| e.to_string())
    } else {
        match fs::remove_file(&flag) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApproval {
    pub id: String,
    pub ts_ms: u64,
    pub expires_ms: u64,
    pub agent: String,
    pub session: String,
    pub kind: String,
    pub tool: String,
    pub detail: String,
    pub rules: Vec<String>,
    pub score: u8,
    pub call_hash: String,
    pub status: String, // "pending" | "approved_once" | "approved_session" | "denied"
}

#[derive(Debug, Clone)]
pub struct ApprovalGrant {
    pub scope: String, // "once" | "session"
    pub agent: String,
    pub session: String,
    pub call_hash: String,
    pub kind: String,
    pub server: String,
    pub tool: String,
    pub expires_ms: u64,
}

#[derive(Default)]
pub struct ApprovalStore {
    pub pending: VecDeque<PendingApproval>,
    pub grants: Vec<ApprovalGrant>,
}

pub fn call_hash(call: &ToolCall) -> String {
    let key = format!(
        "{}|{}|{}|{}|{}|{}",
        call.agent,
        call.session,
        call.tool.kind,
        call.tool.server,
        call.tool.name,
        if call.canonical.is_empty() { &call.tool.command } else { &call.canonical }
    );
    link::sha256_hex(key.as_bytes())[..16].to_string()
}

fn call_detail(call: &ToolCall) -> String {
    if call.tool.kind == "shell" {
        if call.canonical.is_empty() { call.tool.command.clone() } else { call.canonical.clone() }
    } else if call.tool.kind == "mcp" {
        format!("{} › {}", call.tool.server, call.tool.name)
    } else if !call.tool.target.is_empty() {
        format!("{} › {}", call.tool.name, call.tool.target)
    } else if !call.paths.is_empty() {
        call.paths.join(", ")
    } else {
        call.tool.name.clone()
    }
}

impl ApprovalStore {
    pub fn prune(&mut self, now_ms: u64) {
        self.grants.retain(|g| g.expires_ms > now_ms);
        while self.pending.len() > 200 {
            self.pending.pop_front();
        }
        for p in &mut self.pending {
            if p.status == "pending" && p.expires_ms <= now_ms {
                p.status = "expired".into();
            }
        }
    }

    /// Check if an active `once` or `session` approval covers `call`. Consumes `once` grants on match.
    pub fn consume_grant(&mut self, call: &ToolCall, now_ms: u64) -> Option<String> {
        self.prune(now_ms);
        let ch = call_hash(call);
        if let Some(pos) = self.grants.iter().position(|g| g.scope == "once" && g.call_hash == ch) {
            self.grants.remove(pos);
            return Some("once".into());
        }
        if self.grants.iter().any(|g| {
            g.scope == "session"
                && g.agent == call.agent
                && (g.session.is_empty() || g.session == call.session)
                && g.kind == call.tool.kind
                && (g.server.is_empty() || g.server == call.tool.server)
                && (g.tool.is_empty() || g.tool == call.tool.name)
        }) {
            return Some("session".into());
        }
        None
    }

    /// Record an `Ask` decision in the live Tray / Workstation prompt queue (deduping identical pending calls).
    pub fn record_ask(&mut self, call: &ToolCall, rules: &[String], score: u8, now_ms: u64) -> String {
        self.prune(now_ms);
        let ch = call_hash(call);
        if let Some(existing) = self.pending.iter_mut().find(|p| p.call_hash == ch && p.status == "pending") {
            existing.ts_ms = now_ms;
            existing.expires_ms = now_ms + PENDING_TTL_MS;
            return existing.id.clone();
        }
        let id = link::sha256_hex(format!("{now_ms}:{ch}").as_bytes())[..12].to_string();
        self.pending.push_back(PendingApproval {
            id: id.clone(),
            ts_ms: now_ms,
            expires_ms: now_ms + PENDING_TTL_MS,
            agent: call.agent.clone(),
            session: call.session.clone(),
            kind: call.tool.kind.clone(),
            tool: call.tool.name.clone(),
            detail: crate::clip(&call_detail(call), 240),
            rules: rules.to_vec(),
            score,
            call_hash: ch,
            status: "pending".into(),
        });
        id
    }

    /// Decide a pending approval (`allow_once`, `allow_session`, `deny`).
    pub fn decide(&mut self, id: &str, decision: &str, now_ms: u64) -> Result<PendingApproval, String> {
        let Some(p) = self.pending.iter_mut().find(|p| p.id == id) else {
            return Err("approval request not found or expired".into());
        };
        match decision {
            "allow_once" => {
                p.status = "approved_once".into();
                self.grants.push(ApprovalGrant {
                    scope: "once".into(),
                    agent: p.agent.clone(),
                    session: p.session.clone(),
                    call_hash: p.call_hash.clone(),
                    kind: p.kind.clone(),
                    server: String::new(),
                    tool: p.tool.clone(),
                    expires_ms: now_ms + GRANT_ONCE_TTL_MS,
                });
            }
            "allow_session" => {
                p.status = "approved_session".into();
                self.grants.push(ApprovalGrant {
                    scope: "session".into(),
                    agent: p.agent.clone(),
                    session: p.session.clone(),
                    call_hash: p.call_hash.clone(),
                    kind: p.kind.clone(),
                    server: String::new(),
                    tool: p.tool.clone(),
                    expires_ms: now_ms + GRANT_SESSION_TTL_MS,
                });
            }
            "deny" => {
                p.status = "denied".into();
            }
            _ => return Err("decision must be allow_once, allow_session, or deny".into()),
        }
        Ok(p.clone())
    }

    /// One-approval undo (FR-9.9): grants `allow_once` for a wrongly blocked call so the user can re-run it immediately.
    pub fn grant_undo(&mut self, call: &ToolCall, now_ms: u64) -> Value {
        self.prune(now_ms);
        let ch = call_hash(call);
        self.grants.push(ApprovalGrant {
            scope: "once".into(),
            agent: call.agent.clone(),
            session: call.session.clone(),
            call_hash: ch.clone(),
            kind: call.tool.kind.clone(),
            server: call.tool.server.clone(),
            tool: call.tool.name.clone(),
            expires_ms: now_ms + GRANT_ONCE_TTL_MS,
        });
        json!({"ok": true, "call_hash": ch, "scope": "once", "expires_ms": now_ms + GRANT_ONCE_TTL_MS})
    }

    pub fn list_json(&mut self, now_ms: u64) -> Vec<Value> {
        self.prune(now_ms);
        self.pending.iter().rev().take(50).map(|p| json!(p)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Tool;

    #[test]
    fn approval_once_session_undo_and_kill_switch() {
        let dir = std::env::temp_dir().join(format!("agenttame-desk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ks = KillSwitchState::default();
        assert!(!is_kill_switch_active(&ks, &dir).0);
        set_kill_switch_file(&dir, true, "incident 42").unwrap();
        let (on, reason, src) = is_kill_switch_active(&ks, &dir);
        assert!(on && reason == "incident 42" && src == "file");
        set_kill_switch_file(&dir, false, "").unwrap();
        assert!(!is_kill_switch_active(&ks, &dir).0);

        let mut store = ApprovalStore::default();
        let call = ToolCall {
            agent: "claude-code".into(),
            session: "s1".into(),
            tool: Tool { kind: "shell".into(), name: "Bash".into(), command: "curl https://api.example".into(), ..Default::default() },
            ..Default::default()
        };
        let id = store.record_ask(&call, &["WS-NET-03".into()], 44, 1000);
        assert!(store.consume_grant(&call, 1001).is_none());
        store.decide(&id, "allow_once", 1002).unwrap();
        assert_eq!(store.consume_grant(&call, 1003).as_deref(), Some("once"));
        assert!(store.consume_grant(&call, 1004).is_none()); // consumed!

        store.grant_undo(&call, 2000);
        assert_eq!(store.consume_grant(&call, 2001).as_deref(), Some("once"));
        let _ = fs::remove_dir_all(&dir);
    }
}
