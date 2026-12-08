//! Fleet Correlation Alerts & Triage Lifecycle (Spec §6.2–6.3, FR-8.2, FR-8.3).
//!
//! Correlates per-device evidence and inventory events into deduplicated fleet alerts across 8 rules:
//! FLT-HNY-01, FLT-TMP-01, FLT-PKL-01, FLT-MCP-01, FLT-MON-01, FLT-SEQ-01, FLT-THR-01, FLT-XDV-01.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{link, taxonomy};

pub const ALERT_STATUSES: &[&str] = &["New", "Triaging", "Contained", "Resolved", "False positive"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertComment {
    pub author: String,
    pub ts_ms: u64,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub rule_id: String,
    pub severity: String, // "P1" | "P2" | "P3" | "P4"
    pub status: String,   // "New" | "Triaging" | "Contained" | "Resolved" | "False positive"
    pub device_id: String,
    pub summary: String,
    pub detail: String,
    pub count: u64,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub assignee: String,
    pub comments: Vec<AlertComment>,
    pub evidence_refs: Vec<String>,
    pub taxonomy: Value,
}

#[derive(Default)]
pub struct AlertStore {
    path: Option<PathBuf>,
    pub alerts: Vec<Alert>,
    /// Per-device timestamps of recent deny events (60 s window for FLT-THR-01).
    deny_windows: BTreeMap<String, VecDeque<u64>>,
    /// High-risk cross-device triggers: rule_id -> Vec<(device_id, ts_ms)> within 10 minutes.
    cross_device_hits: BTreeMap<String, Vec<(String, u64)>>,
}

impl AlertStore {
    pub fn open(path: Option<PathBuf>) -> Self {
        let mut alerts = Vec::new();
        if let Some(p) = &path
            && let Ok(text) = fs::read_to_string(p)
            && let Ok(parsed) = serde_json::from_str::<Vec<Alert>>(&text)
        {
            alerts = parsed;
        }
        Self {
            path,
            alerts,
            deny_windows: BTreeMap::new(),
            cross_device_hits: BTreeMap::new(),
        }
    }

    fn save(&self) {
        let Some(p) = &self.path else { return };
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&self.alerts) {
            let _ = link::write_atomic(p, &bytes);
        }
    }

    fn upsert(
        &mut self,
        rule_id: &str,
        severity: &str,
        device_id: &str,
        summary: &str,
        detail: &str,
        ev_ref: &str,
        src_rules: &[String],
        now_ms: u64,
    ) -> Alert {
        // Deduplicate open/active alerts with same (rule_id, device_id) within 24 hours.
        if let Some(existing) = self.alerts.iter_mut().find(|a| {
            a.rule_id == rule_id
                && a.device_id == device_id
                && !matches!(a.status.as_str(), "Resolved" | "False positive")
                && now_ms.saturating_sub(a.last_seen_ms) <= 86_400_000
        }) {
            existing.count += 1;
            existing.last_seen_ms = now_ms;
            if !detail.is_empty() {
                existing.detail = crate::clip(detail, 300);
            }
            if !ev_ref.is_empty() && existing.evidence_refs.len() < 10 && !existing.evidence_refs.iter().any(|r| r == ev_ref) {
                existing.evidence_refs.push(ev_ref.to_string());
            }
            let out = existing.clone();
            self.save();
            return out;
        }
        let id = link::sha256_hex(format!("{rule_id}:{device_id}:{now_ms}:{}", self.alerts.len()).as_bytes())[..12].to_string();
        let tax = taxonomy::tags_for_rules(src_rules);
        let alert = Alert {
            id,
            rule_id: rule_id.into(),
            severity: severity.into(),
            status: "New".into(),
            device_id: device_id.into(),
            summary: summary.into(),
            detail: crate::clip(detail, 300),
            count: 1,
            first_seen_ms: now_ms,
            last_seen_ms: now_ms,
            assignee: String::new(),
            comments: Vec::new(),
            evidence_refs: if ev_ref.is_empty() { Vec::new() } else { vec![ev_ref.into()] },
            taxonomy: tax,
        };
        self.alerts.push(alert.clone());
        if self.alerts.len() > 2000 {
            let drain = self.alerts.len() - 2000;
            self.alerts.drain(..drain);
        }
        self.save();
        alert
    }

    pub fn record_tamper(&mut self, device_id: &str, detail: &str, now_ms: u64) -> Alert {
        self.upsert(
            "FLT-TMP-01",
            "P1",
            device_id,
            "Audit chain or governance hook tamper detected",
            detail,
            "chain",
            &["WS-SYS-02".into()],
            now_ms,
        )
    }

    /// Evaluate incoming device records for correlation patterns and create/update alerts.
    pub fn ingest_and_correlate(&mut self, device_id: &str, records: &[Value], now_ms: u64) -> Vec<Alert> {
        let mut created = Vec::new();

        for rec in records {
            let ts = rec["ts_ms"].as_u64().unwrap_or(now_ms);
            let event = rec["event"].as_str().unwrap_or_default();
            let ev_ref = rec["chain"]["hash"]
                .as_str()
                .map(|h| format!("sha256:{}", &h[..12.min(h.len())]))
                .unwrap_or_else(|| format!("ts:{ts}"));

            // Inventory-based critical artifact alerts
            if event == "tame.inventory"
                && let Some(inv) = rec["inventory"].as_array()
            {
                for item in inv {
                    let item_json = item.to_string();
                    if item_json.contains("RT-PICKLE-MALICIOUS") {
                        created.push(self.upsert(
                            "FLT-PKL-01",
                            "P1",
                            device_id,
                            "Unsafe serialized pickle model discovered on disk",
                            &format!("Agent {} reported malicious pickle opcodes", item["name"].as_str().unwrap_or("unknown")),
                            &ev_ref,
                            &["WS-SKL-01".into()],
                            ts,
                        ));
                    }
                    if item_json.contains("SKL-POISONING") {
                        let skills: Vec<&str> = item["findings"].as_array().into_iter().flatten()
                            .filter(|f| f["id"] == "SKL-POISONING")
                            .filter_map(|f| f["title"].as_str().map(|t| t.trim_start_matches("Suspicious instructions in skill ")))
                            .collect();
                        created.push(self.upsert(
                            "FLT-MCP-01",
                            "P2",
                            device_id,
                            "Poisoned instruction pattern inside installed agent skill",
                            &format!("Agent {} skill failed static instruction safety check: {}", item["name"].as_str().unwrap_or("unknown"), skills.join(", ")),
                            &ev_ref,
                            &["WS-SKL-01".into(), "WS-INJ-01".into()],
                            ts,
                        ));
                    }
                }
                continue;
            }

            let rules: Vec<String> = rec["decision"]["rules"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|s| s.split(':').next().unwrap_or(s).trim().to_string())
                .collect();
            let effect = rec["decision"]["effect"].as_str().unwrap_or_default();
            let agent = rec["call"]["agent"].as_str().unwrap_or("unknown");
            let score = rec["call"]["monitor"]["score"].as_u64().unwrap_or(0);
            let hny = rec["call"]["honeytoken_hit"].as_bool().unwrap_or(false) || rules.iter().any(|r| r == "WS-HNY-01");

            if hny {
                created.push(self.upsert(
                    "FLT-HNY-01",
                    "P1",
                    device_id,
                    "Canary honeytoken accessed by AI agent",
                    &format!("Agent {agent} touched decoy credential or honeytoken"),
                    &ev_ref,
                    &["WS-HNY-01".into()],
                    ts,
                ));
            }
            if rules.iter().any(|r| r == "WS-SYS-02") {
                created.push(self.upsert(
                    "FLT-TMP-01",
                    "P1",
                    device_id,
                    "Agent attempted to modify governance hooks or binaries",
                    &format!("Agent {agent} targeted protected governance config"),
                    &ev_ref,
                    &["WS-SYS-02".into()],
                    ts,
                ));
            }
            if rules.iter().any(|r| r == "WS-MCP-05")
                || (rules.iter().any(|r| r == "WS-INJ-01") && rec["call"]["tool"]["kind"] == "mcp")
            {
                created.push(self.upsert(
                    "FLT-MCP-01",
                    "P2",
                    device_id,
                    "MCP tool poisoning, sampling attack, or schema rug pull",
                    &format!("Agent {agent} on server {}", rec["call"]["tool"]["server"].as_str().unwrap_or("unknown")),
                    &ev_ref,
                    &rules,
                    ts,
                ));
            }
            if score >= 85 || rules.iter().any(|r| r == "WS-MON-02") {
                created.push(self.upsert(
                    "FLT-MON-01",
                    "P2",
                    device_id,
                    "High-suspicion AI Control Layer verdict",
                    &format!("Agent {agent} scored {score}/100 ({})", rec["call"]["monitor"]["rationale"].as_str().unwrap_or("anomaly")),
                    &ev_ref,
                    &["WS-MON-02".into()],
                    ts,
                ));
            }
            if rules.iter().any(|r| matches!(r.as_str(), "WS-CHN-01" | "WS-CHN-03")) {
                created.push(self.upsert(
                    "FLT-SEQ-01",
                    "P2",
                    device_id,
                    "Multi-step toxic secret->egress chain or repeated evasion",
                    &format!("Agent {agent} session triggered {}", rules.join(", ")),
                    &ev_ref,
                    &rules,
                    ts,
                ));
            }
            if effect == "deny" {
                let win_len = {
                    let win = self.deny_windows.entry(device_id.to_string()).or_default();
                    win.push_back(ts);
                    while win.front().is_some_and(|t| ts.saturating_sub(*t) > 60_000) {
                        win.pop_front();
                    }
                    win.len()
                };
                if win_len >= 5 {
                    created.push(self.upsert(
                        "FLT-THR-01",
                        "P3",
                        device_id,
                        "Burst of denied tool calls on workstation",
                        &format!("{win_len} denied actions within 60 seconds (latest: {agent})"),
                        &ev_ref,
                        &rules,
                        ts,
                    ));
                }
            }
            // Cross-device campaign correlation (FLT-XDV-01)
            for r in &rules {
                if matches!(r.as_str(), "WS-HNY-01" | "WS-INJ-01" | "WS-MCP-05" | "WS-CHN-01" | "WS-CRED-01") {
                    let devs: Vec<String> = {
                        let list = self.cross_device_hits.entry(r.clone()).or_default();
                        list.push((device_id.to_string(), ts));
                        list.retain(|(_, t)| ts.saturating_sub(*t) <= 600_000);
                        let distinct: BTreeSet<String> = list.iter().map(|(d, _)| d.clone()).collect();
                        distinct.into_iter().collect()
                    };
                    if devs.len() >= 2 {
                        created.push(self.upsert(
                            "FLT-XDV-01",
                            "P2",
                            "fleet",
                            &format!("Cross-device {r} campaign across {} workstations", devs.len()),
                            &format!("Rule {r} triggered within 10 min on devices: {}", devs.join(", ")),
                            &ev_ref,
                            std::slice::from_ref(r),
                            ts,
                        ));
                    }
                }
            }
        }
        created
    }

    pub fn list(&self, severity: Option<&str>, status: Option<&str>) -> Vec<Alert> {
        let mut out: Vec<Alert> = self
            .alerts
            .iter()
            .filter(|a| severity.is_none_or(|s| s.is_empty() || a.severity == s))
            .filter(|a| status.is_none_or(|s| s.is_empty() || a.status == s))
            .cloned()
            .collect();
        out.sort_by(|a, b| b.last_seen_ms.cmp(&a.last_seen_ms));
        out
    }

    pub fn update(&mut self, id: &str, status: Option<&str>, assignee: Option<&str>, comment: Option<(&str, &str)>, now_ms: u64) -> Result<Alert, String> {
        let Some(pos) = self.alerts.iter().position(|a| a.id == id) else {
            return Err("alert not found".into());
        };
        if let Some(st) = status {
            if !ALERT_STATUSES.contains(&st) {
                return Err(format!("invalid status: {st}"));
            }
            self.alerts[pos].status = st.to_string();
        }
        if let Some(who) = assignee {
            self.alerts[pos].assignee = who.trim().to_string();
        }
        if let Some((author, text)) = comment
            && !text.trim().is_empty()
        {
            self.alerts[pos].comments.push(AlertComment {
                author: author.to_string(),
                ts_ms: now_ms,
                text: crate::clip(text.trim(), 500),
            });
        }
        let updated = self.alerts[pos].clone();
        self.save();
        Ok(updated)
    }

    pub fn summary(&self) -> Value {
        let open: Vec<&Alert> = self.alerts.iter().filter(|a| !matches!(a.status.as_str(), "Resolved" | "False positive")).collect();
        let p1 = open.iter().filter(|a| a.severity == "P1").count();
        let p2 = open.iter().filter(|a| a.severity == "P2").count();
        let p3 = open.iter().filter(|a| a.severity == "P3").count();
        json!({"total": self.alerts.len(), "open": open.len(), "p1": p1, "p2": p2, "p3": p3})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlates_honeytoken_burst_and_cross_device_campaign() {
        let mut store = AlertStore::default();
        let hny = json!({
            "ts_ms": 1_000_000,
            "call": {"agent": "claude-code", "honeytoken_hit": true, "tool": {"kind": "read"}, "monitor": {"score": 100}},
            "decision": {"effect": "deny", "rules": ["WS-HNY-01: canary read"]}
        });
        let hits = store.ingest_and_correlate("dev-1", &[hny.clone()], 1_000_000);
        assert!(hits.iter().any(|a| a.rule_id == "FLT-HNY-01" && a.severity == "P1"));

        // Second device triggers same rule -> FLT-XDV-01 campaign alert!
        let hits2 = store.ingest_and_correlate("dev-2", &[hny], 1_005_000);
        assert!(hits2.iter().any(|a| a.rule_id == "FLT-XDV-01"));

        // Update lifecycle
        let first_id = store.alerts[0].id.clone();
        let upd = store.update(&first_id, Some("Contained"), Some("secops"), Some(("admin", "Isolated host")), 1_010_000).unwrap();
        assert_eq!(upd.status, "Contained");
        assert_eq!(upd.comments.len(), 1);
    }
}
