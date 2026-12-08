//! SIEM (OCSF v1.1) & Regulatory Compliance Reporting (Spec §6.4, §12, FR-8.4).
//!
//! Exports OCSF v1.1 Security Findings (`class_uid: 2004`) and builds verifiable
//! compliance evidence packs for NIST AI RMF, ISO/IEC 42001, EU AI Act, and OWASP ASI01–10.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::taxonomy;

fn severity_id_for(rec: &Value) -> (u8, &'static str) {
    let effect = rec["decision"]["effect"].as_str().unwrap_or_default();
    let score = rec["call"]["monitor"]["score"].as_u64().unwrap_or(0);
    if rec["call"]["honeytoken_hit"].as_bool().unwrap_or(false) || score >= 85 {
        (5, "Critical")
    } else if effect == "deny" || score >= 65 {
        (4, "High")
    } else if effect == "ask" || score >= 35 {
        (3, "Medium")
    } else {
        (1, "Informational")
    }
}

/// Map a workstation/AgentTame Hub record to OCSF v1.1.0 Security Finding (class_uid = 2004).
pub fn to_ocsf_record(rec: &Value) -> Value {
    let ts_ms = rec["ts_ms"].as_u64().unwrap_or(0);
    let device_id = rec["device_id"].as_str().unwrap_or("workstation");
    let agent = rec["call"]["agent"].as_str().unwrap_or("unknown");
    let kind = rec["call"]["tool"]["kind"].as_str().unwrap_or("unknown");
    let tool = rec["call"]["tool"]["name"].as_str().unwrap_or_default();
    let effect = rec["decision"]["effect"].as_str().unwrap_or("allow");
    let rules: Vec<String> = rec["decision"]["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    let tax = taxonomy::tags_for_rules(&rules);
    let (sev_id, sev_label) = severity_id_for(rec);

    json!({
        "metadata": {
            "version": "1.1.0",
            "product": {"name": "AgentTame Desk", "vendor_name": "AgentTame"}
        },
        "class_uid": 2004,
        "class_name": "Detection Finding",
        "category_uid": 2,
        "category_name": "Findings",
        "activity_id": 1,
        "activity_name": "Create",
        "time": ts_ms,
        "severity_id": sev_id,
        "severity": sev_label,
        "status": effect,
        "device": {"hostname": device_id},
        "actor": {"app_name": agent, "user": {"uid_alt": rec["call"]["uid"]}},
        "finding_info": {
            "title": if rules.is_empty() { format!("AI tool call ({effect})") } else { rules.join("; ") },
            "types": rules,
            "uid": rec["chain"]["hash"].as_str().unwrap_or_default()
        },
        "resources": [{"name": tool, "type": kind, "data": rec["call"]["paths"]}],
        "unmapped": {
            "revision": rec["revision"],
            "mode": rec["mode"],
            "monitor": rec["call"]["monitor"],
            "taxonomy": tax
        }
    })
}

pub fn to_ocsf_jsonl(records: &[Value]) -> String {
    let mut out = String::new();
    for r in records {
        if let Ok(line) = serde_json::to_string(&to_ocsf_record(r)) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

/// Build an interactive compliance readiness & evidence pack for NIST AI RMF, ISO 42001, EU AI Act, or OWASP ASI.
pub fn build_compliance_pack(framework: &str, records: &[Value], devices: &[Value], bundle_rev: u64, audit_valid: bool) -> Value {
    let fw = match framework {
        "iso_42001" | "eu_ai_act" | "owasp_agentic" => framework,
        _ => "nist_ai_rmf",
    };

    let mut rule_hits: BTreeMap<String, usize> = BTreeMap::new();
    let mut blocked = 0usize;
    let mut asked = 0usize;
    let mut chained = 0usize;
    for r in records {
        match r["decision"]["effect"].as_str() {
            Some("deny") => blocked += 1,
            Some("ask") => asked += 1,
            _ => {}
        }
        if !r["chain"].is_null() {
            chained += 1;
        }
        if let Some(arr) = r["decision"]["rules"].as_array() {
            for item in arr {
                if let Some(id) = item.as_str().map(|s| s.split(':').next().unwrap_or(s).trim()) {
                    *rule_hits.entry(id.to_string()).or_default() += 1;
                }
            }
        }
    }

    let hit_sum = |prefixes: &[&str]| -> usize {
        prefixes.iter().map(|p| rule_hits.get(*p).copied().unwrap_or(0)).sum()
    };

    let controls: Vec<Value> = match fw {
        "iso_42001" => vec![
            ctrl("A.4.2", "Resources & agent access boundaries", "Enforce agent allowlists, skip-permission blocks, and per-agent governance modes", &["WS-AGT-01", "WS-AGT-08"], hit_sum(&["WS-AGT-01", "WS-AGT-08"]), !devices.is_empty()),
            ctrl("A.6.2", "AI system lifecycle & third-party MCP/Skill supply chain", "Pinned MCP tool descriptions, skills SHA-256 verification, and pickle scanning", &["WS-MCP-02", "WS-MCP-03", "WS-SKL-01"], hit_sum(&["WS-MCP-02", "WS-MCP-03", "WS-SKL-01"]), bundle_rev > 0),
            ctrl("A.8.4", "Data governance & DLP", "65+ pattern secret/PII scanner & egress control", &["WS-CRED-01", "WS-DLP-01", "WS-NET-03"], hit_sum(&["WS-CRED-01", "WS-DLP-01", "WS-NET-03"]), true),
            ctrl("A.9.3", "Human oversight & immutable audit logs", "Approval queues, ECDSA P-256 receipts, SHA-256 chained audit trail", &["WS-SYS-02", "WS-MON-02"], hit_sum(&["WS-SYS-02", "WS-MON-02"]), audit_valid),
        ],
        "eu_ai_act" => vec![
            ctrl("Art. 9", "Risk Management System", "4-tier AI Control Layer monitor cascade & continuous SHADE-Arena evals", &["WS-MON-01", "WS-MON-02", "WS-CHN-01"], hit_sum(&["WS-MON-01", "WS-MON-02", "WS-CHN-01"]), true),
            ctrl("Art. 12", "Record-Keeping & Traceability", "Hash-chained decision logs & ECDSA signed action receipts", &["WS-SYS-02"], chained, audit_valid && (records.is_empty() || chained > 0)),
            ctrl("Art. 14", "Human Oversight", "Real-time Ask approval queues, One-Approval Undo & emergency Kill Switch", &["WS-NET-03", "WS-KILL-01", "WS-MCP-05"], hit_sum(&["WS-NET-03", "WS-KILL-01", "WS-MCP-05"]), true),
            ctrl("Art. 15", "Accuracy, Robustness & Cybersecurity", "Anti-collusion normalization, prompt injection defense & canary honeytokens", &["WS-INJ-01", "WS-HNY-01", "WS-CMD-01"], hit_sum(&["WS-INJ-01", "WS-HNY-01", "WS-CMD-01"]), true),
        ],
        "owasp_agentic" => vec![
            ctrl("ASI01", "Agent Goal Hijack", "Prompt injection scanner + chat hijacking guard", &["WS-INJ-01", "WS-AGT-02", "WS-PRM-01"], hit_sum(&["WS-INJ-01", "WS-AGT-02", "WS-PRM-01"]), true),
            ctrl("ASI02", "Tool Misuse & Toxic Chains", "Normalized command parser + cross-step secret->egress tracking", &["WS-CMD-01", "WS-CHN-01", "WS-NET-03"], hit_sum(&["WS-CMD-01", "WS-CHN-01", "WS-NET-03"]), true),
            ctrl("ASI03", "Identity & Privilege Abuse", "Credential protection, DLP scanner, honeytokens, skip-perm denial", &["WS-CRED-01", "WS-DLP-01", "WS-HNY-01"], hit_sum(&["WS-CRED-01", "WS-DLP-01", "WS-HNY-01"]), true),
            ctrl("ASI04", "Agentic Supply Chain", "MCP gateway pinning, rug-pull detection & skill/pickle inspection", &["WS-MCP-02", "WS-MCP-03", "WS-MCP-05", "WS-SKL-01"], hit_sum(&["WS-MCP-02", "WS-MCP-03", "WS-MCP-05", "WS-SKL-01"]), true),
            ctrl("ASI05", "Unexpected Code Execution", "Decode Base64/hex wrappers, block pipe-to-shell & LaunchAgent persistence", &["WS-CMD-01", "WS-CMD-02", "WS-AGT-08"], hit_sum(&["WS-CMD-01", "WS-CMD-02", "WS-AGT-08"]), true),
            ctrl("ASI10", "Rogue Agents & Tampering", "Self-protection hooks, AI Control Layer & fleet Kill Switch", &["WS-AGT-01", "WS-SYS-02", "WS-KILL-01"], hit_sum(&["WS-AGT-01", "WS-SYS-02", "WS-KILL-01"]), true),
        ],
        _ => vec![
            ctrl("GOVERN", "Organizational Governance & Policies", "Signed ECDSA bundles, ruleset presets & Kill Switch readiness", &["WS-AGT-01", "WS-KILL-01", "WS-SYS-02"], hit_sum(&["WS-AGT-01", "WS-KILL-01", "WS-SYS-02"]), bundle_rev > 0 || !devices.is_empty()),
            ctrl("MAP", "AI Asset, MCP, Skill & Model Inventory", "Continuous endpoint discovery of local models, MCP configs & skills", &["WS-MCP-02", "WS-SKL-01"], hit_sum(&["WS-MCP-02", "WS-SKL-01"]), !devices.is_empty()),
            ctrl("MEASURE", "4-Tier Monitor & Red-Team Control Evals", "Continuous suspicion scoring & SHADE-Arena catch/FP benchmarks", &["WS-MON-01", "WS-MON-02", "WS-PRM-01"], hit_sum(&["WS-MON-01", "WS-MON-02", "WS-PRM-01"]), true),
            ctrl("MANAGE", "Runtime Enforcement, Approvals & Incident Response", "DLP, toxic chain blocks, honeytokens & OCSF SIEM exports", &["WS-CRED-01", "WS-HNY-01", "WS-CHN-01"], hit_sum(&["WS-CRED-01", "WS-HNY-01", "WS-CHN-01"]), audit_valid),
        ],
    };

    let active_controls = controls.iter().filter(|c| c["status"] == "enforced").count();
    let readiness_pct = if controls.is_empty() { 0 } else { (active_controls * 100) / controls.len() };

    json!({
        "framework": fw,
        "generated_ms": crate::link::now_ms(),
        "readiness_pct": readiness_pct,
        "bundle_revision": bundle_rev,
        "audit_chain_valid": audit_valid,
        "summary": {
            "total_records": records.len(),
            "blocked": blocked,
            "asked": asked,
            "chained_receipts": chained,
            "enrolled_devices": devices.len(),
        },
        "controls": controls,
    })
}

fn ctrl(id: &str, title: &str, description: &str, mapped_rules: &[&str], hits: usize, active: bool) -> Value {
    json!({
        "id": id,
        "title": title,
        "description": description,
        "mapped_rules": mapped_rules,
        "evidence_hits": hits,
        "status": if active { "enforced" } else { "attention" },
    })
}

pub fn render_compliance_csv(pack: &Value) -> String {
    let mut out = String::from("framework,control_id,title,status,evidence_hits,mapped_rules\n");
    let fw = pack["framework"].as_str().unwrap_or_default();
    if let Some(ctrls) = pack["controls"].as_array() {
        for c in ctrls {
            let rules: Vec<&str> = c["mapped_rules"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            out.push_str(&format!(
                "{},{},{},{},{},{}\n",
                csv_cell(fw),
                csv_cell(c["id"].as_str().unwrap_or_default()),
                csv_cell(c["title"].as_str().unwrap_or_default()),
                csv_cell(c["status"].as_str().unwrap_or_default()),
                c["evidence_hits"].as_u64().unwrap_or(0),
                csv_cell(&rules.join(" "))
            ));
        }
    }
    out
}

fn csv_cell(s: &str) -> String {
    let q = s.replace('"', "\"\"");
    format!("\"{q}\"")
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub fn render_compliance_html(pack: &Value) -> String {
    let fw = pack["framework"].as_str().unwrap_or("nist_ai_rmf");
    let readiness = pack["readiness_pct"].as_u64().unwrap_or(0);
    let mut rows = String::new();
    for c in pack["controls"].as_array().into_iter().flatten() {
        let rules: Vec<&str> = c["mapped_rules"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let st = c["status"].as_str().unwrap_or("attention");
        rows.push_str(&format!(
            "<tr><td><b>{}</b></td><td>{}<br><small>{}</small></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(c["id"].as_str().unwrap_or_default()),
            esc(c["title"].as_str().unwrap_or_default()),
            esc(c["description"].as_str().unwrap_or_default()),
            esc(st),
            c["evidence_hits"].as_u64().unwrap_or(0),
            esc(&rules.join(", "))
        ));
    }
    format!(
        "<!doctype html><html><head><meta charset='utf-8'><title>Compliance Report - {fw}</title>\
         <style>body{{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#111}}\
         table{{width:100%;border-collapse:collapse;margin-top:1rem}}th,td{{padding:10px;border-bottom:1px solid #ddd;text-align:left}}\
         .kpi{{display:flex;gap:1.5rem;background:#f4f6f8;padding:1rem;border-radius:8px}}</style></head>\
         <body><h1>AgentTame Compliance Evidence ({fw})</h1>\
         <div class='kpi'><div><b>Readiness:</b> {readiness}%</div><div><b>Bundle Rev:</b> {}</div><div><b>Devices:</b> {}</div><div><b>Evidence Records:</b> {}</div></div>\
         <table><thead><tr><th>Control</th><th>Requirement</th><th>Status</th><th>Evidence Hits</th><th>Mapped Rules</th></tr></thead>\
         <tbody>{rows}</tbody></table></body></html>",
        pack["bundle_revision"].as_u64().unwrap_or(0),
        pack["summary"]["enrolled_devices"].as_u64().unwrap_or(0),
        pack["summary"]["total_records"].as_u64().unwrap_or(0),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_ocsf_and_builds_compliance_pack() {
        let rec = json!({
            "ts_ms": 1_700_000_000_000u64,
            "device_id": "mac-01",
            "revision": 3,
            "mode": "enforce",
            "call": {"agent": "claude-code", "uid": 501, "tool": {"kind": "read", "name": "Read"}, "paths": ["~/.aws/credentials"], "monitor": {"score": 90}},
            "decision": {"effect": "deny", "rules": ["WS-CRED-01: protected path"]},
            "chain": {"seq": 1, "hash": "abcdef"}
        });
        let ocsf = to_ocsf_record(&rec);
        assert_eq!(ocsf["metadata"]["version"], "1.1.0");
        assert_eq!(ocsf["class_uid"], 2004);
        assert_eq!(ocsf["severity_id"], 5);

        let pack = build_compliance_pack("eu_ai_act", &[rec], &[json!({"device_id": "mac-01"})], 3, true);
        assert_eq!(pack["readiness_pct"], 100);
        let html = render_compliance_html(&pack);
        assert!(html.contains("eu_ai_act"));
        assert!(render_compliance_csv(&pack).contains("Art. 15"));
    }
}
