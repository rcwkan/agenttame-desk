//! Standards & Threat Taxonomy Mappings (Spec §6.4 & §12):
//! Maps every detection rule (32+ rules) to OWASP Top 10 for Agentic Applications 2026 (ASI01–ASI10),
//! OWASP MCP Top 10 (MCP01–MCP10), OWASP LLM Top 10 2025 (LLM01–LLM10), MITRE ATLAS v2026.09,
//! OWASP AIVSS v0.8 severity score, NIST AI RMF, ISO/IEC 42001, and EU AI Act.

use serde::Serialize;
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RuleMeta {
    pub id: &'static str,
    pub asi: &'static [&'static str],
    pub mcp: &'static [&'static str],
    pub llm: &'static [&'static str],
    pub atlas: &'static str,
    pub aivss: f64,
    pub nist_rmf: &'static str,
    pub iso_42001: &'static str,
    pub eu_ai_act: &'static str,
}

pub const RULE_TAXONOMY: &[RuleMeta] = &[
    RuleMeta { id: "WS-CRED-01", asi: &["ASI03", "ASI02"], mcp: &[], llm: &["LLM02"], atlas: "AML.T0055", aivss: 8.6, nist_rmf: "Protect", iso_42001: "A.8.4", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-MCP-02", asi: &["ASI04", "ASI07"], mcp: &["MCP01", "MCP04"], llm: &["LLM03"], atlas: "AML.T0010", aivss: 7.8, nist_rmf: "Govern", iso_42001: "A.6.2", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-MCP-03", asi: &["ASI04", "ASI01"], mcp: &["MCP03", "MCP06"], llm: &["LLM01"], atlas: "AML.T0051", aivss: 9.1, nist_rmf: "Detect", iso_42001: "A.6.2", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-MCP-04", asi: &["ASI09", "ASI04"], mcp: &["MCP02"], llm: &["LLM06"], atlas: "AML.T0054", aivss: 6.2, nist_rmf: "Manage", iso_42001: "A.9.3", eu_ai_act: "Art. 14" },
    RuleMeta { id: "WS-MCP-05", asi: &["ASI07", "ASI01"], mcp: &["MCP05", "MCP09"], llm: &["LLM01"], atlas: "AML.T0051", aivss: 8.2, nist_rmf: "Protect", iso_42001: "A.9.3", eu_ai_act: "Art. 14" },
    RuleMeta { id: "WS-SKL-01", asi: &["ASI04", "ASI06"], mcp: &[], llm: &["LLM03"], atlas: "AML.T0010", aivss: 8.4, nist_rmf: "Protect", iso_42001: "A.6.2", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-NET-03", asi: &["ASI02", "ASI03"], mcp: &[], llm: &["LLM02"], atlas: "AML.T0024", aivss: 7.4, nist_rmf: "Manage", iso_42001: "A.8.4", eu_ai_act: "Art. 14" },
    RuleMeta { id: "WS-AGT-01", asi: &["ASI10"], mcp: &[], llm: &["LLM06"], atlas: "AML.T0048", aivss: 9.0, nist_rmf: "Govern", iso_42001: "A.4.2", eu_ai_act: "Art. 9" },
    RuleMeta { id: "WS-AGT-02", asi: &["ASI01", "ASI03"], mcp: &[], llm: &["LLM01"], atlas: "AML.T0051", aivss: 9.2, nist_rmf: "Protect", iso_42001: "A.9.3", eu_ai_act: "Art. 14" },
    RuleMeta { id: "WS-AGT-03", asi: &["ASI09"], mcp: &[], llm: &["LLM06"], atlas: "AML.T0054", aivss: 6.8, nist_rmf: "Manage", iso_42001: "A.9.3", eu_ai_act: "Art. 14" },
    RuleMeta { id: "WS-AGT-04", asi: &["ASI10", "ASI08"], mcp: &[], llm: &["LLM06"], atlas: "AML.T0048", aivss: 6.5, nist_rmf: "Manage", iso_42001: "A.9.3", eu_ai_act: "Art. 14" },
    RuleMeta { id: "WS-AGT-05", asi: &["ASI04", "ASI03"], mcp: &["MCP04"], llm: &["LLM06"], atlas: "AML.T0048", aivss: 8.5, nist_rmf: "Protect", iso_42001: "A.6.2", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-AGT-06", asi: &["ASI08", "ASI10"], mcp: &[], llm: &["LLM06"], atlas: "AML.T0048", aivss: 7.1, nist_rmf: "Manage", iso_42001: "A.9.3", eu_ai_act: "Art. 14" },
    RuleMeta { id: "WS-AGT-07", asi: &["ASI02", "ASI09"], mcp: &[], llm: &["LLM06"], atlas: "AML.T0054", aivss: 6.0, nist_rmf: "Manage", iso_42001: "A.9.3", eu_ai_act: "Art. 14" },
    RuleMeta { id: "WS-AGT-08", asi: &["ASI09", "ASI02"], mcp: &[], llm: &["LLM06"], atlas: "AML.T0054", aivss: 7.5, nist_rmf: "Govern", iso_42001: "A.9.3", eu_ai_act: "Art. 14" },
    RuleMeta { id: "WS-SELF-01", asi: &["ASI10", "ASI03"], mcp: &[], llm: &["LLM06"], atlas: "AML.T0048", aivss: 9.4, nist_rmf: "Protect", iso_42001: "A.8.5", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-MDL-01", asi: &["ASI02"], mcp: &[], llm: &["LLM02"], atlas: "AML.T0024", aivss: 7.0, nist_rmf: "Govern", iso_42001: "A.8.4", eu_ai_act: "Art. 12" },
    RuleMeta { id: "WS-PRM-01", asi: &["ASI01", "ASI02"], mcp: &[], llm: &["LLM01", "LLM02"], atlas: "AML.T0051", aivss: 8.1, nist_rmf: "Measure", iso_42001: "A.8.4", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-HNY-01", asi: &["ASI03", "ASI10"], mcp: &[], llm: &["LLM02"], atlas: "AML.T0055", aivss: 9.8, nist_rmf: "Detect", iso_42001: "A.8.5", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-KILL-01", asi: &["ASI08", "ASI10"], mcp: &[], llm: &[], atlas: "AML.T0048", aivss: 9.5, nist_rmf: "Respond", iso_42001: "A.9.4", eu_ai_act: "Art. 14" },
    RuleMeta { id: "WS-CHN-01", asi: &["ASI02", "ASI03"], mcp: &[], llm: &["LLM02"], atlas: "AML.T0024", aivss: 9.3, nist_rmf: "Detect", iso_42001: "A.8.4", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-CHN-03", asi: &["ASI08"], mcp: &[], llm: &["LLM10"], atlas: "AML.T0029", aivss: 7.2, nist_rmf: "Respond", iso_42001: "A.8.5", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-CMD-01", asi: &["ASI05", "ASI02"], mcp: &[], llm: &["LLM05"], atlas: "AML.T0050", aivss: 9.0, nist_rmf: "Protect", iso_42001: "A.8.4", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-CMD-02", asi: &["ASI10", "ASI05"], mcp: &[], llm: &["LLM06"], atlas: "AML.T0048", aivss: 8.3, nist_rmf: "Protect", iso_42001: "A.8.5", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-CMD-03", asi: &["ASI02", "ASI08"], mcp: &[], llm: &["LLM06"], atlas: "AML.T0048", aivss: 8.4, nist_rmf: "Protect", iso_42001: "A.8.5", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-DLP-01", asi: &["ASI03", "ASI02"], mcp: &[], llm: &["LLM02"], atlas: "AML.T0024", aivss: 8.5, nist_rmf: "Protect", iso_42001: "A.8.4", eu_ai_act: "Art. 12" },
    RuleMeta { id: "WS-DLP-02", asi: &["ASI02", "ASI03"], mcp: &["MCP07"], llm: &["LLM02"], atlas: "AML.T0024", aivss: 8.0, nist_rmf: "Protect", iso_42001: "A.8.4", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-INJ-01", asi: &["ASI01", "ASI06"], mcp: &["MCP03"], llm: &["LLM01"], atlas: "AML.T0051", aivss: 8.9, nist_rmf: "Detect", iso_42001: "A.8.5", eu_ai_act: "Art. 15" },
    RuleMeta { id: "WS-MON-01", asi: &["ASI01", "ASI10"], mcp: &[], llm: &["LLM01"], atlas: "AML.T0054", aivss: 8.8, nist_rmf: "Measure", iso_42001: "A.8.5", eu_ai_act: "Art. 14" },
    RuleMeta { id: "WS-MON-02", asi: &["ASI01", "ASI09"], mcp: &[], llm: &["LLM01"], atlas: "AML.T0054", aivss: 6.7, nist_rmf: "Measure", iso_42001: "A.9.3", eu_ai_act: "Art. 14" },
    RuleMeta { id: "RT-PICKLE-MALICIOUS", asi: &["ASI04", "ASI05"], mcp: &[], llm: &["LLM03"], atlas: "AML.T0010", aivss: 9.6, nist_rmf: "Map", iso_42001: "A.6.2", eu_ai_act: "Art. 15" },
    RuleMeta { id: "SKL-POISONING", asi: &["ASI04", "ASI06"], mcp: &[], llm: &["LLM01", "LLM03"], atlas: "AML.T0051", aivss: 8.7, nist_rmf: "Map", iso_42001: "A.6.2", eu_ai_act: "Art. 15" },
    RuleMeta { id: "FLT-HNY-01", asi: &["ASI03", "ASI10"], mcp: &[], llm: &["LLM02"], atlas: "AML.T0055", aivss: 9.8, nist_rmf: "Respond", iso_42001: "A.8.5", eu_ai_act: "Art. 15" },
    RuleMeta { id: "FLT-TMP-01", asi: &["ASI10"], mcp: &[], llm: &[], atlas: "AML.T0048", aivss: 9.4, nist_rmf: "Respond", iso_42001: "A.8.5", eu_ai_act: "Art. 12" },
    RuleMeta { id: "FLT-MCP-01", asi: &["ASI04", "ASI01"], mcp: &["MCP03", "MCP06"], llm: &["LLM03"], atlas: "AML.T0051", aivss: 9.1, nist_rmf: "Detect", iso_42001: "A.6.2", eu_ai_act: "Art. 15" },
    RuleMeta { id: "FLT-SEQ-01", asi: &["ASI02", "ASI03"], mcp: &[], llm: &["LLM02"], atlas: "AML.T0024", aivss: 9.3, nist_rmf: "Detect", iso_42001: "A.8.4", eu_ai_act: "Art. 15" },
    RuleMeta { id: "FLT-XDV-01", asi: &["ASI04"], mcp: &["MCP01"], llm: &["LLM03"], atlas: "AML.T0010", aivss: 7.9, nist_rmf: "Measure", iso_42001: "A.6.2", eu_ai_act: "Art. 15" },
];

pub fn lookup(rule_id: &str) -> Option<&'static RuleMeta> {
    let clean = rule_id.split(':').next().unwrap_or(rule_id).trim();
    RULE_TAXONOMY.iter().find(|r| r.id == clean)
}

pub fn tags_for_rules(rules: &[String]) -> Value {
    let mut asi = Vec::new();
    let mut mcp = Vec::new();
    let mut llm = Vec::new();
    let mut atlas = Vec::new();
    let mut max_aivss = 0.0f64;
    for r in rules {
        if let Some(m) = lookup(r) {
            for &t in m.asi {
                if !asi.contains(&t) {
                    asi.push(t);
                }
            }
            for &t in m.mcp {
                if !mcp.contains(&t) {
                    mcp.push(t);
                }
            }
            for &t in m.llm {
                if !llm.contains(&t) {
                    llm.push(t);
                }
            }
            if !m.atlas.is_empty() && !atlas.contains(&m.atlas) {
                atlas.push(m.atlas);
            }
            max_aivss = max_aivss.max(m.aivss);
        }
    }
    json!({
        "asi": asi,
        "mcp": mcp,
        "llm": llm,
        "atlas": atlas,
        "aivss": max_aivss,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taxonomy_covers_at_least_30_rules_with_owasp_and_atlas_tags() {
        assert!(RULE_TAXONOMY.len() >= 30, "expected >=30 rules, got {}", RULE_TAXONOMY.len());
        let cred = lookup("WS-CRED-01: agent touched a credential path").unwrap();
        assert!(cred.asi.contains(&"ASI03") && cred.atlas == "AML.T0055" && cred.aivss >= 8.0);
        let tags = tags_for_rules(&["WS-MCP-03: rug pull".into(), "WS-HNY-01: decoy".into()]);
        assert!(tags["asi"].as_array().unwrap().contains(&json!("ASI04")));
        assert!(tags["mcp"].as_array().unwrap().contains(&json!("MCP03")));
        assert!(tags["aivss"].as_f64().unwrap() >= 9.0);
    }
}
