//! Tamper-evident SHA-256 hash chain and ECDSA P-256 signed action receipts (Spec §3.7, FR-7.1, FR-9.1).
//!
//! Every decision written by `tamed` is chained (`entry_hash = SHA256(prev_hash || seq || canonical_payload)`)
//! and signed with the device's ECDSA P-256 receipt key (`receipt.pk8`).
//! Provides offline verification (`tame verify`) and zero-network static HTML evidence reports (`tame report --html`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{link, taxonomy};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct ChainState {
    pkcs8: Vec<u8>,
    pub_hex: String,
    key_id: String,
    pub seq: u64,
    pub prev_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationReport {
    pub valid: bool,
    pub total_lines: usize,
    pub chained_records: usize,
    pub unchained_records: usize,
    pub verified_signatures: usize,
    pub last_seq: u64,
    pub last_hash: String,
    pub first_error: Option<String>,
}

impl ChainState {
    /// Initialize from `base_dir/receipt.pk8` (creating with mode 0600 if absent) and resume
    /// from the tail of `log_path` if chained entries already exist.
    pub fn open(base_dir: &Path, log_path: &Path) -> Result<Self, String> {
        fs::create_dir_all(base_dir).map_err(|e| e.to_string())?;
        let key_path = base_dir.join("receipt.pk8");
        let pkcs8 = if key_path.exists() {
            fs::read(&key_path).map_err(|e| format!("{}: {e}", key_path.display()))?
        } else {
            let key = link::generate_key()?;
            link::write_atomic(&key_path, &key).map_err(|e| format!("{}: {e}", key_path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
            }
            key
        };
        let pub_hex = link::public_key_hex(&pkcs8)?;
        let key_id = link::fingerprint(&pub_hex);
        let (mut seq, mut prev_hash) = (0u64, GENESIS_HASH.to_string());

        if let Ok(text) = fs::read_to_string(log_path) {
            for line in text.lines().rev() {
                if let Ok(v) = serde_json::from_str::<Value>(line)
                    && let (Some(s), Some(h)) = (v["chain"]["seq"].as_u64(), v["chain"]["hash"].as_str())
                {
                    seq = s;
                    prev_hash = h.to_string();
                    break;
                }
            }
        }
        Ok(Self { pkcs8, pub_hex, key_id, seq, prev_hash })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn public_key_hex(&self) -> &str {
        &self.pub_hex
    }

    /// Stamp `record` with `chain` and ECDSA P-256 `receipt`, advancing the internal chain tip.
    pub fn stamp(&mut self, record: &mut Value) {
        self.seq += 1;
        let payload_hash = canonical_payload_hash(record);
        let entry_hash = link::sha256_hex(format!("{}:{}:{}", self.prev_hash, self.seq, payload_hash).as_bytes());
        let sig = link::sign_bundle(&self.pkcs8, entry_hash.as_bytes()).unwrap_or_default();
        if let Some(obj) = record.as_object_mut() {
            obj.insert("chain".into(), json!({
                "seq": self.seq,
                "prev": self.prev_hash,
                "hash": entry_hash,
            }));
            obj.insert("receipt".into(), json!({
                "alg": "ES256",
                "key_id": self.key_id,
                "pub_key": self.pub_hex,
                "sig": sig,
            }));
        }
        self.prev_hash = entry_hash;
    }
}

/// Canonical SHA-256 over a decision record excluding its `chain` and `receipt` envelope fields.
pub fn canonical_payload_hash(record: &Value) -> String {
    let mut map = BTreeMap::new();
    if let Some(obj) = record.as_object() {
        for (k, v) in obj {
            if k != "chain" && k != "receipt" {
                map.insert(k.clone(), sort_json(v));
            }
        }
    }
    let bytes = serde_json::to_vec(&map).unwrap_or_default();
    link::sha256_hex(&bytes)
}

fn sort_json(v: &Value) -> Value {
    match v {
        Value::Object(o) => {
            let mut m = serde_json::Map::new();
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            for k in keys {
                m.insert(k.clone(), sort_json(&o[k]));
            }
            Value::Object(m)
        }
        Value::Array(a) => Value::Array(a.iter().map(sort_json).collect()),
        other => other.clone(),
    }
}

/// Verify hash-chain continuity and ECDSA P-256 receipt signatures in a JSONL decision log (FR-7.1, FR-9.1).
pub fn verify_jsonl(path: &Path) -> Result<VerificationReport, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    verify_lines(text.lines())
}

pub fn verify_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Result<VerificationReport, String> {
    let mut total_lines = 0usize;
    let mut chained_records = 0usize;
    let mut unchained_records = 0usize;
    let mut verified_signatures = 0usize;
    let mut expected_prev: Option<String> = None;
    let mut last_seq = 0u64;
    let mut last_hash = GENESIS_HASH.to_string();
    let mut first_error: Option<String> = None;

    for (idx, line) in lines.enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        total_lines += 1;
        let Ok(rec) = serde_json::from_str::<Value>(trimmed) else {
            if first_error.is_none() {
                first_error = Some(format!("line {}: invalid JSON", idx + 1));
            }
            continue;
        };
        let chain = &rec["chain"];
        if chain.is_null() {
            unchained_records += 1;
            continue;
        }
        chained_records += 1;
        let (Some(seq), Some(prev), Some(hash)) = (chain["seq"].as_u64(), chain["prev"].as_str(), chain["hash"].as_str()) else {
            if first_error.is_none() {
                first_error = Some(format!("line {}: malformed chain object", idx + 1));
            }
            continue;
        };
        if let Some(exp) = &expected_prev {
            if prev != exp {
                if first_error.is_none() {
                    first_error = Some(format!("seq {seq} (line {}): broken prev hash (expected {exp}, got {prev})", idx + 1));
                }
                continue;
            }
            if seq != last_seq + 1 {
                if first_error.is_none() {
                    first_error = Some(format!("seq {seq} (line {}): non-monotonic sequence (expected {})", idx + 1, last_seq + 1));
                }
                continue;
            }
        }
        let payload_hash = canonical_payload_hash(&rec);
        let recomputed = link::sha256_hex(format!("{prev}:{seq}:{payload_hash}").as_bytes());
        if recomputed != hash {
            if first_error.is_none() {
                first_error = Some(format!("seq {seq} (line {}): record content tampered (hash mismatch)", idx + 1));
            }
            continue;
        }
        let sig = rec["receipt"]["sig"].as_str().unwrap_or_default();
        let pub_hex = rec["receipt"]["pub_key"].as_str().unwrap_or_default();
        if !sig.is_empty() && !pub_hex.is_empty() {
            if verify_sig(hash.as_bytes(), sig, pub_hex) {
                verified_signatures += 1;
            } else if first_error.is_none() {
                first_error = Some(format!("seq {seq} (line {}): receipt ECDSA signature invalid", idx + 1));
                continue;
            }
        }
        expected_prev = Some(hash.to_string());
        last_seq = seq;
        last_hash = hash.to_string();
    }

    Ok(VerificationReport {
        valid: first_error.is_none(),
        total_lines,
        chained_records,
        unchained_records,
        verified_signatures,
        last_seq,
        last_hash,
        first_error,
    })
}

fn verify_sig(msg: &[u8], sig_hex: &str, pub_hex: &str) -> bool {
    let (Ok(sig), Ok(pk)) = (link::unhex(sig_hex), link::unhex(pub_hex)) else {
        return false;
    };
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, pk)
        .verify(msg, &sig)
        .is_ok()
}

fn html_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Generate a standalone zero-network HTML evidence report (FR-9.1).
pub fn render_static_html_report(records: &[Value], report: &VerificationReport, title: &str) -> String {
    let total = records.len();
    let blocked = records.iter().filter(|r| r["decision"]["effect"] == "deny").count();
    let asked = records.iter().filter(|r| r["decision"]["effect"] == "ask").count();
    let allowed = records.iter().filter(|r| r["decision"]["effect"] == "allow").count();

    let badge = if report.valid {
        format!(
            "<span class='badge ok'>✓ Hash Chain &amp; {} Signed Receipts Verified (seq 1..{})</span>",
            report.verified_signatures, report.last_seq
        )
    } else {
        format!(
            "<span class='badge bad'>✕ Chain Verification Failed: {}</span>",
            html_esc(report.first_error.as_deref().unwrap_or("tamper detected"))
        )
    };

    let mut ordered: Vec<&Value> = records.iter().collect();
    ordered.sort_by(|a, b| {
        let ka = (a["ts_ms"].as_u64().unwrap_or(0), a["chain"]["seq"].as_u64().unwrap_or(0));
        let kb = (b["ts_ms"].as_u64().unwrap_or(0), b["chain"]["seq"].as_u64().unwrap_or(0));
        kb.cmp(&ka)
    });

    let mut rows = String::new();
    for r in ordered.iter().take(1000) {
        let ts = crate::history::utc(r["ts_ms"].as_u64().unwrap_or(0));
        let agent = r["call"]["agent"].as_str().unwrap_or("unknown");
        let kind = r["call"]["tool"]["kind"].as_str().unwrap_or("");
        let detail_owned;
        let detail = if kind == "shell" {
            r["call"]["tool"]["command"].as_str().unwrap_or("")
        } else if kind == "mcp" {
            let server = r["call"]["tool"]["server"].as_str().unwrap_or("");
            let name = r["call"]["tool"]["name"].as_str().unwrap_or("");
            if !server.is_empty() {
                detail_owned = format!("{server} › {name}");
                &detail_owned
            } else {
                name
            }
        } else {
            r["call"]["tool"]["target"].as_str().filter(|s| !s.is_empty()).unwrap_or_else(|| r["call"]["tool"]["name"].as_str().unwrap_or(""))
        };
        let eff = r["decision"]["effect"].as_str().unwrap_or("allow");
        let score = r["call"]["monitor"]["score"].as_u64().unwrap_or(0);
        let rules: Vec<String> = r["decision"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(String::from))
            .collect();
        let tax = taxonomy::tags_for_rules(&rules);
        let asi = tax["asi"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let seq = r["chain"]["seq"].as_u64().map_or("-".into(), |s| format!("#{s}"));
        let hash_short = r["chain"]["hash"].as_str().map(|h| &h[..h.len().min(12)]).unwrap_or("-");
        rows.push_str(&format!(
            "<tr><td class='mono'>{}</td><td>{}</td><td>{}</td><td class='mono'>{}</td><td><span class='eff {}'>{}</span></td><td class='num'>{}</td><td>{}</td><td class='mono'>{}</td><td class='mono'>{} {}</td></tr>\n",
            html_esc(&ts),
            html_esc(agent),
            html_esc(kind),
            html_esc(&crate::clip(detail, 120)),
            html_esc(eff),
            html_esc(eff),
            score,
            html_esc(&rules.join("; ")),
            html_esc(&asi),
            html_esc(&seq),
            html_esc(hash_short),
        ));
    }

    let truncation_note = if total > 1000 {
        format!("<div class='meta'>Showing the 1,000 most recent of {total} decisions.</div>\n")
    } else {
        String::new()
    };

    format!(
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{title}</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;margin:24px;background:#f8fafc;color:#0f172a;font-size:13px}}
h1{{margin:0 0 6px;font-size:20px}} .meta{{color:#475569;margin-bottom:16px}}
.badge{{display:inline-block;padding:6px 12px;border-radius:8px;font-weight:600;margin-bottom:16px}}
.badge.ok{{background:#dcfce7;color:#166534;border:1px solid #86efac}}
.badge.bad{{background:#fee2e2;color:#991b1b;border:1px solid #fca5a5}}
.kpis{{display:grid;grid-template-columns:repeat(4,minmax(140px,1fr));gap:12px;margin-bottom:20px}}
.kpi{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:12px}}
.kpi b{{display:block;font-size:22px;margin-top:4px}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e8f0}}
th,td{{padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:top}}
th{{background:#f1f5f9;font-weight:600}} .mono{{font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all}}
.num{{text-align:right}} .eff{{padding:2px 8px;border-radius:999px;font-weight:600;font-size:11px;text-transform:uppercase}}
.eff.deny{{background:#fee2e2;color:#991b1b}} .eff.ask{{background:#fef3c7;color:#92400e}} .eff.allow{{background:#dcfce7;color:#166534}}
</style></head><body>
<h1>{title}</h1>
<div class='meta'>Offline Cryptographic Evidence Report · Generated {} UTC</div>
{badge}
<div class='kpis'>
  <div class='kpi'>Total Decisions<b>{total}</b></div>
  <div class='kpi'>Blocked<b>{blocked}</b></div>
  <div class='kpi'>Asked / Escalated<b>{asked}</b></div>
  <div class='kpi'>Allowed<b>{allowed}</b></div>
</div>
{truncation_note}<table><thead><tr><th>Time (UTC)</th><th>Agent</th><th>Kind</th><th>Action / Detail</th><th>Decision</th><th>Score</th><th>Rules</th><th>OWASP ASI</th><th>Chain &amp; Receipt</th></tr></thead>
<tbody>{rows}</tbody></table></body></html>",
        html_esc(&crate::history::utc(link::now_ms())),
        title = html_esc(title),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chain_and_signed_receipts_verify_and_catch_tampering() {
        let dir = std::env::temp_dir().join(format!("tame-receipts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let log_path = dir.join("decisions.jsonl");
        let mut chain = ChainState::open(&dir, &log_path).unwrap();

        let mut r1 = json!({"ts_ms": 1000, "mode": "enforce", "call": {"agent": "claude-code", "tool": {"kind": "shell", "command": "cargo test"}}, "decision": {"effect": "allow", "rules": []}});
        let mut r2 = json!({"ts_ms": 2000, "mode": "enforce", "call": {"agent": "claude-code", "tool": {"kind": "shell", "command": "cat ~/.aws/credentials"}}, "decision": {"effect": "deny", "rules": ["WS-CRED-01"]}});
        chain.stamp(&mut r1);
        chain.stamp(&mut r2);
        assert_eq!(r1["chain"]["seq"], 1);
        assert_eq!(r2["chain"]["seq"], 2);
        assert_eq!(r2["chain"]["prev"], r1["chain"]["hash"]);

        let content = format!("{r1}\n{r2}\n");
        fs::write(&log_path, &content).unwrap();
        let rep = verify_jsonl(&log_path).unwrap();
        assert!(rep.valid && rep.chained_records == 2 && rep.verified_signatures == 2, "{rep:?}");

        // Re-opening resumes from seq 2 seamlessly
        let resumed = ChainState::open(&dir, &log_path).unwrap();
        assert_eq!((resumed.seq, resumed.prev_hash.as_str()), (2, r2["chain"]["hash"].as_str().unwrap()));

        // Tampering a single character breaks verification immediately
        let tampered = content.replace("cargo test", "cargo hack");
        fs::write(&log_path, tampered).unwrap();
        let bad = verify_jsonl(&log_path).unwrap();
        assert!(!bad.valid && bad.first_error.as_deref().unwrap_or("").contains("tampered"), "{bad:?}");

        // Static HTML report embeds zero external URLs and shows summary
        let html = render_static_html_report(&[r1, r2], &rep, "Evidence Report");
        assert!(html.contains("Hash Chain") && html.contains("WS-CRED-01") && !html.contains("http://") && !html.contains("https://"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn html_report_always_lists_newest_first_regardless_of_input_order() {
        let older = json!({
            "ts_ms": 1_000_000,
            "mode": "enforce",
            "call": {"agent": "claude-code", "tool": {"kind": "shell", "command": "echo older"}},
            "decision": {"effect": "allow", "rules": []}
        });
        let newer = json!({
            "ts_ms": 2_000_000,
            "mode": "enforce",
            "call": {"agent": "claude-code", "tool": {"kind": "mcp", "server": "github", "name": "create_issue"}},
            "decision": {"effect": "deny", "rules": ["WS-MCP-02"]}
        });
        let rep = VerificationReport {
            valid: true,
            total_lines: 2,
            chained_records: 0,
            unchained_records: 2,
            verified_signatures: 0,
            last_seq: 0,
            last_hash: GENESIS_HASH.into(),
            first_error: None,
        };
        for records in [vec![older.clone(), newer.clone()], vec![newer, older]] {
            let html = render_static_html_report(&records, &rep, "Evidence Report");
            let newer_pos = html.find("github › create_issue").expect("mcp server › name rendered");
            let older_pos = html.find("echo older").expect("older command rendered");
            assert!(newer_pos < older_pos, "expected newer before older in {html}");
        }
    }
}
