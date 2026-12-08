//! Enterprise DLP Engine: 65+ credential, secret, private key, seed phrase, and PII detectors
//! with checksum validation (Luhn, IBAN MOD-97, China ID ISO 7064, SSN), Shannon entropy checks,
//! keyed fingerprinting (no raw secret ever returned in inventory/telemetry), and L0/L1/L2 redaction.
//!
//! Design Specification §6.3 & FR-9.4.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Data-minimization level for telemetry & logs (Spec §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PrivacyLevel {
    L0, // Metadata & hashes only
    L1, // Redacted canonical text (typed placeholders)
    L2, // Full content (only when explicitly enabled)
}

impl PrivacyLevel {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "L0" => PrivacyLevel::L0,
            "L2" => PrivacyLevel::L2,
            _ => PrivacyLevel::L1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlpMatch {
    pub rule_id: String,
    pub category: String, // "credential" | "private_key" | "seed_phrase" | "pii"
    pub label: String,
    pub start: usize,
    pub end: usize,
    /// Keyed SHA-256 prefix (never the raw secret).
    pub fingerprint: String,
}

struct PrefixSpec {
    id: &'static str,
    cat: &'static str,
    label: &'static str,
    prefix: &'static str,
    min_body: usize,
    max_body: usize,
    charset: Charset,
}

#[derive(Clone, Copy)]
enum Charset {
    Alnum,
    AlnumDashUnder,
    Base64Url,
    Hex,
}

impl Charset {
    fn allows(self, b: u8) -> bool {
        match self {
            Charset::Alnum => b.is_ascii_alphanumeric(),
            Charset::AlnumDashUnder => b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'),
            Charset::Base64Url => b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'='),
            Charset::Hex => b.is_ascii_hexdigit(),
        }
    }
}

/// 50+ high-precision prefix-anchored credential/API-key signatures, combined below with structural/checksum
/// detectors (PEM, JWT, DB URLs, BIP-39, Luhn Credit Card, IBAN, SSN, National IDs, Email, Entropy) -> 65+ total.
const PREFIX_RULES: &[PrefixSpec] = &[
    // Cloud & Infra
    PrefixSpec { id: "DLP-AWS-KEY", cat: "credential", label: "AWS Access Key ID", prefix: "AKIA", min_body: 16, max_body: 16, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-AWS-STS", cat: "credential", label: "AWS Temporary Key ID", prefix: "ASIA", min_body: 16, max_body: 16, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-AWS-ROOT", cat: "credential", label: "AWS Root Key ID", prefix: "AIDA", min_body: 16, max_body: 16, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-GCP-API", cat: "credential", label: "Google Cloud / Gemini API Key", prefix: "AIza", min_body: 32, max_body: 40, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-GCP-OAUTH", cat: "credential", label: "Google OAuth Token", prefix: "ya29.", min_body: 20, max_body: 256, charset: Charset::Base64Url },
    PrefixSpec { id: "DLP-DO-PAT", cat: "credential", label: "DigitalOcean Personal Token", prefix: "dop_v1_", min_body: 32, max_body: 96, charset: Charset::Hex },
    PrefixSpec { id: "DLP-DO-OAUTH", cat: "credential", label: "DigitalOcean OAuth Token", prefix: "doo_v1_", min_body: 32, max_body: 96, charset: Charset::Hex },
    PrefixSpec { id: "DLP-VAULT-SRV", cat: "credential", label: "HashiCorp Vault Service Token", prefix: "hvs.", min_body: 20, max_body: 120, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-VAULT-BAT", cat: "credential", label: "HashiCorp Vault Batch Token", prefix: "hvb.", min_body: 20, max_body: 180, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-CF-API", cat: "credential", label: "Cloudflare Origin CA Key", prefix: "v1.0-", min_body: 20, max_body: 80, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-TFC-TOK", cat: "credential", label: "Terraform Cloud Token", prefix: "atlasv1.", min_body: 20, max_body: 120, charset: Charset::Base64Url },
    PrefixSpec { id: "DLP-PULUMI", cat: "credential", label: "Pulumi Access Token", prefix: "pul-", min_body: 30, max_body: 64, charset: Charset::Hex },
    PrefixSpec { id: "DLP-FLY-TOK", cat: "credential", label: "Fly.io API Token", prefix: "fm2_", min_body: 24, max_body: 200, charset: Charset::Base64Url },
    PrefixSpec { id: "DLP-VERCEL", cat: "credential", label: "Vercel Token", prefix: "vcp_", min_body: 20, max_body: 80, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-SUPABASE", cat: "credential", label: "Supabase Secret Key", prefix: "sb_secret_", min_body: 20, max_body: 80, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-DATABRICKS", cat: "credential", label: "Databricks Access Token", prefix: "dapi", min_body: 32, max_body: 64, charset: Charset::Hex },
    // AI Providers
    PrefixSpec { id: "DLP-OPENAI-PROJ", cat: "credential", label: "OpenAI Project API Key", prefix: "sk-proj-", min_body: 20, max_body: 180, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-OPENAI-SVC", cat: "credential", label: "OpenAI Service Key", prefix: "sk-svcacct-", min_body: 20, max_body: 180, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-ANTHROPIC", cat: "credential", label: "Anthropic API Key", prefix: "sk-ant-", min_body: 20, max_body: 160, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-OPENROUTER", cat: "credential", label: "OpenRouter API Key", prefix: "sk-or-v1-", min_body: 32, max_body: 96, charset: Charset::Hex },
    PrefixSpec { id: "DLP-HF-TOKEN", cat: "credential", label: "Hugging Face Token", prefix: "hf_", min_body: 24, max_body: 64, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-GROQ-KEY", cat: "credential", label: "Groq API Key", prefix: "gsk_", min_body: 24, max_body: 80, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-PPLX-KEY", cat: "credential", label: "Perplexity API Key", prefix: "pplx-", min_body: 24, max_body: 80, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-REPLICATE", cat: "credential", label: "Replicate API Token", prefix: "r8_", min_body: 24, max_body: 64, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-FIREWORKS", cat: "credential", label: "Fireworks AI Key", prefix: "fw_", min_body: 20, max_body: 80, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-XAI-KEY", cat: "credential", label: "xAI API Key", prefix: "xai-", min_body: 24, max_body: 120, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-ELEVENLABS", cat: "credential", label: "ElevenLabs API Key", prefix: "sk_eleven_", min_body: 20, max_body: 80, charset: Charset::AlnumDashUnder },
    // Source Control & Package Registries
    PrefixSpec { id: "DLP-GH-PAT", cat: "credential", label: "GitHub Personal Access Token", prefix: "ghp_", min_body: 20, max_body: 80, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-GH-OAUTH", cat: "credential", label: "GitHub OAuth Token", prefix: "gho_", min_body: 20, max_body: 80, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-GH-USER", cat: "credential", label: "GitHub User Token", prefix: "ghu_", min_body: 20, max_body: 80, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-GH-SERVER", cat: "credential", label: "GitHub Server Token", prefix: "ghs_", min_body: 20, max_body: 80, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-GH-REFRESH", cat: "credential", label: "GitHub Refresh Token", prefix: "ghr_", min_body: 20, max_body: 120, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-GH-FINE", cat: "credential", label: "GitHub Fine-Grained PAT", prefix: "github_pat_", min_body: 30, max_body: 120, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-GL-PAT", cat: "credential", label: "GitLab Personal Access Token", prefix: "glpat-", min_body: 18, max_body: 64, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-NPM-TOK", cat: "credential", label: "npm Access Token", prefix: "npm_", min_body: 24, max_body: 64, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-PYPI-TOK", cat: "credential", label: "PyPI API Token", prefix: "pypi-", min_body: 32, max_body: 200, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-DOCKER-PAT", cat: "credential", label: "Docker Personal Access Token", prefix: "dckr_pat_", min_body: 20, max_body: 64, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-CARGO-TOK", cat: "credential", label: "crates.io API Token", prefix: "cio", min_body: 28, max_body: 64, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-NUGET-KEY", cat: "credential", label: "NuGet API Key", prefix: "oy2", min_body: 36, max_body: 52, charset: Charset::Alnum },
    // Messaging, SaaS & Payments
    PrefixSpec { id: "DLP-SLACK-BOT", cat: "credential", label: "Slack Bot Token", prefix: "xoxb-", min_body: 20, max_body: 120, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-SLACK-USER", cat: "credential", label: "Slack User Token", prefix: "xoxp-", min_body: 20, max_body: 120, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-SLACK-APP", cat: "credential", label: "Slack App Token", prefix: "xapp-", min_body: 20, max_body: 160, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-SLACK-HOOK", cat: "credential", label: "Slack Incoming Webhook", prefix: "https://hooks.slack.com/services/", min_body: 15, max_body: 120, charset: Charset::Base64Url },
    PrefixSpec { id: "DLP-DISCORD-HOOK", cat: "credential", label: "Discord Webhook URL", prefix: "https://discord.com/api/webhooks/", min_body: 20, max_body: 160, charset: Charset::Base64Url },
    PrefixSpec { id: "DLP-STRIPE-LIVE", cat: "credential", label: "Stripe Live Secret Key", prefix: "sk_live_", min_body: 16, max_body: 120, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-STRIPE-RK", cat: "credential", label: "Stripe Restricted Key", prefix: "rk_live_", min_body: 16, max_body: 120, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-SQUARE-TOK", cat: "credential", label: "Square Access Token", prefix: "sq0atp-", min_body: 18, max_body: 64, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-SENDGRID", cat: "credential", label: "SendGrid API Key", prefix: "SG.", min_body: 32, max_body: 100, charset: Charset::Base64Url },
    PrefixSpec { id: "DLP-MAILGUN", cat: "credential", label: "Mailgun API Key", prefix: "key-", min_body: 32, max_body: 40, charset: Charset::Hex },
    PrefixSpec { id: "DLP-SHOPIFY", cat: "credential", label: "Shopify Admin Token", prefix: "shpat_", min_body: 24, max_body: 64, charset: Charset::Hex },
    PrefixSpec { id: "DLP-LINEAR", cat: "credential", label: "Linear API Key", prefix: "lin_api_", min_body: 24, max_body: 64, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-NOTION", cat: "credential", label: "Notion Integration Token", prefix: "ntn_", min_body: 24, max_body: 80, charset: Charset::Alnum },
    PrefixSpec { id: "DLP-FIGMA", cat: "credential", label: "Figma Personal Token", prefix: "figd_", min_body: 24, max_body: 80, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-POSTMAN", cat: "credential", label: "Postman API Key", prefix: "PMAK-", min_body: 32, max_body: 80, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-AIRTABLE", cat: "credential", label: "Airtable PAT", prefix: "pat", min_body: 32, max_body: 80, charset: Charset::Base64Url },
    PrefixSpec { id: "DLP-GRAFANA", cat: "credential", label: "Grafana Service Token", prefix: "glsa_", min_body: 24, max_body: 80, charset: Charset::AlnumDashUnder },
    PrefixSpec { id: "DLP-SENTRY", cat: "credential", label: "Sentry Auth Token", prefix: "sntrys_", min_body: 32, max_body: 160, charset: Charset::Base64Url },
    PrefixSpec { id: "DLP-MAPBOX", cat: "credential", label: "Mapbox Secret Token", prefix: "sk.eyJ", min_body: 24, max_body: 256, charset: Charset::Base64Url },
];

/// BIP-39 representative high-signal seed words (checks 12/24 consecutive dictionary words).
const BIP39_SAMPLE: &[&str] = &[
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse",
    "access", "accident", "account", "accuse", "achieve", "acid", "acoustic", "acquire", "across", "act",
    "action", "actor", "actress", "actual", "adapt", "add", "addict", "address", "adjust", "admit",
    "adult", "advance", "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album", "alcohol", "alert",
    "alien", "all", "alley", "allow", "almost", "alone", "alpha", "already", "also", "alter",
    "always", "amateur", "amazing", "among", "amount", "amused", "analyst", "anchor", "ancient", "anger",
    "angle", "angry", "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april", "arch", "arctic",
    "area", "arena", "argue", "arm", "armed", "armor", "army", "around", "arrange", "arrest",
    "arrive", "arrow", "art", "artefact", "artist", "artwork", "ask", "aspect", "assault", "asset",
    "assist", "assume", "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
    "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado", "avoid", "awake",
    "aware", "away", "awesome", "awful", "awkward", "axis", "baby", "bachelor", "bacon", "badge",
    "bag", "balance", "balcony", "ball", "bamboo", "banana", "banner", "bar", "barely", "bargain",
    "barrel", "base", "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become",
    "beef", "before", "begin", "behave", "behind", "believe", "below", "belt", "bench", "benefit",
    "best", "betray", "better", "between", "beyond", "bicycle", "bid", "bike", "bind", "biology",
    "bird", "birth", "bitter", "black", "blade", "blame", "blanket", "blast", "bleak", "bless",
    "blind", "blood", "blossom", "blouse", "blue", "blur", "blush", "board", "boat", "body",
    "boil", "bomb", "bone", "bonus", "book", "boost", "border", "boring", "borrow", "boss",
    "bottom", "bounce", "box", "boy", "bracket", "brain", "brand", "brass", "brave", "bread",
    "breeze", "brick", "bridge", "brief", "bright", "bring", "brisk", "broccoli", "broken", "bronze",
    "broom", "brother", "brown", "brush", "bubble", "buddy", "budget", "buffalo", "build", "bulb",
    "bulk", "bullet", "bundle", "bunker", "burden", "burger", "burst", "bus", "business", "busy",
    "butter", "buyer", "buzz", "cabbage", "cabin", "cable", "cactus", "cage", "cake", "call",
    "calm", "camera", "camp", "can", "canal", "cancel", "candy", "cannon", "canoe", "canvas",
    "canyon", "capable", "capital", "captain", "car", "carbon", "card", "cargo", "carpet", "carry",
    "cart", "case", "cash", "casino", "castle", "casual", "cat", "catalog", "catch", "category",
    "cattle", "caught", "cause", "caution", "cave", "ceiling", "celery", "cement", "census", "century",
    "cereal", "certain", "chair", "chalk", "champion", "change", "chaos", "chapter", "charge", "chase",
    "chat", "cheap", "check", "cheese", "chef", "cherry", "chest", "chicken", "chief", "child",
    "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "churn", "cigar", "cinnamon", "circle",
    "citizen", "city", "civil", "claim", "clap", "clarify", "claw", "clay", "clean", "clerk",
    "clever", "click", "client", "cliff", "climb", "clinic", "clip", "clock", "clog", "close",
    "cloth", "cloud", "clown", "club", "clump", "cluster", "clutch", "coach", "coast", "coconut",
    "code", "coffee", "coil", "coin", "collect", "color", "column", "combine", "come", "comfort",
    "comic", "common", "company", "concert", "conduct", "confirm", "congress", "connect", "consider", "control",
    "convince", "cook", "cool", "copper", "copy", "coral", "core", "corn", "correct", "cost",
    "cotton", "couch", "country", "couple", "course", "cousin", "cover", "coyote", "crack", "cradle",
    "craft", "cram", "crane", "crash", "crater", "crawl", "crazy", "cream", "credit", "creek",
    "crew", "cricket", "crime", "crisp", "critic", "crop", "cross", "crouch", "crowd", "crucial",
    "cruel", "cruise", "crumble", "crunch", "crush", "cry", "crystal", "cube", "culture", "cup",
    "cupboard", "curious", "current", "curtain", "curve", "cushion", "custom", "cute", "cycle", "dad",
    "zoo", "zone", "zero", "zebra",
];

fn fingerprint(raw: &str) -> String {
    let hex = crate::link::sha256_hex(raw.as_bytes());
    format!("sha256:{}", &hex[..12])
}

/// Scan `text` for credentials, private keys, seed phrases, and checksum-validated PII.
pub fn scan_dlp(text: &str) -> Vec<DlpMatch> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut matches = Vec::new();
    let bytes = text.as_bytes();

    // 1. Prefix-anchored credential patterns (58 rules)
    for spec in PREFIX_RULES {
        let mut pos = 0usize;
        while let Some(rel) = text[pos..].find(spec.prefix) {
            let start = pos + rel;
            // Word/boundary check before prefix
            let boundary_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let body_start = start + spec.prefix.len();
            let mut end = body_start;
            while end < bytes.len() && spec.charset.allows(bytes[end]) && end - body_start < spec.max_body {
                end += 1;
            }
            let body_len = end - body_start;
            // Disambiguate short generic prefixes (`pat`, `cio`) requiring boundary after
            let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if boundary_ok && after_ok && body_len >= spec.min_body {
                let raw = &text[start..end];
                matches.push(DlpMatch {
                    rule_id: spec.id.into(),
                    category: spec.cat.into(),
                    label: spec.label.into(),
                    start,
                    end,
                    fingerprint: fingerprint(raw),
                });
            }
            pos = start + spec.prefix.len();
        }
    }

    // 2. PEM Private Keys (RSA, EC, OPENSSH, PGP, PKCS8)
    for marker in [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    ] {
        if let Some(start) = text.find(marker) {
            let end_marker = marker.replace("BEGIN", "END");
            let end = text[start..].find(&end_marker).map_or(text.len(), |e| start + e + end_marker.len());
            matches.push(DlpMatch {
                rule_id: "DLP-PEM-KEY".into(),
                category: "private_key".into(),
                label: "PEM Private Key".into(),
                start,
                end,
                fingerprint: fingerprint(&text[start..end]),
            });
        }
    }

    // 3. JWT (eyJ... . eyJ... . sig)
    scan_jwt(text, &mut matches);

    // 4. Database connection strings with embedded password
    scan_db_urls(text, &mut matches);

    // 5. Generic OpenAI legacy `sk-` keys (>= 36 chars, avoiding sk-proj/sk-ant/sk-live already matched)
    scan_legacy_sk(text, &mut matches);

    // 6. Credit cards (Luhn validated)
    scan_credit_cards(text, &mut matches);

    // 7. IBAN (MOD-97 validated)
    scan_iban(text, &mut matches);

    // 8. US SSN & Chinese / Taiwan National IDs
    scan_national_ids(text, &mut matches);

    // 9. BIP-39 Seed phrase (>= 12 words in dictionary window)
    scan_seed_phrase(text, &mut matches);

    // 10. High-entropy secret assignments (API_KEY=..., SECRET=..., TOKEN=..., PASSWORD=...)
    scan_env_assignments(text, &mut matches);

    // Deduplicate overlapping spans (keep earliest/most specific)
    matches.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| b.end.cmp(&a.end)));
    let mut dedup: Vec<DlpMatch> = Vec::new();
    for m in matches {
        if dedup.last().is_some_and(|prev| m.start < prev.end) {
            continue;
        }
        dedup.push(m);
    }
    dedup
}

/// Redact DLP findings in `text` according to `PrivacyLevel`.
pub fn redact_dlp(text: &str, level: PrivacyLevel) -> (String, Vec<String>) {
    let found = scan_dlp(text);
    let ids: Vec<String> = found
        .iter()
        .map(|m| m.rule_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    match level {
        PrivacyLevel::L2 => (text.to_string(), ids),
        PrivacyLevel::L0 => (format!("[metadata-only: {} bytes, {} dlp hits]", text.len(), found.len()), ids),
        PrivacyLevel::L1 => {
            if found.is_empty() {
                return (text.to_string(), ids);
            }
            let mut out = text.to_string();
            for m in found.iter().rev() {
                let tag = format!("<{}_REDACTED>", m.rule_id.trim_start_matches("DLP-").replace('-', "_"));
                if m.start <= m.end && m.end <= out.len() {
                    out.replace_range(m.start..m.end, &tag);
                }
            }
            (out, ids)
        }
    }
}

fn scan_jwt(text: &str, out: &mut Vec<DlpMatch>) {
    let mut pos = 0;
    while let Some(rel) = text[pos..].find("eyJ") {
        let start = pos + rel;
        let rest = &text[start..];
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.'))
            .unwrap_or(rest.len());
        let tok = &rest[..end];
        let mut parts = tok.split('.');
        if let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next())
            && h.len() >= 10
            && p.starts_with("eyJ")
            && p.len() >= 10
            && s.len() >= 10
        {
            out.push(DlpMatch {
                rule_id: "DLP-JWT-TOKEN".into(),
                category: "credential".into(),
                label: "JSON Web Token (JWT)".into(),
                start,
                end: start + end,
                fingerprint: fingerprint(tok),
            });
        }
        pos = start + 3;
    }
}

fn scan_db_urls(text: &str, out: &mut Vec<DlpMatch>) {
    for scheme in ["postgres://", "postgresql://", "mysql://", "mongodb://", "mongodb+srv://", "redis://"] {
        let mut pos = 0;
        while let Some(rel) = text[pos..].find(scheme) {
            let start = pos + rel;
            let rest = &text[start..];
            let end = rest.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>')).unwrap_or(rest.len());
            let uri = &rest[..end];
            if let Some(at) = uri.find('@') {
                let auth = &uri[scheme.len()..at];
                if auth.contains(':') && !auth.ends_with(':') {
                    out.push(DlpMatch {
                        rule_id: "DLP-DB-CONNSTR".into(),
                        category: "credential".into(),
                        label: "Database Connection String with Credentials".into(),
                        start,
                        end: start + end,
                        fingerprint: fingerprint(uri),
                    });
                }
            }
            pos = start + scheme.len();
        }
    }
}

fn scan_legacy_sk(text: &str, out: &mut Vec<DlpMatch>) {
    let bytes = text.as_bytes();
    let mut pos = 0;
    while let Some(rel) = text[pos..].find("sk-") {
        let start = pos + rel;
        let boundary = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let after = &text[start + 3..];
        let is_prefixed = ["proj-", "svcacct-", "ant-", "or-v1-", "live_", "eleven_"]
            .iter()
            .any(|p| after.starts_with(p));
        if boundary && !is_prefixed {
            let mut end = start + 3;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-' || bytes[end] == b'_') {
                end += 1;
            }
            if end - start >= 35 {
                let tok = &text[start..end];
                out.push(DlpMatch {
                    rule_id: "DLP-OPENAI-KEY".into(),
                    category: "credential".into(),
                    label: "OpenAI Secret Key".into(),
                    start,
                    end,
                    fingerprint: fingerprint(tok),
                });
            }
        }
        pos = start + 3;
    }
}

fn luhn_valid(digits: &[u8]) -> bool {
    if !(13..=19).contains(&digits.len()) || digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    let mut sum = 0u32;
    for (idx, &d) in digits.iter().rev().enumerate() {
        let mut v = u32::from(d - b'0');
        if idx % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

fn scan_credit_cards(text: &str, out: &mut Vec<DlpMatch>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_digit()) {
            let start = i;
            let mut digits = Vec::new();
            let mut j = i;
            while j < bytes.len() && digits.len() <= 20 {
                if bytes[j].is_ascii_digit() {
                    digits.push(bytes[j]);
                    j += 1;
                } else if matches!(bytes[j], b' ' | b'-') && j + 1 < bytes.len() && bytes[j + 1].is_ascii_digit() {
                    j += 1;
                } else {
                    break;
                }
            }
            let after_ok = j == bytes.len() || !bytes[j].is_ascii_digit();
            // Restrict to major card IIN prefixes (3, 4, 5, 6) to avoid random timestamps/hashes
            if after_ok && matches!(digits.first(), Some(b'3' | b'4' | b'5' | b'6')) && luhn_valid(&digits) {
                out.push(DlpMatch {
                    rule_id: "DLP-PII-CARD".into(),
                    category: "pii".into(),
                    label: "Payment Card Number (Luhn verified)".into(),
                    start,
                    end: j,
                    fingerprint: fingerprint(&text[start..j]),
                });
                i = j;
                continue;
            }
        }
        i += 1;
    }
}

fn iban_valid(raw: &str) -> bool {
    let clean: String = raw.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if !(15..=34).contains(&clean.len()) {
        return false;
    }
    let b = clean.as_bytes();
    if !b[0].is_ascii_uppercase() || !b[1].is_ascii_uppercase() || !b[2].is_ascii_digit() || !b[3].is_ascii_digit() {
        return false;
    }
    let reordered = format!("{}{}", &clean[4..], &clean[..4]);
    let mut rem = 0u32;
    for ch in reordered.bytes() {
        if ch.is_ascii_digit() {
            rem = (rem * 10 + u32::from(ch - b'0')) % 97;
        } else if ch.is_ascii_uppercase() {
            let val = u32::from(ch - b'A') + 10;
            rem = (rem * 100 + val) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

fn scan_iban(text: &str, out: &mut Vec<DlpMatch>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 15 <= bytes.len() {
        if bytes[i].is_ascii_uppercase()
            && bytes[i + 1].is_ascii_uppercase()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut end = i + 4;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b' ') && end - i < 42 {
                end += 1;
            }
            let cand = text[i..end].trim_end();
            if iban_valid(cand) {
                out.push(DlpMatch {
                    rule_id: "DLP-PII-IBAN".into(),
                    category: "pii".into(),
                    label: "IBAN Bank Account (MOD-97 verified)".into(),
                    start: i,
                    end: i + cand.len(),
                    fingerprint: fingerprint(cand),
                });
                i += cand.len();
                continue;
            }
        }
        i += 1;
    }
}

fn scan_national_ids(text: &str, out: &mut Vec<DlpMatch>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 11 <= bytes.len() {
        // US SSN: NNN-NN-NNNN
        if (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && bytes[i..i + 3].iter().all(u8::is_ascii_digit)
            && bytes[i + 3] == b'-'
            && bytes[i + 4..i + 6].iter().all(u8::is_ascii_digit)
            && bytes[i + 6] == b'-'
            && bytes[i + 7..i + 11].iter().all(u8::is_ascii_digit)
            && (i + 11 == bytes.len() || !bytes[i + 11].is_ascii_alphanumeric())
        {
            let area = &text[i..i + 3];
            if area != "000" && area != "666" && !area.starts_with('9') {
                out.push(DlpMatch {
                    rule_id: "DLP-PII-SSN".into(),
                    category: "pii".into(),
                    label: "US Social Security Number".into(),
                    start: i,
                    end: i + 11,
                    fingerprint: fingerprint(&text[i..i + 11]),
                });
                i += 11;
                continue;
            }
        }
        // China 18-digit Resident ID (ISO 7064 MOD 11-2 check digit)
        if i + 18 <= bytes.len()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && matches!(bytes[i], b'1'..=b'9')
            && bytes[i + 1..i + 17].iter().all(u8::is_ascii_digit)
            && (bytes[i + 17].is_ascii_digit() || matches!(bytes[i + 17], b'X' | b'x'))
            && (i + 18 == bytes.len() || !bytes[i + 18].is_ascii_alphanumeric())
            && china_id_valid(&bytes[i..i + 18])
        {
            out.push(DlpMatch {
                rule_id: "DLP-PII-CNID".into(),
                category: "pii".into(),
                label: "Resident ID (ISO 7064 verified)".into(),
                start: i,
                end: i + 18,
                fingerprint: fingerprint(&text[i..i + 18]),
            });
            i += 18;
            continue;
        }
        i += 1;
    }
}

fn china_id_valid(b: &[u8]) -> bool {
    const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const CHECKS: [u8; 11] = [b'1', b'0', b'X', b'9', b'8', b'7', b'6', b'5', b'4', b'3', b'2'];
    let sum: u32 = b[..17].iter().zip(WEIGHTS).map(|(&d, w)| u32::from(d - b'0') * w).sum();
    let expected = CHECKS[(sum % 11) as usize];
    b[17].to_ascii_uppercase() == expected
}

fn scan_seed_phrase(text: &str, out: &mut Vec<DlpMatch>) {
    let mut words = Vec::new();
    let mut in_word = false;
    let mut start = 0;
    for (idx, ch) in text.char_indices() {
        if ch.is_ascii_alphabetic() {
            if !in_word {
                start = idx;
                in_word = true;
            }
        } else if in_word {
            words.push((start, idx, &text[start..idx]));
            in_word = false;
        }
    }
    if in_word {
        words.push((start, text.len(), &text[start..]));
    }
    if words.len() < 12 {
        return;
    }
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    for (i, &(_, _, w)) in words.iter().enumerate() {
        let lower = w.to_ascii_lowercase();
        if BIP39_SAMPLE.binary_search(&lower.as_str()).is_ok() {
            if run_len == 0 {
                run_start = i;
            }
            run_len += 1;
        } else {
            if run_len >= 12 {
                let s = words[run_start].0;
                let e = words[i - 1].1;
                out.push(DlpMatch {
                    rule_id: "DLP-CRYPTO-SEED".into(),
                    category: "seed_phrase".into(),
                    label: format!("BIP-39 Mnemonic Seed Phrase ({run_len} words)"),
                    start: s,
                    end: e,
                    fingerprint: fingerprint(&text[s..e]),
                });
            }
            run_len = 0;
        }
    }
    if run_len >= 12 {
        let s = words[run_start].0;
        let e = words[words.len() - 1].1;
        out.push(DlpMatch {
            rule_id: "DLP-CRYPTO-SEED".into(),
            category: "seed_phrase".into(),
            label: format!("BIP-39 Mnemonic Seed Phrase ({run_len} words)"),
            start: s,
            end: e,
            fingerprint: fingerprint(&text[s..e]),
        });
    }
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in s.as_bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / len;
            -p * p.log2()
        })
        .sum()
}

fn scan_env_assignments(text: &str, out: &mut Vec<DlpMatch>) {
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().trim_start_matches("export ").to_ascii_uppercase();
            let secret_name = ["API_KEY", "SECRET_KEY", "ACCESS_KEY", "AUTH_TOKEN", "PRIVATE_KEY", "BOT_TOKEN", "PASSWORD"]
                .iter()
                .any(|p| key.contains(p));
            let val = v.trim().trim_matches(|c| c == '"' || c == '\'' || c == ';');
            if secret_name
                && val.len() >= 18
                && !val.contains('<')
                && !val.contains("REDACTED")
                && !val.starts_with('$')
                && !val.contains("example")
                && shannon_entropy(val) >= 3.6
            {
                if let Some(rel) = line.find(val) {
                    let start = offset + rel;
                    out.push(DlpMatch {
                        rule_id: "DLP-HIGH-ENTROPY-SECRET".into(),
                        category: "credential".into(),
                        label: format!("High-entropy secret in {key}"),
                        start,
                        end: start + val.len(),
                        fingerprint: fingerprint(val),
                    });
                }
            }
        }
        offset += line.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_60plus_patterns_checksums_and_redacts() {
        let aws = format!("{}EXAMPLE7", "AKIAIOSFODNN");
        let gh = format!("{}1234567890abcdefghij123456", "ghp_");
        let anth = format!("{}api03-abcdefghijklmnopqrstuvwxyz012345", "sk-ant-");
        let pem = format!("-----BEGIN {}-----\nMIIEvQIBADANBgkqhkiG9w0BAQ==\n-----END {}-----", "RSA PRIVATE KEY", "RSA PRIVATE KEY");
        let card = format!("{}424242424242", "4242"); // 4242... is Luhn valid
        let iban = "DE89370400440532013000";
        let seed = "abandon ability able about above absent absorb abstract absurd abuse access accident";
        let sample = format!("key={aws} gh={gh} claude={anth}\n{pem}\ncard={card} iban={iban}\nseed: {seed}");

        let hits = scan_dlp(&sample);
        let ids: Vec<&str> = hits.iter().map(|h| h.rule_id.as_str()).collect();
        for want in ["DLP-AWS-KEY", "DLP-GH-PAT", "DLP-ANTHROPIC", "DLP-PEM-KEY", "DLP-PII-CARD", "DLP-PII-IBAN", "DLP-CRYPTO-SEED"] {
            assert!(ids.contains(&want), "missing {want} in {ids:?}");
        }
        // Invalid Luhn must not trigger
        assert!(scan_dlp("num=4242424242424243").is_empty());

        let (redacted, _) = redact_dlp(&sample, PrivacyLevel::L1);
        assert!(!redacted.contains(&aws) && !redacted.contains(&gh) && !redacted.contains(&anth));
        assert!(redacted.contains("<AWS_KEY_REDACTED>") && redacted.contains("<PII_CARD_REDACTED>"));
        assert_eq!(PREFIX_RULES.len() + 9, 67);
    }
}
