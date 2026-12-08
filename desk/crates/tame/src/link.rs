//! AgentTame Hub link (design A.7): signed policy bundles down, OTLP evidence up.
//!
//! Down: `GET {cc}/v1/bundle` with `If-None-Match` (ETag = SHA-256 of the body). The body is a JSON [`Bundle`]
//! signed with ECDSA P-256/SHA-256 (DER, the format every cloud KMS emits); the hex signature arrives in
//! `x-tame-signature`. Up: decisions go to an on-disk [`Outbox`] and ship as OTLP/HTTP JSON logs to `{cc}/v1/logs`,
//! the same payload an OpenTelemetry Collector accepts.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::rand::SystemRandom;
use ring::signature::{self, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::channel::{self, ChannelSigner};
use crate::Policy;

pub const MAX_BUNDLE: u64 = 4 * 1024 * 1024;
const OUTBOX_CAP: u64 = 64 * 1024 * 1024;
const BATCH: usize = 512;
const LKG: &str = "bundle.lkg";

// ------------------------------------------------------------------ configuration

#[derive(Clone, Serialize, Deserialize)]
pub struct Config {
    /// Base URL, e.g. https://cc.example.internal. Plain http is accepted only for loopback unless explicitly enabled.
    pub control_center: String,
    /// Bundle-signing public key: hex SEC1 uncompressed P-256 point (65 bytes, starting 04).
    pub bundle_public_key: String,
    /// Root-only directory for the last-known-good bundle and the evidence outbox.
    pub state_dir: PathBuf,
    /// Device identity stamped on evidence (MDM can template the serial number into the config).
    pub device_id: String,
    #[serde(default = "default_poll")]
    pub poll_seconds: u64,
    #[serde(default = "default_flush")]
    pub flush_seconds: u64,
    /// Hub-signed certificate binding `device_id` to this workstation's P-256 key (`receipt.pk8` or `state_dir/device.pk8`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_cert: Option<channel::DeviceCert>,
    /// Short-lived enrollment authorization token (consumed & cleared once enrolled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enroll_token: Option<String>,
    /// Explicitly permit non-loopback plain HTTP (development / closed lab networks only).
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_insecure_http: bool,
    /// Optional PEM-encoded enterprise root/CA certificate(s) for Hub TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    /// Optional override for the device P-256 identity key file (`tamed` uses `receipt.pk8`).
    #[serde(skip)]
    pub key_path: Option<PathBuf>,
    /// In-memory E2E session & signer cache shared across clones of this Config.
    #[serde(skip)]
    pub channel: Arc<ChannelSessionCache>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("control_center", &self.control_center)
            .field("bundle_public_key", &self.bundle_public_key)
            .field("state_dir", &self.state_dir)
            .field("device_id", &self.device_id)
            .field("poll_seconds", &self.poll_seconds)
            .field("flush_seconds", &self.flush_seconds)
            .field("has_device_cert", &self.device_cert.is_some())
            .field("has_enroll_token", &self.enroll_token.is_some())
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Clone)]
struct LiveSession {
    session_id: String,
    session_ticket: String,
    k_c2s: [u8; 32],
    k_s2c: [u8; 32],
    expires_ms: u64,
}

#[derive(Default)]
struct ChannelCacheInner {
    signer: Option<Arc<dyn ChannelSigner>>,
    cert: Option<channel::DeviceCert>,
    session: Option<LiveSession>,
}

#[derive(Default)]
pub struct ChannelSessionCache {
    inner: Mutex<ChannelCacheInner>,
}

impl ChannelSessionCache {
    pub fn set_signer(&self, signer: Arc<dyn ChannelSigner>) {
        lock(&self.inner).signer = Some(signer);
    }

    pub fn set_cert(&self, cert: channel::DeviceCert) {
        lock(&self.inner).cert = Some(cert);
    }

    pub fn invalidate_session(&self) {
        lock(&self.inner).session = None;
    }

    fn load_signer(&self, cfg: &Config) -> Result<Arc<dyn ChannelSigner>, String> {
        {
            let guard = lock(&self.inner);
            if let Some(s) = &guard.signer {
                return Ok(Arc::clone(s));
            }
        }
        let path = cfg.key_path.clone().unwrap_or_else(|| cfg.state_dir.join("device.pk8"));
        let signer: Arc<dyn ChannelSigner> = Arc::new(channel::Pkcs8Signer::open_or_create(&path)?);
        let mut guard = lock(&self.inner);
        if let Some(existing) = &guard.signer {
            return Ok(Arc::clone(existing));
        }
        guard.signer = Some(Arc::clone(&signer));
        Ok(signer)
    }

    fn current_cert(&self, cfg: &Config, signer: &dyn ChannelSigner) -> Option<channel::DeviceCert> {
        let now = now_ms();
        let dev_pub = signer.public_key_hex();
        {
            let guard = lock(&self.inner);
            if let Some(c) = &guard.cert
                && c.verify(&cfg.device_id, &dev_pub, &cfg.bundle_public_key, now).is_ok()
            {
                return Some(c.clone());
            }
        }
        if let Some(c) = &cfg.device_cert
            && c.verify(&cfg.device_id, &dev_pub, &cfg.bundle_public_key, now).is_ok()
        {
            lock(&self.inner).cert = Some(c.clone());
            return Some(c.clone());
        }
        let disk_path = cfg.state_dir.join("device_cert.json");
        if let Ok(text) = fs::read_to_string(&disk_path)
            && let Ok(c) = serde_json::from_str::<channel::DeviceCert>(&text)
            && c.verify(&cfg.device_id, &dev_pub, &cfg.bundle_public_key, now).is_ok()
        {
            lock(&self.inner).cert = Some(c.clone());
            return Some(c);
        }
        None
    }
}

fn default_poll() -> u64 {
    60
}
fn default_flush() -> u64 {
    30
}

fn allow_http_env() -> bool {
    std::env::var_os("TAME_ALLOW_INSECURE_HTTP").is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

impl Config {
    /// The link file; None when there is none, and the device is not linked.
    pub fn load(path: &Path) -> Result<Option<Self>, String> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let c: Config = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        c.check().map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Some(c))
    }

    pub fn check(&self) -> Result<(), String> {
        let key = unhex(&self.bundle_public_key).map_err(|_| "the signing key is not hex")?;
        if key.len() != 65 || key[0] != 4 {
            return Err("bundle_public_key must be a hex 65-byte uncompressed P-256 point".into());
        }
        let allow_explicit_http = (self.allow_insecure_http || allow_http_env()) && is_trusted_http(&self.control_center);
        if !self.control_center.starts_with("https://") && !is_loopback_http(&self.control_center) && !allow_explicit_http {
            return Err("control_center must use https:// (plain http only to loopback unless allow_insecure_http is set)".into());
        }
        if self.poll_seconds == 0 || self.flush_seconds == 0 {
            return Err("poll_seconds and flush_seconds must be >= 1".into());
        }
        // It travels in an HTTP header and identifies the device in the console.
        if self.device_id.is_empty() || self.device_id.len() > 128 || !self.device_id.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("device_id must be 1-128 printable ASCII characters without spaces".into());
        }
        Ok(())
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.control_center.trim_end_matches('/'))
    }
}

/// Parses an enrollment code (`<url>#<pub>` or `<url>#<pub>#<token>` or `agenttame://enroll?...`),
/// returning all parsed components.
pub fn parse_enrollment_code(code: &str) -> Result<channel::ParsedEnrollment, String> {
    channel::parse_enrollment(code)
}

/// An enrollment code from the AgentTame Hub's Settings page, `<address>#<signing key>[#<token>]`.
pub fn parse_code(code: &str) -> Result<(String, String), String> {
    let parsed = channel::parse_enrollment(code)?;
    Ok((parsed.url, parsed.hub_public_key))
}

/// A signing key in a form people can compare between the two apps: 16 bytes of its SHA-256, in groups of four.
pub fn fingerprint(key_hex: &str) -> String {
    let digest = unhex(key_hex).map(|k| sha256_hex(&k)).unwrap_or_default().to_ascii_uppercase();
    digest.as_bytes().chunks(4).take(8).map(String::from_utf8_lossy).collect::<Vec<_>>().join(" ")
}

/// Enrolls this workstation with a short-lived admin-issued token via `GET /v1/hello` + `POST /v1/enroll`.
/// Returns the Hub-signed [`channel::DeviceCert`] and persists it to `state_dir/device_cert.json` (`0600`).
pub fn enroll(cfg: &Config, token: &str) -> Result<channel::DeviceCert, String> {
    let http = http_agent_for(cfg, Duration::from_secs(10));
    enroll_with_http(cfg, &http, token)
}

pub(crate) fn enroll_with_http(cfg: &Config, http: &ureq::Agent, token: &str) -> Result<channel::DeviceCert, String> {
    let token = token.trim();
    if token.is_empty() {
        return Err("enrollment token must not be empty".into());
    }
    let signer = cfg.channel.load_signer(cfg)?;
    let device_pub = signer.public_key_hex();

    let mut hello_resp = http
        .get(&cfg.url("/v1/hello"))
        .call()
        .map_err(|e| format!("cannot reach {}: {e}", cfg.control_center))?;
    if !hello_resp.status().is_success() {
        return Err(format!("hello returned HTTP {}", hello_resp.status().as_u16()));
    }
    let hello: Value = serde_json::from_slice(&hello_resp.body_mut().with_config().limit(64 * 1024).read_to_vec().map_err(|e| e.to_string())?)
        .map_err(|e| format!("invalid /v1/hello response: {e}"))?;
    let hub_pub = hello["hub_pub_key"].as_str().unwrap_or_default();
    if !hub_pub.eq_ignore_ascii_case(&cfg.bundle_public_key) {
        return Err("Hub public key in /v1/hello does not match pinned bundle_public_key".into());
    }
    let challenge_id = hello["challenge_id"].as_str().ok_or("missing challenge_id in /v1/hello")?;
    let server_epk = hello["server_epk"].as_str().ok_or("missing server_epk in /v1/hello")?;
    let server_ts = hello["server_ts"].as_u64().ok_or("missing server_ts in /v1/hello")?;
    let hello_sig = hello["sig"].as_str().ok_or("missing sig in /v1/hello")?;
    channel::fresh_ts(server_ts, now_ms())?;
    channel::verify_es256(&channel::hello_msg(challenge_id, server_epk, server_ts), hello_sig, &cfg.bundle_public_key)
        .map_err(|_| "invalid /v1/hello Hub signature".to_string())?;

    let client_epk = channel::EphemeralKey::generate()?;
    let client_epk_hex = client_epk.public_hex.clone();
    let peer_ctx = channel::unhex(&device_pub)?;
    let keys = client_epk.derive_keys(&cfg.bundle_public_key, &peer_ctx, &client_epk_hex, server_epk, server_epk, challenge_id)?;

    let ts_ms = now_ms();
    let nonce = channel::random_hex(16)?;
    let hub_pub_sha256 = channel::sha256_hex(&channel::unhex(&cfg.bundle_public_key)?);
    let token_sha256 = channel::sha256_hex(token.as_bytes());
    let proof_msg = channel::enroll_proof_msg(&cfg.device_id, &device_pub, &hub_pub_sha256, &token_sha256, ts_ms, &nonce, challenge_id);
    let proof_sig = channel::hex(&signer.sign(&proof_msg)?);
    let secret_payload = json!({"token": token, "os": OS_TYPE, "device_id": cfg.device_id});
    let envelope = channel::seal_bytes(&keys.k_c2s, &channel::aad_enroll_req(challenge_id, &client_epk_hex), secret_payload.to_string().as_bytes())?;

    let req_body = json!({
        "device_id": cfg.device_id,
        "device_pub_key": device_pub,
        "os": OS_TYPE,
        "client_epk": client_epk_hex,
        "challenge_id": challenge_id,
        "ts_ms": ts_ms,
        "nonce": nonce,
        "proof_sig": proof_sig,
        "envelope": envelope,
    });
    let mut enroll_resp = http
        .post(&cfg.url("/v1/enroll"))
        .header("content-type", "application/json")
        .send(req_body.to_string())
        .map_err(|e| format!("enrollment failed: {e}"))?;
    let enroll_bytes = enroll_resp.body_mut().with_config().limit(64 * 1024).read_to_vec().map_err(|e| e.to_string())?;
    if !enroll_resp.status().is_success() {
        let msg = serde_json::from_slice::<Value>(&enroll_bytes).ok().and_then(|v| v["error"].as_str().map(str::to_string));
        return Err(msg.unwrap_or_else(|| format!("enrollment failed: HTTP {}", enroll_resp.status().as_u16())));
    }
    let enroll_json: Value = serde_json::from_slice(&enroll_bytes).map_err(|e| format!("invalid /v1/enroll response: {e}"))?;
    let resp_env: channel::SealedEnvelope =
        serde_json::from_value(enroll_json["envelope"].clone()).map_err(|_| "missing encrypted enrollment response".to_string())?;
    let pt = channel::open_bytes(&keys.k_s2c, &channel::aad_enroll_resp(challenge_id, &client_epk_hex), &resp_env)?;
    let pt_json: Value = serde_json::from_slice(&pt).map_err(|e| format!("corrupt decrypted enrollment response: {e}"))?;
    let cert: channel::DeviceCert = serde_json::from_value(pt_json["cert"].clone()).map_err(|e| format!("missing cert in /v1/enroll: {e}"))?;
    cert.verify(&cfg.device_id, &device_pub, &cfg.bundle_public_key, now_ms())?;

    fs::create_dir_all(&cfg.state_dir).map_err(|e| format!("{}: {e}", cfg.state_dir.display()))?;
    let cert_path = cfg.state_dir.join("device_cert.json");
    let cert_text = serde_json::to_string_pretty(&cert).map_err(|e| e.to_string())? + "\n";
    write_private_file(&cert_path, cert_text.as_bytes()).map_err(|e| format!("{}: {e}", cert_path.display()))?;
    cfg.channel.set_cert(cert.clone());
    cfg.channel.invalidate_session();
    Ok(cert)
}

fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if !path.exists() {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        if let Ok(mut f) = opts.open(path) {
            f.write_all(bytes)?;
            f.sync_all()?;
            return Ok(());
        }
    }
    write_atomic(path, bytes)
}

fn open_session(cfg: &Config, http: &ureq::Agent, signer: &dyn ChannelSigner) -> Result<LiveSession, String> {
    let client_epk = channel::EphemeralKey::generate()?;
    let client_epk_hex = client_epk.public_hex.clone();
    let ts_ms = now_ms();
    let nonce = channel::random_hex(16)?;
    let hub_pub_sha256 = channel::sha256_hex(&channel::unhex(&cfg.bundle_public_key)?);
    let req_msg = channel::session_req_msg(&cfg.device_id, &client_epk_hex, ts_ms, &nonce, &hub_pub_sha256);
    let sig = channel::hex(&signer.sign(&req_msg)?);
    let body = json!({
        "device_id": cfg.device_id,
        "client_epk": client_epk_hex,
        "ts_ms": ts_ms,
        "nonce": nonce,
        "sig": sig,
    });
    let mut resp = http
        .post(&cfg.url("/v1/session"))
        .header("content-type", "application/json")
        .send(body.to_string())
        .map_err(|e| format!("session handshake failed: {e}"))?;
    let resp_bytes = resp.body_mut().with_config().limit(64 * 1024).read_to_vec().map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        let msg = serde_json::from_slice::<Value>(&resp_bytes).ok().and_then(|v| v["error"].as_str().map(str::to_string));
        return Err(msg.unwrap_or_else(|| format!("session handshake returned HTTP {}", resp.status().as_u16())));
    }
    let j: Value = serde_json::from_slice(&resp_bytes).map_err(|e| format!("invalid /v1/session response: {e}"))?;
    let session_id = j["session_id"].as_str().ok_or("missing session_id")?.to_string();
    let server_epk = j["server_epk"].as_str().ok_or("missing server_epk")?;
    let server_ts = j["server_ts"].as_u64().ok_or("missing server_ts")?;
    let expires_ms = j["expires_ms"].as_u64().ok_or("missing expires_ms")?;
    let session_ticket = j["session_ticket"].as_str().ok_or("missing session_ticket")?.to_string();
    let resp_sig = j["sig"].as_str().ok_or("missing sig in /v1/session")?;

    channel::fresh_ts(server_ts, now_ms())?;
    let expected = channel::session_resp_msg(&session_id, &cfg.device_id, &client_epk_hex, server_epk, &nonce, server_ts, expires_ms);
    channel::verify_es256(&expected, resp_sig, &cfg.bundle_public_key)
        .map_err(|_| "invalid /v1/session Hub signature".to_string())?;

    let peer_ctx = channel::unhex(&signer.public_key_hex())?;
    let keys = client_epk.derive_keys(&cfg.bundle_public_key, &peer_ctx, &client_epk_hex, server_epk, server_epk, &session_id)?;
    let sess = LiveSession { session_id, session_ticket, k_c2s: keys.k_c2s, k_s2c: keys.k_s2c, expires_ms };
    cfg.channel.inner.lock().unwrap_or_else(|e| e.into_inner()).session = Some(sess.clone());
    Ok(sess)
}

pub(crate) struct VerifiedResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl VerifiedResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }
}

pub(crate) fn device_request(
    cfg: &Config,
    http: &ureq::Agent,
    method: &str,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
    plain_body: &[u8],
    seal_body: bool,
    max_resp: u64,
) -> Result<VerifiedResponse, String> {
    let signer = cfg.channel.load_signer(cfg)?;
    let mut cert = cfg.channel.current_cert(cfg, &*signer);
    if cert.is_none()
        && let Some(tok) = cfg.enroll_token.as_deref().map(str::trim).filter(|t| !t.is_empty())
    {
        cert = Some(enroll_with_http(cfg, http, tok)?);
    }

    let Some(_cert) = cert else {
        // Legacy un-enrolled request path
        let url = cfg.url(path_and_query);
        let mut resp = if method.eq_ignore_ascii_case("POST") {
            let mut b = http.post(&url);
            for (k, v) in extra_headers {
                b = b.header(*k, *v);
            }
            b.send(plain_body).map_err(|e| e.to_string())?
        } else {
            let mut b = http.get(&url);
            for (k, v) in extra_headers {
                b = b.header(*k, *v);
            }
            b.call().map_err(|e| e.to_string())?
        };
        let status = resp.status().as_u16();
        let headers = collect_headers(&resp);
        let body = resp.body_mut().with_config().limit(max_resp).read_to_vec().map_err(|e| e.to_string())?;
        return Ok(VerifiedResponse { status, headers, body });
    };

    let hub_pub_sha256 = channel::sha256_hex(&channel::unhex(&cfg.bundle_public_key)?);
    for attempt in 0..2 {
        let now = now_ms();
        let sess = {
            let existing = cfg.channel.inner.lock().unwrap_or_else(|e| e.into_inner()).session.clone();
            match existing {
                Some(s) if s.expires_ms > now + 30_000 => s,
                _ => open_session(cfg, http, &*signer)?,
            }
        };

        let req_ts = now_ms();
        let req_nonce = channel::random_hex(16)?;
        let mut inner_ct = String::new();
        let mut filtered_headers: Vec<(&str, &str)> = Vec::new();
        for (k, v) in extra_headers {
            if k.eq_ignore_ascii_case("content-type") {
                inner_ct = (*v).to_string();
                if seal_body && !plain_body.is_empty() {
                    continue;
                }
            }
            if !k.eq_ignore_ascii_case("x-tame-device") {
                filtered_headers.push((*k, *v));
            }
        }

        let sealing = seal_body && !plain_body.is_empty();
        let wire_body = if sealing {
            let aad = channel::aad_session_req(&sess.session_id, &cfg.device_id, method, path_and_query, req_ts, &req_nonce);
            let env = channel::seal_bytes(&sess.k_c2s, &aad, plain_body)?;
            serde_json::to_vec(&env).map_err(|e| e.to_string())?
        } else {
            plain_body.to_vec()
        };
        let wire_sha = channel::sha256_hex(&wire_body);
        let auth_msg = channel::request_auth_msg(
            method,
            path_and_query,
            &cfg.device_id,
            &sess.session_id,
            req_ts,
            &req_nonce,
            &wire_sha,
            &hub_pub_sha256,
        );
        let auth_sig = channel::hex(&signer.sign(&auth_msg)?);
        let url = cfg.url(path_and_query);
        let ts_str = req_ts.to_string();

        let mut resp = if method.eq_ignore_ascii_case("POST") {
            let mut b = http
                .post(&url)
                .header("x-tame-proto", channel::PROTO_VERSION)
                .header("x-tame-device", &cfg.device_id)
                .header("x-tame-ts", &ts_str)
                .header("x-tame-nonce", &req_nonce)
                .header("x-tame-session-id", &sess.session_id)
                .header("x-tame-session-ticket", &sess.session_ticket)
                .header("x-tame-body-sha256", &wire_sha)
                .header("x-tame-auth", &auth_sig)
                .header("x-tame-enc", channel::ENC_SCHEME);
            if sealing {
                b = b.header("content-type", channel::SEALED_CONTENT_TYPE);
                if !inner_ct.is_empty() {
                    b = b.header("x-tame-inner-content-type", &inner_ct);
                }
            }
            for (k, v) in filtered_headers {
                b = b.header(k, v);
            }
            b.send(&wire_body[..]).map_err(|e| e.to_string())?
        } else {
            let mut b = http
                .get(&url)
                .header("x-tame-proto", channel::PROTO_VERSION)
                .header("x-tame-device", &cfg.device_id)
                .header("x-tame-ts", &ts_str)
                .header("x-tame-nonce", &req_nonce)
                .header("x-tame-session-id", &sess.session_id)
                .header("x-tame-session-ticket", &sess.session_ticket)
                .header("x-tame-body-sha256", &wire_sha)
                .header("x-tame-auth", &auth_sig)
                .header("x-tame-enc", channel::ENC_SCHEME);
            for (k, v) in filtered_headers {
                b = b.header(k, v);
            }
            b.call().map_err(|e| e.to_string())?
        };

        let status = resp.status().as_u16();
        let headers = collect_headers(&resp);
        let resp_wire = resp.body_mut().with_config().limit(max_resp).read_to_vec().map_err(|e| e.to_string())?;
        if status == 401 && attempt == 0 {
            cfg.channel.invalidate_session();
            continue;
        }
        if matches!(status, 200 | 304 | 404) {
            let h = |name: &str| headers.get(name).map(String::as_str).unwrap_or_default();
            if h("x-tame-proto") != channel::PROTO_VERSION {
                return Err("Hub response missing Channel v2 signature protocol header".into());
            }
            if !channel::ct_eq(h("x-tame-nonce").as_bytes(), req_nonce.as_bytes()) {
                return Err("Hub response nonce mismatch (possible replay or MITM)".into());
            }
            let server_ts = h("x-tame-server-ts").parse::<u64>().map_err(|_| "invalid Hub x-tame-server-ts".to_string())?;
            channel::fresh_ts(server_ts, now_ms())?;
            let actual_wire_sha = channel::sha256_hex(&resp_wire);
            if !channel::ct_eq(actual_wire_sha.as_bytes(), h("x-tame-body-sha256").to_ascii_lowercase().as_bytes()) {
                return Err("Hub response body digest mismatch".into());
            }
            let sig_msg = channel::control_resp_msg(
                status,
                &cfg.device_id,
                &req_nonce,
                server_ts,
                h("etag"),
                h("x-tame-kill-switch"),
                h("x-tame-last-log-ms"),
                h("x-tame-need-inventory"),
                h("x-tame-collect"),
                &actual_wire_sha,
            );
            channel::verify_es256(&sig_msg, h("x-tame-control-sig"), &cfg.bundle_public_key)
                .map_err(|_| "Hub control response signature failed verification (possible MITM tampering)".to_string())?;

            let resp_sealed = !resp_wire.is_empty()
                && (h("content-type").to_ascii_lowercase().starts_with(channel::SEALED_CONTENT_TYPE)
                    || h("x-tame-enc").eq_ignore_ascii_case(channel::ENC_SCHEME));
            let plain_resp = if resp_sealed {
                let env: channel::SealedEnvelope =
                    serde_json::from_slice(&resp_wire).map_err(|_| "malformed sealed response envelope".to_string())?;
                let aad = channel::aad_session_resp(&sess.session_id, &cfg.device_id, method, path_and_query, status, server_ts, &req_nonce);
                channel::open_bytes(&sess.k_s2c, &aad, &env)?
            } else {
                resp_wire
            };
            return Ok(VerifiedResponse { status, headers, body: plain_resp });
        }
        return Ok(VerifiedResponse { status, headers, body: resp_wire });
    }
    Err("Channel v2 authentication failed after session refresh".into())
}

fn collect_headers(resp: &ureq::http::Response<ureq::Body>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in resp.headers() {
        if let Ok(s) = v.to_str() {
            map.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    map
}

pub(crate) fn fetch_verified(cfg: &Config, path_and_query: &str, timeout: Duration, limit: u64) -> Result<VerifiedResponse, String> {
    let http = http_agent_for(cfg, timeout);
    device_request(cfg, &http, "GET", path_and_query, &[], &[], false, limit)
}

/// Checks a link before it is saved: the AgentTame Hub answers, and the bundle it serves is signed by the pinned
/// key. Returns that bundle and its signed bytes (see [`keep_last_known_good`]); None when nothing is published there
/// yet (every later bundle is checked).
pub fn probe(cfg: &Config) -> Result<Option<(Bundle, Vec<u8>)>, String> {
    let http = http_agent_for(cfg, Duration::from_secs(5));
    let resp = device_request(cfg, &http, "GET", "/v1/bundle", &[("x-tame-device", &cfg.device_id)], &[], false, MAX_BUNDLE)?;
    match resp.status {
        200 => {}
        404 => return Ok(None),
        401 | 403 => {
            let msg = serde_json::from_slice::<Value>(&resp.body).ok().and_then(|v| v["error"].as_str().map(str::to_string));
            return Err(msg.unwrap_or_else(|| format!("{} refused device authentication (HTTP {})", cfg.control_center, resp.status)));
        }
        s => return Err(format!("{} answered HTTP {s}: is that an AgentTame Hub?", cfg.control_center)),
    }
    let sig = resp.header("x-tame-signature").unwrap_or_default().to_string();
    let bundle = verify_bundle(&resp.body, &sig, &cfg.bundle_public_key)
        .map_err(|_| format!("{} serves policy signed with a different key: copy its enrollment code again", cfg.control_center))?;
    Ok(Some((bundle, join_signed(&sig, &resp.body))))
}

/// Keeps a bundle [`probe`] verified as the link's last-known-good, so a device that has just linked enforces its
/// AgentTame Hub's policy even if it goes offline before its first poll. Not an expired one, nor one older than the
/// one kept there already (no rollback).
pub fn keep_last_known_good(cfg: &Config, bundle: &Bundle, signed: &[u8]) -> Result<(), String> {
    if bundle.expires_ms <= now_ms() || load_last_known_good(cfg).is_some_and(|a| a.revision >= bundle.revision) {
        return Ok(());
    }
    fs::create_dir_all(&cfg.state_dir)
        .and_then(|()| write_atomic(&cfg.state_dir.join(LKG), signed))
        .map_err(|e| format!("cannot keep the AgentTame Hub's policy in {}: {e}", cfg.state_dir.display()))
}

fn is_loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if !h.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => authority,
    };
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

fn is_trusted_http(url: &str) -> bool {
    if is_loopback_http(url) {
        return true;
    }
    let Some(rest) = url.strip_prefix("http://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if !h.is_empty() && !authority.starts_with('[') && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => authority,
    };
    let lower = host.to_ascii_lowercase();
    if let Some(prefix) = lower.strip_suffix(".local")
        && !prefix.is_empty()
        && prefix.split('.').all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return ip.is_private() || ip.is_loopback();
    }
    false
}

// ------------------------------------------------------------------ bundles

/// A policy bundle. The signature covers the exact serialized bytes, so no canonical JSON is needed.
/// ponytail: own JSON envelope instead of OPA's tar.gz + JWT layout; switch if third-party bundle servers are needed.
#[derive(Debug, Serialize, Deserialize)]
pub struct Bundle {
    /// Strictly increasing; the agent refuses anything not newer than what it runs (anti-rollback).
    pub revision: u64,
    pub created_ms: u64,
    pub expires_ms: u64,
    /// file name -> Rego source
    pub policies: BTreeMap<String, String>,
    #[serde(default)]
    pub data: Value,
}

impl Policy {
    /// The bundle's policy, as `device` runs it when given (see [`crate::for_device`]).
    pub fn from_bundle(b: &Bundle, device: Option<&str>) -> Result<Self, String> {
        let data = b.data.is_object().then(|| device.map_or_else(|| b.data.clone(), |d| crate::for_device(b.data.clone(), d)).to_string());
        Policy::from_sources(b.policies.clone(), data.as_deref())
    }
}

/// Verify the signature over the exact bytes, then parse. Callers still check revision and expiry.
pub fn verify_bundle(body: &[u8], sig_hex: &str, public_key_hex: &str) -> Result<Bundle, String> {
    let sig = unhex(sig_hex)?;
    signature::UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, unhex(public_key_hex)?)
        .verify(body, &sig)
        .map_err(|_| "bundle signature does not verify".to_string())?;
    serde_json::from_slice(body).map_err(|e| format!("bundle is not a valid bundle document: {e}"))
}

/// AgentTame Hub side. ponytail: PKCS#8 file key for development; production signs in KMS (same algorithm).
pub fn sign_bundle(pkcs8: &[u8], body: &[u8]) -> Result<String, String> {
    let rng = SystemRandom::new();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng).map_err(|e| e.to_string())?;
    Ok(hex(key.sign(&rng, body).map_err(|e| e.to_string())?.as_ref()))
}

pub fn generate_key() -> Result<Vec<u8>, String> {
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new()).map_err(|e| e.to_string())?;
    Ok(doc.as_ref().to_vec())
}

pub fn public_key_hex(pkcs8: &[u8]) -> Result<String, String> {
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &SystemRandom::new()).map_err(|e| e.to_string())?;
    Ok(hex(key.public_key().as_ref()))
}

/// On-disk form shared by the AgentTame Hub and the agent's last-known-good copy: `<hex signature>\n<body>`.
pub fn split_signed(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let i = bytes.iter().position(|&b| b == b'\n')?;
    Some((std::str::from_utf8(&bytes[..i]).ok()?, &bytes[i + 1..]))
}

pub fn join_signed(sig_hex: &str, body: &[u8]) -> Vec<u8> {
    [sig_hex.as_bytes(), b"\n", body].concat()
}

/// The policy the daemon is enforcing right now; its data document (`policy.data`) holds the agent catalog.
pub struct Active {
    pub policy: Policy,
    pub revision: u64,
    pub etag: String,
    /// None for the local bootstrap policy.
    pub expires_ms: Option<u64>,
}

/// What the link last did, for `tame status` and the workstation UI.
#[derive(Debug, Default, Clone, Serialize)]
pub struct LinkStatus {
    pub last_poll_ms: u64,
    pub last_poll: String,
    pub last_upload_ms: u64,
    pub last_upload: String,
    /// The last time skills pushed by the AgentTame Hub were installed or removed here (see `crate::skills`).
    pub last_skills_ms: u64,
    pub last_skills: String,
    /// Set by the AgentTame Hub's `x-tame-kill-switch` bundle header so device isolation works even across restarts.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub remote_kill_switch: bool,
}

/// Verify signature, freshness, and anti-rollback, compile, then swap. Returns the new revision. `closed` is the
/// link's off switch: checked under the same lock that switching links takes, so a link closed meanwhile never
/// installs its bundle.
pub fn activate(active: &Mutex<Active>, body: &[u8], sig_hex: &str, key_hex: &str, device: &str, now: u64, closed: &AtomicBool) -> Result<u64, String> {
    let b = verify_bundle(body, sig_hex, key_hex)?;
    if b.expires_ms <= now {
        return Err(format!("bundle revision {} has expired", b.revision));
    }
    let current = lock(active).revision;
    if b.revision <= current {
        return Err(format!("bundle revision {} is not newer than active revision {current}", b.revision));
    }
    let policy = Policy::from_bundle(&b, Some(device))?; // compile outside the lock; decisions keep flowing meanwhile
    let mut a = lock(active);
    if closed.load(Ordering::SeqCst) {
        return Err("the link was closed".into());
    }
    *a = Active { policy, revision: b.revision, etag: sha256_hex(body), expires_ms: Some(b.expires_ms) };
    Ok(b.revision)
}

/// The last bundle this device accepted, re-verified. An expired one is still used until a fresh one arrives:
/// stale policy beats no policy.
pub fn load_last_known_good(cfg: &Config) -> Option<Active> {
    let bytes = fs::read(cfg.state_dir.join(LKG)).ok()?;
    let (sig, body) = split_signed(&bytes)?;
    let b = verify_bundle(body, sig, &cfg.bundle_public_key).inspect_err(|e| eprintln!("tamed: ignoring last-known-good bundle: {e}")).ok()?;
    if b.expires_ms <= now_ms() {
        eprintln!("tamed: last-known-good revision {} has expired; enforcing it until a fresh bundle arrives", b.revision);
    }
    let policy = Policy::from_bundle(&b, Some(&cfg.device_id)).ok()?;
    Some(Active { policy, revision: b.revision, etag: sha256_hex(body), expires_ms: Some(b.expires_ms) })
}

pub type SyncFn = Arc<dyn Fn(Option<u64>, bool) + Send + Sync>;
/// Packs the skill folder an AgentTame Hub asked for (`x-tame-collect`) as a `skills::Package`, or says why it will not.
pub type CollectFn = Arc<dyn Fn(&str) -> Result<Vec<u8>, String> + Send + Sync>;

/// `x-tame-collect: <id> <folder as hex>`: the AgentTame Hub asks for one skill folder's files (see `collect`).
pub fn parse_collect(header: &str) -> Option<(String, String)> {
    let (id, hex_path) = header.trim().split_once(' ')?;
    let path = String::from_utf8(unhex(hex_path).ok()?).ok()?;
    (id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && !path.is_empty()).then(|| (id.to_string(), path))
}

/// Packs and sends one requested skill on a thread of its own, so megabytes never hold up the polls (which also carry
/// the kill switch). One at a time: the AgentTame Hub keeps asking until it has an answer, the files or why not.
fn collect(cfg: &Config, pack: &CollectFn, id: String, path: String) {
    static BUSY: AtomicBool = AtomicBool::new(false);
    if BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    let (cfg, pack) = (cfg.clone(), Arc::clone(pack));
    thread::spawn(move || {
        let (body, done) = match pack(&path) {
            Ok(package) => (package, format!("sent {path} to the AgentTame Hub, as it asked")),
            Err(e) => (json!({"error": e}).to_string().into_bytes(), format!("told the AgentTame Hub why {path} was not sent: {e}")),
        };
        let path_q = format!("/v1/skills/collected/{id}");
        let sent = device_request(
            &cfg,
            &http_agent_for(&cfg, Duration::from_secs(120)),
            "POST",
            &path_q,
            &[("content-type", "application/json"), ("x-tame-device", &cfg.device_id)],
            &body,
            true,
            64 * 1024,
        );
        match sent {
            Ok(r) if (200..300).contains(&r.status) => eprintln!("tamed: {done}"),
            Ok(r) => eprintln!("tamed: the AgentTame Hub refused {path}: HTTP {}", r.status),
            Err(e) => eprintln!("tamed: {path} not sent, the AgentTame Hub will ask again: {e}"),
        }
        BUSY.store(false, Ordering::SeqCst);
    });
}

#[derive(Clone)]
pub struct LinkHandle {
    poll_now: SyncSender<()>,
    flush_now: SyncSender<()>,
}

impl LinkHandle {
    pub fn trigger(&self) {
        let _ = self.poll_now.try_send(());
        let _ = self.flush_now.try_send(());
    }

    pub fn flush(&self) {
        let _ = self.flush_now.try_send(());
    }
}

/// One poll. `rejected` remembers a bad bundle's ETag and error so it is not downloaded again on every poll.
pub(crate) fn poll_bundle(cfg: &Config, http: &ureq::Agent, active: &Mutex<Active>, rejected: &mut Option<(String, String)>, closed: &AtomicBool,
               on_sync: Option<&SyncFn>, on_collect: Option<&CollectFn>, status_lock: Option<&Mutex<LinkStatus>>) -> Result<Option<u64>, String> {
    let (etag, running) = {
        let a = lock(active);
        (a.etag.clone(), a.revision)
    };
    let mut known = vec![format!("\"{etag}\"")];
    known.extend(rejected.iter().map(|(e, _)| format!("\"{e}\"")));
    let inm = known.join(", ");
    let rev_str = running.to_string();
    // The device and revision headers double as a check-in, so the console can show rollout progress.
    let resp = device_request(
        cfg,
        http,
        "GET",
        "/v1/bundle",
        &[("if-none-match", &inm), ("x-tame-device", &cfg.device_id), ("x-tame-revision", &rev_str)],
        &[],
        false,
        MAX_BUNDLE,
    )?;
    if matches!(resp.status, 200 | 304 | 404) {
        if let Some(ks) = resp.header("x-tame-kill-switch") {
            let active_ks = ks == "1" || ks.eq_ignore_ascii_case("true");
            if let Some(sl) = status_lock {
                lock(sl).remote_kill_switch = active_ks;
            }
            let rks = cfg.state_dir.join("REMOTE_KILL_SWITCH");
            if active_ks {
                let _ = fs::create_dir_all(&cfg.state_dir);
                let _ = write_atomic(&rks, b"AgentTame Hub remote kill switch active\n");
            } else {
                let _ = fs::remove_file(&rks);
            }
        }
        let last_log_ms = resp.header("x-tame-last-log-ms").and_then(|s| s.parse::<u64>().ok());
        let need_inventory = resp.header("x-tame-need-inventory") == Some("1");
        if let Some(cb) = on_sync
            && (last_log_ms.is_some() || need_inventory)
        {
            cb(last_log_ms, need_inventory);
        }
        if let (Some(pack), Some((id, path))) = (on_collect, resp.header("x-tame-collect").and_then(parse_collect)) {
            collect(cfg, pack, id, path);
        }
    }
    match resp.status {
        304 => {
            if let Some((rej_etag, rej_err)) = rejected.as_ref()
                && (etag.is_empty() || resp.header("etag").is_some_and(|h| h.contains(rej_etag)))
            {
                return Err(rej_err.clone());
            }
            return Ok(None);
        }
        200 => {}
        s => return Err(format!("bundle fetch returned HTTP {s}")),
    }
    let sig = resp.header("x-tame-signature").unwrap_or_default().to_string();
    let body = resp.body;
    let bundle_sha = sha256_hex(&body);
    let revision = match activate(active, &body, &sig, &cfg.bundle_public_key, &cfg.device_id, now_ms(), closed) {
        Ok(rev) => {
            *rejected = None;
            rev
        }
        Err(e) => {
            *rejected = Some((bundle_sha, e.clone()));
            return Err(e);
        }
    };
    write_atomic(&cfg.state_dir.join(LKG), &join_signed(&sig, &body)).map_err(|e| e.to_string())?;
    Ok(Some(revision))
}

// ------------------------------------------------------------------ evidence outbox

/// Complete JSON lines after byte `offset`, up to `max`, and the offset just past them. A line still being
/// appended (no trailing newline yet) is left for the next read.
pub fn read_jsonl(path: &Path, offset: u64, max: usize) -> (Vec<Value>, u64) {
    let (mut records, mut end) = (Vec::new(), offset);
    if let Ok(mut f) = File::open(path)
        && f.seek(SeekFrom::Start(offset)).is_ok()
    {
        let mut reader = BufReader::new(f);
        let mut line = String::new();
        while records.len() < max {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(n) if n > 0 && line.ends_with('\n') => {
                    end += n as u64;
                    records.extend(serde_json::from_str::<Value>(&line).ok());
                }
                _ => break,
            }
        }
    }
    (records, end)
}

/// Append-only JSONL outbox with a persisted read offset: at-least-once delivery that survives restarts.
/// ponytail: one file + offset; SQLite when pending evidence needs priorities or queries.
pub struct Outbox {
    path: PathBuf,
    state: Mutex<OutboxState>,
}

struct OutboxState {
    file: File,
    offset: u64,
    pending: u64,
    dropped: u64,
}

impl Outbox {
    pub fn open(dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?; // evidence is sensitive
        }
        // ponytail: Windows inherits the ProgramData ACL; restrict it to SYSTEM before pilots.
        let path = dir.join("outbox.jsonl");
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let offset = fs::read_to_string(dir.join("outbox.offset")).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        let pending = read_jsonl(&path, offset, usize::MAX).0.len() as u64;
        Ok(Outbox { path, state: Mutex::new(OutboxState { file, offset, pending, dropped: 0 }) })
    }

    pub fn push(&self, record: &Value) {
        let mut s = lock(&self.state);
        if s.file.metadata().map_or(0, |m| m.len()) >= OUTBOX_CAP {
            s.dropped += 1; // full after a long time offline: count the gap and report it upstream
            return;
        }
        if writeln!(s.file, "{record}").is_ok() {
            s.pending += 1;
        }
    }

    /// Records waiting for upload.
    pub fn pending_count(&self) -> u64 {
        lock(&self.state).pending
    }

    /// Up to `max` complete records after the committed offset, the offset just past them, and the drop count.
    /// Reads without holding the lock, so hook decisions never wait on an upload.
    pub fn pending(&self, max: usize) -> (Vec<Value>, u64, u64) {
        let (offset, dropped) = {
            let s = lock(&self.state);
            (s.offset, s.dropped)
        };
        let (records, end) = read_jsonl(&self.path, offset, max);
        (records, end, dropped)
    }

    /// Mark `delivered` records (everything before `end`) as sent; truncate once the file is fully drained.
    pub fn commit(&self, end: u64, delivered: u64, dropped_reported: u64) {
        let mut s = lock(&self.state);
        s.dropped -= dropped_reported.min(s.dropped);
        s.pending -= delivered.min(s.pending);
        s.offset = end;
        if end >= s.file.metadata().map_or(0, |m| m.len()) {
            // Truncate through a fresh handle: Windows append-only handles may not resize the file. If truncation
            // fails, keep the advanced offset rather than resend what was already delivered.
            let fresh = File::create(&self.path).and_then(|_| OpenOptions::new().append(true).open(&self.path));
            if let Ok(f) = fresh {
                (s.file, s.offset) = (f, 0);
            }
        }
        let _ = write_atomic(&self.path.with_extension("offset"), s.offset.to_string().as_bytes());
    }
}

// ------------------------------------------------------------------ OTLP/HTTP JSON

const OS_TYPE: &str = if cfg!(target_os = "macos") { "darwin" } else if cfg!(windows) { "windows" } else { "linux" };

fn any_value(v: Value) -> Value {
    match v {
        Value::String(s) => json!({"stringValue": s}),
        Value::Bool(b) => json!({"boolValue": b}),
        Value::Number(n) if n.is_f64() => json!({"doubleValue": n}),
        Value::Number(n) => json!({"intValue": n.to_string()}), // int64 is a JSON string in OTLP
        Value::Array(a) => json!({"arrayValue": {"values": a.into_iter().map(any_value).collect::<Vec<_>>()}}),
        other => json!({"stringValue": other.to_string()}),
    }
}

fn kv(key: &str, v: Value) -> Value {
    json!({"key": key, "value": any_value(v)})
}

/// Evidence records -> one OTLP ExportLogsServiceRequest (JSON encoding).
pub fn otlp_logs(device_id: &str, records: &[Value]) -> Value {
    let logs: Vec<Value> = records
        .iter()
        .map(|r| {
            let at = |p: &str| r.pointer(p).cloned().unwrap_or(Value::Null);
            let effect = r.pointer("/decision/effect").and_then(Value::as_str).unwrap_or_default();
            let event = r.get("event").and_then(Value::as_str).unwrap_or("tame.toolcall.decision");
            let attributes: Vec<Value> = [
                ("event.name", json!(event)),
                ("session.id", at("/call/session")),
                ("user.id", at("/call/uid")),
                ("process.pid", at("/call/pid")),
                ("process.parent_pid", at("/call/ppid")),
                ("gen_ai.agent.name", at("/call/agent")),
                ("gen_ai.tool.name", at("/call/tool/name")),
                ("tame.tool.kind", at("/call/tool/kind")),
                ("tame.decision.effect", json!(effect)),
                ("tame.decision.rules", at("/decision/rules")),
                ("tame.policy.revision", at("/revision")),
                ("tame.mode", at("/mode")),
                ("tame.outbox.dropped", at("/dropped")),
            ]
            .into_iter()
            .filter(|(_, v)| !v.is_null() && v != "")
            .map(|(k, v)| kv(k, v))
            .collect();
            let ts_ms = r.get("ts_ms").and_then(Value::as_u64).unwrap_or_default();
            json!({
                "timeUnixNano": (u128::from(ts_ms) * 1_000_000).to_string(),
                "severityNumber": if effect == "deny" { 13 } else { 9 },
                "severityText": if effect == "deny" { "WARN" } else { "INFO" },
                "body": {"stringValue": r.to_string()},
                "attributes": attributes,
            })
        })
        .collect();
    json!({"resourceLogs": [{
        "resource": {"attributes": [
            kv("service.name", json!("tamed")),
            kv("service.version", json!(env!("CARGO_PKG_VERSION"))),
            kv("device.id", json!(device_id)),
            kv("os.type", json!(OS_TYPE)),
        ]},
        "scopeLogs": [{"scope": {"name": "tame"}, "logRecords": logs}],
    }]})
}

pub(crate) fn flush_outbox(cfg: &Config, http: &ureq::Agent, outbox: &Outbox) -> Result<usize, String> {
    let mut total = 0usize;
    for _ in 0..64 {
        let (mut records, end, dropped) = outbox.pending(BATCH);
        let delivered = records.len() as u64;
        if dropped > 0 {
            records.push(json!({"ts_ms": now_ms(), "event": "tame.outbox.overflow", "dropped": dropped}));
        }
        if records.is_empty() {
            break;
        }
        let payload = otlp_logs(&cfg.device_id, &records).to_string();
        let resp = device_request(
            cfg,
            http,
            "POST",
            "/v1/logs",
            &[("content-type", "application/json")],
            payload.as_bytes(),
            true,
            1024 * 1024,
        )?;
        if !(200..300).contains(&resp.status) {
            return Err(format!("OTLP export returned HTTP {}", resp.status));
        }
        total += records.len();
        outbox.commit(end, delivered, dropped);
    }
    Ok(total)
}

// ------------------------------------------------------------------ background loops

pub(crate) fn http_agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .tls_config(ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build())
        .build()
        .into()
}

pub(crate) fn http_agent_for(_cfg: &Config, timeout: Duration) -> ureq::Agent {
    http_agent(timeout)
}

/// Start the bundle poller and the evidence uplink; both stop for good once `closed` is set.
/// ponytail: polling with ETag; the gRPC push stream replaces it when response commands need sub-minute latency.
pub fn spawn(cfg: Arc<Config>, active: Arc<Mutex<Active>>, outbox: Arc<Outbox>, status: Arc<Mutex<LinkStatus>>, closed: Arc<AtomicBool>) {
    let _ = spawn_with_sync(cfg, active, outbox, status, closed, None, None);
}

pub fn spawn_with_sync(cfg: Arc<Config>, active: Arc<Mutex<Active>>, outbox: Arc<Outbox>, status: Arc<Mutex<LinkStatus>>,
                       closed: Arc<AtomicBool>, on_sync: Option<SyncFn>, on_collect: Option<CollectFn>) -> LinkHandle {
    let http = http_agent_for(&cfg, Duration::from_secs(15));
    let (poll_tx, poll_rx) = mpsc::sync_channel::<()>(1);
    let (flush_tx, flush_rx) = mpsc::sync_channel::<()>(1);
    let handle = LinkHandle { poll_now: poll_tx, flush_now: flush_tx.clone() };
    let (poll_cfg, poll_http, poll_outbox, poll_status, poll_closed) =
        (Arc::clone(&cfg), http.clone(), Arc::clone(&outbox), Arc::clone(&status), Arc::clone(&closed));
    let flush_tx_for_poll = flush_tx;
    thread::spawn(move || {
        let mut rejected = None;
        while !poll_closed.load(Ordering::SeqCst) {
            let outcome = match poll_bundle(&poll_cfg, &poll_http, &active, &mut rejected, &poll_closed, on_sync.as_ref(), on_collect.as_ref(), Some(&poll_status)) {
                Ok(Some(rev)) => {
                    eprintln!("tamed: activated policy bundle revision {rev}");
                    format!("activated revision {rev}")
                }
                Ok(None) => "up to date".to_string(),
                Err(e) => {
                    eprintln!("tamed: policy bundle not applied: {e}");
                    format!("error: {e}")
                }
            };
            if poll_outbox.pending_count() > 0 {
                let _ = flush_tx_for_poll.try_send(());
            }
            let mut s = lock(&poll_status);
            (s.last_poll_ms, s.last_poll) = (now_ms(), outcome);
            drop(s);
            if poll_rx.recv_timeout(jittered(poll_cfg.poll_seconds)) == Err(RecvTimeoutError::Disconnected) {
                break;
            }
        }
    });
    thread::spawn(move || {
        while !closed.load(Ordering::SeqCst) {
            match flush_outbox(&cfg, &http, &outbox) {
                Ok(0) => {}
                Ok(n) => {
                    let mut s = lock(&status);
                    (s.last_upload_ms, s.last_upload) = (now_ms(), format!("sent {n} records"));
                }
                Err(e) => {
                    eprintln!("tamed: evidence upload failed, kept for retry: {e}");
                    let mut s = lock(&status);
                    (s.last_upload_ms, s.last_upload) = (now_ms(), format!("error: {e}"));
                }
            };
            if closed.load(Ordering::SeqCst) {
                break;
            }
            if flush_rx.recv_timeout(Duration::from_secs(cfg.flush_seconds)) == Err(RecvTimeoutError::Disconnected) {
                break;
            }
        }
    });
    handle
}

/// Up to +10% so a fleet that rebooted together does not poll in lockstep.
fn jittered(secs: u64) -> Duration {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::from(d.subsec_nanos()));
    Duration::from_millis(secs * 1000 + nanos % (secs * 100 + 1))
}

// ------------------------------------------------------------------ helpers

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Strict hex decoding; the input can come off the network.
pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return Err("invalid hex".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "invalid hex".to_string())).collect()
}

/// Write via a synced temp file and rename, so readers never see a half-written file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    if let Ok(m) = fs::metadata(path) {
        f.set_permissions(m.permissions())?; // a replaced file keeps its mode (0600 config stays 0600)
    }
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(tmp, path)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALLOW_ALL: &str = "package tame.toolcall\nimport rego.v1\ndefault decision := {\"effect\": \"allow\", \"rules\": []}\n";

    fn bundle(revision: u64, expires_ms: u64) -> Vec<u8> {
        let policies = BTreeMap::from([("p.rego".to_string(), ALLOW_ALL.to_string())]);
        serde_json::to_vec(&Bundle { revision, created_ms: 0, expires_ms, policies, data: json!({}) }).unwrap()
    }

    #[test]
    fn activation_rejects_tampered_foreign_expired_and_replayed_bundles() {
        let key = generate_key().unwrap();
        let public = public_key_hex(&key).unwrap();
        let now = now_ms();
        let policy = Policy::from_sources([("p.rego".to_string(), ALLOW_ALL.to_string())], None).unwrap();
        let active = Mutex::new(Active { policy, revision: 1, etag: String::new(), expires_ms: None });
        let open = AtomicBool::new(false);

        let b2 = bundle(2, now + 3_600_000);
        let s2 = sign_bundle(&key, &b2).unwrap();
        let mut tampered = b2.clone();
        *tampered.last_mut().unwrap() = b' ';
        assert!(activate(&active, &tampered, &s2, &public, "dev", now, &open).unwrap_err().contains("signature"));
        let foreign = public_key_hex(&generate_key().unwrap()).unwrap();
        assert!(activate(&active, &b2, &s2, &foreign, "dev", now, &open).unwrap_err().contains("signature"));
        let expired = bundle(3, now - 1);
        assert!(activate(&active, &expired, &sign_bundle(&key, &expired).unwrap(), &public, "dev", now, &open).unwrap_err().contains("expired"));
        // A link switched off while its bundle compiled leaves the policy alone.
        assert!(activate(&active, &b2, &s2, &public, "dev", now, &AtomicBool::new(true)).unwrap_err().contains("closed"));
        assert_eq!(lock(&active).revision, 1);

        assert_eq!(activate(&active, &b2, &s2, &public, "dev", now, &open), Ok(2));
        let replay = bundle(1, now + 3_600_000);
        assert!(activate(&active, &replay, &sign_bundle(&key, &replay).unwrap(), &public, "dev", now, &open).unwrap_err().contains("not newer"));
        assert_eq!(lock(&active).revision, 2);
    }

    #[test]
    fn collect_requests_name_an_id_and_a_folder() {
        let path = "/Users/a/.claude/skills/my skill é";
        assert_eq!(parse_collect(&format!("0123456789abcdef {}", hex(path.as_bytes()))), Some(("0123456789abcdef".into(), path.into())));
        for bad in ["0123456789abcdef", "0123456789ABCDEF 2f61", "0123456789abcde 2f61", "0123456789abcdef zz", "0123456789abcdef "] {
            assert_eq!(parse_collect(bad), None, "{bad}");
        }
    }

    #[test]
    fn enrollment_codes_and_fingerprints() {
        let key = public_key_hex(&generate_key().unwrap()).unwrap();
        assert_eq!(parse_code(&format!(" http://127.0.0.1:8480/#{} ", key.to_uppercase())), Ok(("http://127.0.0.1:8480".into(), key.clone())));
        assert_eq!(
            parse_enrollment_code(&format!("http://127.0.0.1:8480/#{key}#tok-123")).unwrap().token.as_deref(),
            Some("tok-123")
        );
        assert!(parse_code("http://127.0.0.1:8480").is_err());
        let fp = fingerprint(&key);
        assert_eq!((fp.len(), fp.split(' ').count()), (39, 8));
        assert_eq!(fp, fingerprint(&key)); // stable: both apps show the same one
    }

    #[test]
    fn outbox_delivers_once_and_maps_to_otlp() {
        let dir = std::env::temp_dir().join(format!("tame-outbox-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let outbox = Outbox::open(&dir).unwrap();
        outbox.push(&json!({"ts_ms": 2, "revision": 7, "mode": "enforce",
            "call": {"agent": "claude-code", "session": "s1", "uid": 501, "tool": {"name": "Bash", "kind": "shell"}},
            "decision": {"effect": "deny", "rules": ["WS-CRED-01"]}}));
        outbox.push(&json!({"ts_ms": 3, "decision": {"effect": "allow", "rules": []}}));

        let (records, end, dropped) = outbox.pending(1);
        assert_eq!((records.len(), dropped), (1, 0));
        let otlp = otlp_logs("dev-1", &records);
        let log = &otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
        assert_eq!((log["severityText"].as_str(), log["timeUnixNano"].as_str()), (Some("WARN"), Some("2000000")));
        assert!(log["attributes"].as_array().unwrap().contains(&json!({"key": "tame.policy.revision", "value": {"intValue": "7"}})));
        assert_eq!(otlp["resourceLogs"][0]["resource"]["attributes"][2], json!({"key": "device.id", "value": {"stringValue": "dev-1"}}));

        assert_eq!(outbox.pending_count(), 2);
        outbox.commit(end, 1, 0); // first record delivered; a restart resumes at the second
        let reopened = Outbox::open(&dir).unwrap();
        assert_eq!(reopened.pending_count(), 1);
        let (rest, end, _) = reopened.pending(10);
        assert_eq!(rest.len(), 1);
        reopened.commit(end, 1, 0);
        assert!(reopened.pending(10).0.is_empty());
        assert_eq!(reopened.pending_count(), 0);
        assert_eq!(fs::metadata(dir.join("outbox.jsonl")).unwrap().len(), 0); // drained file is truncated
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn plain_http_only_to_loopback() {
        assert!(is_loopback_http("http://127.0.0.1:8480"));
        assert!(is_loopback_http("http://localhost/x"));
        assert!(is_loopback_http("http://[::1]:9"));
        assert!(!is_loopback_http("http://localhost.evil.example"));
        assert!(!is_loopback_http("http://user@evil.example"));
        assert!(!is_loopback_http("https://127.0.0.1"));
        assert!(is_trusted_http("http://workstation.local:8480"));
        assert!(is_trusted_http("http://192.168.1.10:8480"));
        assert!(!is_trusted_http("http://localhost.evil.example"));
        assert!(!is_trusted_http("http://user@workstation.local:8480"));

        let key = public_key_hex(&generate_key().unwrap()).unwrap();
        let lan_cfg = Config {
            control_center: "http://192.168.1.10:8480".into(),
            bundle_public_key: key.clone(),
            state_dir: PathBuf::from("/tmp/tame-test"),
            device_id: "dev-1".into(),
            poll_seconds: 60,
            flush_seconds: 30,
            device_cert: None,
            enroll_token: None,
            allow_insecure_http: false,
            ca_pem: None,
            key_path: None,
            channel: Arc::default(),
        };
        assert!(lan_cfg.check().is_err());
        let mut opted = lan_cfg;
        opted.allow_insecure_http = true;
        assert!(opted.check().is_ok());
    }
}
