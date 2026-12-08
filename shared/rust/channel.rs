//! AgentTame Channel v2 cryptographic protocol primitives shared by Desk (`tamed` / `tamehub`)
//! and Go (`tamego-core`).
//!
//! Security properties:
//! - Strict key separation: Hub's `signing.pk8` and each device's identity key are used solely for
//!   ECDSA P-256 signatures; all encryption keys derive from single-use ephemeral P-256 ECDH +
//!   HKDF-SHA256 + AES-256-GCM (`aes256gcm-v2`).
//! - Mutual authentication, anti-replay (`x-tame-ts`, `x-tame-nonce`), request body integrity
//!   (`x-tame-body-sha256`), signed control headers (`x-tame-control-sig` echoing client nonce),
//!   and short-lived single/bounded-use admin-issued enrollment tokens.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey};
use ring::digest;
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{self, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use serde::{Deserialize, Serialize};

pub const PROTO_VERSION: &str = "2";
pub const ENC_SCHEME: &str = "aes256gcm-v2";
pub const SEALED_CONTENT_TYPE: &str = "application/vnd.agenttame.sealed+json";

pub const SKEW_MS: u64 = 60_000;
pub const REPLAY_TTL_MS: u64 = 120_000;
pub const REPLAY_MAX_ENTRIES: usize = 100_000;
pub const SESSION_TTL_MS: u64 = 3_600_000;
pub const CERT_TTL_MS: u64 = 365 * 86_400_000;
pub const DEFAULT_TOKEN_TTL_SECS: u64 = 900;

// ------------------------------------------------------------------ trait & software signer

/// Device-side ES256 identity signer: `Pkcs8Signer` (`receipt.pk8`) on Desk/CLI, or
/// Secure Enclave / Android Keystore on mobile.
pub trait ChannelSigner: Send + Sync {
    /// Uncompressed SEC1 P-256 public key (65 bytes, starting with `0x04`), lowercase hex.
    fn public_key_hex(&self) -> String;
    /// ECDSA P-256 / SHA-256 ASN.1 DER signature over `message`.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String>;
}

/// P-256 identity key stored in a PKCS#8 file (mode 0600 on Unix).
#[derive(Clone)]
pub struct Pkcs8Signer {
    pkcs8: Vec<u8>,
    public_hex: String,
}

impl Pkcs8Signer {
    pub fn from_pkcs8(pkcs8: Vec<u8>) -> Result<Self, String> {
        let public_hex = public_key_hex(&pkcs8)?;
        Ok(Self { pkcs8, public_hex })
    }

    pub fn open_or_create(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let pkcs8 = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let bytes = generate_p256_pkcs8()?;
                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
                match opts.open(path) {
                    Ok(mut f) => {
                        f.write_all(&bytes).and_then(|()| f.sync_all()).map_err(|w| format!("{}: {w}", path.display()))?;
                        bytes
                    }
                    Err(e2) if e2.kind() == std::io::ErrorKind::AlreadyExists => {
                        fs::read(path).map_err(|r| format!("{}: {r}", path.display()))?
                    }
                    Err(e2) => return Err(format!("{}: {e2}", path.display())),
                }
            }
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Self::from_pkcs8(pkcs8)
    }

    pub fn pkcs8_bytes(&self) -> &[u8] {
        &self.pkcs8
    }
}

impl ChannelSigner for Pkcs8Signer {
    fn public_key_hex(&self) -> String {
        self.public_hex.clone()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        sign_es256_raw(&self.pkcs8, message)
    }
}

// ------------------------------------------------------------------ low-level helpers

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

pub fn random_bytes(len: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; len];
    SystemRandom::new().fill(&mut out).map_err(|_| "no system randomness".to_string())?;
    Ok(out)
}

pub fn random_hex(len_bytes: usize) -> Result<String, String> {
    Ok(hex(&random_bytes(len_bytes)?))
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&sha256(bytes))
}

pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return Err("invalid hex".into());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex".into()),
    }
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let da = sha256(a);
    let db = sha256(b);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= da[i] ^ db[i];
    }
    diff == 0
}

pub fn b64_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 0x3f) as usize] as char);
        out.push(TBL[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TBL[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TBL[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err("invalid base64 length".into());
    }
    let val = |c: u8| -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok(u32::from(c - b'A')),
            b'a'..=b'z' => Ok(u32::from(c - b'a' + 26)),
            b'0'..=b'9' => Ok(u32::from(c - b'0' + 52)),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 character".into()),
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let last = (idx + 1) * 4 == bytes.len();
        let pad = if chunk[3] == b'=' {
            if !last {
                return Err("unexpected base64 padding".into());
            }
            if chunk[2] == b'=' { 2 } else { 1 }
        } else {
            if chunk[2] == b'=' {
                return Err("unexpected base64 padding".into());
            }
            0
        };
        if chunk[0] == b'=' || chunk[1] == b'=' {
            return Err("invalid base64 padding".into());
        }
        let v0 = val(chunk[0])?;
        let v1 = val(chunk[1])?;
        let v2 = if pad == 2 { 0 } else { val(chunk[2])? };
        let v3 = if pad >= 1 { 0 } else { val(chunk[3])? };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad == 0 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

pub fn valid_device_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_graphic())
}

pub fn valid_pub_key_hex(k: &str) -> bool {
    unhex(k).is_ok_and(|b| b.len() == 65 && b[0] == 4)
}

pub fn generate_p256_pkcs8() -> Result<Vec<u8>, String> {
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new()).map_err(|e| e.to_string())?;
    Ok(doc.as_ref().to_vec())
}

pub fn public_key_hex(pkcs8: &[u8]) -> Result<String, String> {
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &SystemRandom::new()).map_err(|e| e.to_string())?;
    Ok(hex(key.public_key().as_ref()))
}

pub fn sign_es256_raw(pkcs8: &[u8], body: &[u8]) -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng).map_err(|e| e.to_string())?;
    Ok(key.sign(&rng, body).map_err(|e| e.to_string())?.as_ref().to_vec())
}

pub fn sign_es256_hex(pkcs8: &[u8], body: &[u8]) -> Result<String, String> {
    Ok(hex(&sign_es256_raw(pkcs8, body)?))
}

pub fn verify_es256(body: &[u8], sig_hex: &str, public_key_hex: &str) -> Result<(), String> {
    let sig = unhex(sig_hex)?;
    let pk = unhex(public_key_hex)?;
    if pk.len() != 65 || pk[0] != 4 {
        return Err("invalid P-256 public key".into());
    }
    signature::UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, pk)
        .verify(body, &sig)
        .map_err(|_| "signature verification failed".into())
}

// ------------------------------------------------------------------ Ephemeral P-256 ECDH + HKDF-SHA256 + AES-256-GCM

#[derive(Debug, Clone)]
pub struct DerivedKeys {
    pub k_c2s: [u8; 32],
    pub k_s2c: [u8; 32],
}

pub struct EphemeralKey {
    private: EphemeralPrivateKey,
    pub public_hex: String,
}

impl EphemeralKey {
    pub fn generate() -> Result<Self, String> {
        let private = EphemeralPrivateKey::generate(&agreement::ECDH_P256, &SystemRandom::new())
            .map_err(|_| "failed to generate ephemeral ECDH key".to_string())?;
        let public = private.compute_public_key().map_err(|_| "failed to compute ephemeral public key".to_string())?;
        Ok(Self { private, public_hex: hex(public.as_ref()) })
    }

    pub fn derive_keys(self, hub_pub_hex: &str, peer_context: &[u8], client_epk_hex: &str, server_epk_hex: &str,
                       peer_epk_hex: &str, context_id: &str) -> Result<DerivedKeys, String> {
        let peer_epk = unhex(peer_epk_hex)?;
        if peer_epk.len() != 65 || peer_epk[0] != 4 {
            return Err("invalid ephemeral P-256 public key".into());
        }
        let hub_pub = unhex(hub_pub_hex)?;
        let client_epk = unhex(client_epk_hex)?;
        let server_epk = unhex(server_epk_hex)?;
        if hub_pub.len() != 65 || client_epk.len() != 65 || server_epk.len() != 65 {
            return Err("invalid P-256 point length in key derivation".into());
        }

        let mut salt_input = Vec::with_capacity(16 + 65 * 3 + peer_context.len());
        salt_input.extend_from_slice(b"agenttame-e2e-v2");
        salt_input.extend_from_slice(&hub_pub);
        salt_input.extend_from_slice(peer_context);
        salt_input.extend_from_slice(&client_epk);
        salt_input.extend_from_slice(&server_epk);
        let salt = sha256(&salt_input);

        let peer = UnparsedPublicKey::new(&agreement::ECDH_P256, &peer_epk);
        agreement::agree_ephemeral(self.private, &peer, |shared_secret| {
            derive_from_secret(shared_secret, &salt, context_id)
        })
        .map_err(|_| "ECDH agreement failed".to_string())?
    }
}

struct KeyLen32;
impl hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

pub fn derive_from_secret(shared_secret: &[u8], salt_bytes: &[u8; 32], context_id: &str) -> Result<DerivedKeys, String> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt_bytes).extract(shared_secret);
    let info_c2s = format!("c2s|{context_id}");
    let info_s2c = format!("s2c|{context_id}");
    let mut k_c2s = [0u8; 32];
    let mut k_s2c = [0u8; 32];
    prk.expand(&[info_c2s.as_bytes()], KeyLen32)
        .and_then(|okm| okm.fill(&mut k_c2s))
        .map_err(|_| "HKDF expand c2s failed".to_string())?;
    prk.expand(&[info_s2c.as_bytes()], KeyLen32)
        .and_then(|okm| okm.fill(&mut k_s2c))
        .map_err(|_| "HKDF expand s2c failed".to_string())?;
    Ok(DerivedKeys { k_c2s, k_s2c })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedEnvelope {
    pub v: u8,
    pub iv: String,
    pub ct: String,
}

pub fn seal_bytes(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<SealedEnvelope, String> {
    let iv_vec = random_bytes(12)?;
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_vec);
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| "AES-256-GCM key error".to_string())?;
    let aead = LessSafeKey::new(unbound);
    let mut buf = plaintext.to_vec();
    aead.seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), Aad::from(aad), &mut buf)
        .map_err(|_| "AES-256-GCM seal failed".to_string())?;
    Ok(SealedEnvelope { v: 2, iv: hex(&iv), ct: b64_encode(&buf) })
}

pub fn open_bytes(key: &[u8; 32], aad: &[u8], env: &SealedEnvelope) -> Result<Vec<u8>, String> {
    if env.v != 2 {
        return Err(format!("unsupported envelope version {}", env.v));
    }
    let iv_vec = unhex(&env.iv)?;
    if iv_vec.len() != 12 {
        return Err("invalid GCM nonce length".into());
    }
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_vec);
    let mut buf = b64_decode(&env.ct)?;
    if buf.len() < 16 {
        return Err("truncated GCM ciphertext".into());
    }
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| "AES-256-GCM key error".to_string())?;
    let aead = LessSafeKey::new(unbound);
    let plain = aead
        .open_in_place(Nonce::assume_unique_for_key(iv), Aad::from(aad), &mut buf)
        .map_err(|_| "envelope decryption/authentication failed".to_string())?;
    Ok(plain.to_vec())
}

// ------------------------------------------------------------------ AAD & canonical signing strings

pub fn aad_enroll_req(challenge_id: &str, client_epk_hex: &str) -> Vec<u8> {
    format!("enroll-req|{challenge_id}|{client_epk_hex}").into_bytes()
}

pub fn aad_enroll_resp(challenge_id: &str, client_epk_hex: &str) -> Vec<u8> {
    format!("enroll-resp|{challenge_id}|{client_epk_hex}").into_bytes()
}

pub fn aad_session_req(session_id: &str, device_id: &str, method: &str, path_and_query: &str, ts_ms: u64, nonce: &str) -> Vec<u8> {
    format!("req|{session_id}|{device_id}|{}|{path_and_query}|{ts_ms}|{nonce}", method.to_ascii_uppercase()).into_bytes()
}

pub fn aad_session_resp(session_id: &str, device_id: &str, method: &str, path_and_query: &str, status: u16, server_ts: u64, client_nonce: &str) -> Vec<u8> {
    format!("resp|{session_id}|{device_id}|{}|{path_and_query}|{status}|{server_ts}|{client_nonce}", method.to_ascii_uppercase()).into_bytes()
}

pub fn hello_msg(challenge_id: &str, server_epk: &str, server_ts: u64) -> Vec<u8> {
    format!("agenttame-hello-v2\n{challenge_id}\n{server_epk}\n{server_ts}").into_bytes()
}

pub fn enroll_proof_msg(device_id: &str, device_pub_key: &str, hub_pub_sha256: &str, token_sha256: &str,
                          ts_ms: u64, nonce: &str, challenge_id: &str) -> Vec<u8> {
    format!("agenttame-enroll-v2\n{device_id}\n{device_pub_key}\n{hub_pub_sha256}\n{token_sha256}\n{ts_ms}\n{nonce}\n{challenge_id}").into_bytes()
}

pub fn cert_msg(cert_id: &str, device_id: &str, device_pub_key: &str, hub_pub_key: &str, issued_ms: u64, expires_ms: u64) -> Vec<u8> {
    format!("agenttame-cert-v2\n{cert_id}\n{device_id}\n{device_pub_key}\n{hub_pub_key}\n{issued_ms}\n{expires_ms}").into_bytes()
}

pub fn session_req_msg(device_id: &str, client_epk: &str, ts_ms: u64, nonce: &str, hub_pub_sha256: &str) -> Vec<u8> {
    format!("agenttame-sess-req-v2\n{device_id}\n{client_epk}\n{ts_ms}\n{nonce}\n{hub_pub_sha256}").into_bytes()
}

pub fn session_resp_msg(session_id: &str, device_id: &str, client_epk: &str, server_epk: &str,
                        nonce: &str, server_ts: u64, expires_ms: u64) -> Vec<u8> {
    format!("agenttame-sess-resp-v2\n{session_id}\n{device_id}\n{client_epk}\n{server_epk}\n{nonce}\n{server_ts}\n{expires_ms}").into_bytes()
}

#[allow(clippy::too_many_arguments)]
pub fn request_auth_msg(method: &str, path_and_query: &str, device_id: &str, session_id: &str,
                        ts_ms: u64, nonce: &str, body_sha256: &str, hub_pub_sha256: &str) -> Vec<u8> {
    format!("agenttame-req-v2\n{}\n{path_and_query}\n{device_id}\n{session_id}\n{ts_ms}\n{nonce}\n{body_sha256}\n{hub_pub_sha256}",
            method.to_ascii_uppercase())
        .into_bytes()
}

#[allow(clippy::too_many_arguments)]
pub fn control_resp_msg(status: u16, device_id: &str, client_nonce: &str, server_ts: u64, etag: &str,
                        kill_switch: &str, last_log_ms: &str, need_inventory: &str, collect: &str, wire_body_sha256: &str) -> Vec<u8> {
    format!("agenttame-resp-v2\n{status}\n{device_id}\n{client_nonce}\n{server_ts}\n{etag}\n{kill_switch}\n{last_log_ms}\n{need_inventory}\n{collect}\n{wire_body_sha256}")
        .into_bytes()
}

// ------------------------------------------------------------------ DeviceCert, ReplayCache & Enrollment parsing

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceCert {
    pub cert_id: String,
    pub device_id: String,
    pub device_pub_key: String,
    pub hub_pub_key: String,
    pub issued_ms: u64,
    pub expires_ms: u64,
    pub sig: String,
}

impl DeviceCert {
    pub fn verify(&self, expected_device_id: &str, expected_device_pub: &str, expected_hub_pub: &str, now: u64) -> Result<(), String> {
        if self.device_id != expected_device_id {
            return Err("device certificate device_id mismatch".into());
        }
        if !self.device_pub_key.eq_ignore_ascii_case(expected_device_pub) {
            return Err("device certificate device_pub_key mismatch".into());
        }
        if !self.hub_pub_key.eq_ignore_ascii_case(expected_hub_pub) {
            return Err("device certificate hub_pub_key mismatch".into());
        }
        if self.expires_ms <= now {
            return Err("device certificate has expired".into());
        }
        let msg = cert_msg(&self.cert_id, &self.device_id, &self.device_pub_key, &self.hub_pub_key, self.issued_ms, self.expires_ms);
        verify_es256(&msg, &self.sig, expected_hub_pub)
    }
}

pub fn fresh_ts(ts_ms: u64, now: u64) -> Result<(), String> {
    if now.abs_diff(ts_ms) > SKEW_MS {
        return Err("request timestamp outside allowed clock skew window".into());
    }
    Ok(())
}

/// Bounded anti-replay cache keyed by `(device_id, nonce)`.
pub struct ReplayCache {
    ttl_ms: u64,
    max_entries: usize,
    inner: Mutex<ReplayInner>,
}

struct ReplayInner {
    seen: HashMap<(String, String), u64>,
    order: VecDeque<(u64, String, String)>,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new(REPLAY_TTL_MS, REPLAY_MAX_ENTRIES)
    }
}

impl ReplayCache {
    pub fn new(ttl_ms: u64, max_entries: usize) -> Self {
        Self {
            ttl_ms,
            max_entries,
            inner: Mutex::new(ReplayInner { seen: HashMap::new(), order: VecDeque::new() }),
        }
    }

    pub fn check_and_record(&self, scope: &str, nonce: &str, now: u64) -> Result<(), String> {
        if nonce.len() < 16 || nonce.len() > 128 || !nonce.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("invalid nonce".into());
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now.saturating_sub(self.ttl_ms);
        while let Some((ts, _, _)) = g.order.front() {
            if *ts >= cutoff && g.seen.len() < self.max_entries {
                break;
            }
            let (_, sc, n) = g.order.pop_front().unwrap();
            if g.seen.get(&(sc.clone(), n.clone())).is_some_and(|&recorded| recorded < cutoff || g.seen.len() >= self.max_entries) {
                g.seen.remove(&(sc, n));
            }
        }
        let key = (scope.to_string(), nonce.to_string());
        if g.seen.contains_key(&key) {
            return Err("replayed nonce".into());
        }
        g.seen.insert(key.clone(), now);
        g.order.push_back((now, key.0, key.1));
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEnrollment {
    pub url: String,
    pub hub_public_key: String,
    pub token: Option<String>,
    pub device_id: Option<String>,
}

/// Parses `<url>#<pubkey>[#<token>]` or `agenttame://enroll?url=...&key=...[&token=...][&device_id=...]`.
pub fn parse_enrollment(text: &str) -> Result<ParsedEnrollment, String> {
    let text = text.trim();
    if let Some(query) = text.strip_prefix("agenttame://enroll?") {
        let (mut url, mut key, mut token, mut device) = (None, None, None, None);
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let v = percent_decode(v)?;
            match k {
                "url" if !v.is_empty() => url = Some(v.trim().trim_end_matches('/').to_string()),
                "key" if !v.is_empty() => key = Some(v.trim().to_ascii_lowercase()),
                "token" if !v.is_empty() => token = Some(v.trim().to_string()),
                "device_id" if !v.is_empty() => device = Some(v.trim().to_string()),
                _ => {}
            }
        }
        return match (url, key) {
            (Some(u), Some(k)) => Ok(ParsedEnrollment { url: u, hub_public_key: k, token, device_id: device }),
            _ => Err("an agenttame://enroll link needs url= and key=".into()),
        };
    }

    let (left, right) = text
        .split_once('#')
        .ok_or("that is not an enrollment code: copy it from AgentTame Hub's Settings page")?;
    let url = left.trim().trim_end_matches('/').to_string();
    let (key_part, token) = match right.split_once('#') {
        Some((k, t)) => {
            let tok = t.trim();
            (k, (!tok.is_empty()).then(|| tok.to_string()))
        }
        None => (right, None),
    };
    let hub_public_key = key_part.trim().to_ascii_lowercase();
    if url.is_empty() || hub_public_key.is_empty() {
        return Err("that is not an enrollment code: copy it from AgentTame Hub's Settings page".into());
    }
    Ok(ParsedEnrollment { url, hub_public_key, token, device_id: None })
}

fn percent_decode(s: &str) -> Result<String, String> {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), 0);
    while i < b.len() {
        match b[i] {
            b'%' => {
                let pair = b.get(i + 1..i + 3).ok_or("bad escape in enrollment link")?;
                out.push(unhex(std::str::from_utf8(pair).map_err(|e| e.to_string())?)?[0]);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "enrollment link is not UTF-8".into())
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_and_hex_roundtrip() {
        for sample in [b"".as_slice(), b"a", b"ab", b"abc", b"hello AgentTame v2!", &[0u8, 1, 2, 254, 255]] {
            let enc = b64_encode(sample);
            let dec = b64_decode(&enc).unwrap();
            assert_eq!(dec, sample);
            let h = hex(sample);
            assert_eq!(unhex(&h).unwrap(), sample);
        }
        assert!(b64_decode("abc").is_err());
        assert!(b64_decode("a=aa").is_err());
    }

    #[test]
    fn ecdh_hkdf_and_aes256gcm_envelope_roundtrip_and_aad_binding() {
        let hub_pkcs8 = generate_p256_pkcs8().unwrap();
        let hub_pub = public_key_hex(&hub_pkcs8).unwrap();
        let dev_pkcs8 = generate_p256_pkcs8().unwrap();
        let dev_pub = public_key_hex(&dev_pkcs8).unwrap();

        let client_eph = EphemeralKey::generate().unwrap();
        let server_eph = EphemeralKey::generate().unwrap();
        let c_epk = client_eph.public_hex.clone();
        let s_epk = server_eph.public_hex.clone();
        let dev_pub_bytes = unhex(&dev_pub).unwrap();

        let c_keys = client_eph.derive_keys(&hub_pub, &dev_pub_bytes, &c_epk, &s_epk, &s_epk, "sid-1").unwrap();
        let s_keys = server_eph.derive_keys(&hub_pub, &dev_pub_bytes, &c_epk, &s_epk, &c_epk, "sid-1").unwrap();
        assert_eq!(c_keys.k_c2s, s_keys.k_c2s);
        assert_eq!(c_keys.k_s2c, s_keys.k_s2c);
        assert_ne!(c_keys.k_c2s, c_keys.k_s2c);

        let aad = aad_session_req("sid-1", "dev-1", "POST", "/v1/logs", 1_700_000_000_000, "nonce-1234567890abcdef");
        let env = seal_bytes(&c_keys.k_c2s, &aad, br#"{"resourceLogs":[]}"#).unwrap();
        assert_eq!(open_bytes(&s_keys.k_c2s, &aad, &env).unwrap(), br#"{"resourceLogs":[]}"#);

        // Wrong direction key, wrong AAD, or tampered ciphertext must fail
        assert!(open_bytes(&s_keys.k_s2c, &aad, &env).is_err());
        let bad_aad = aad_session_req("sid-1", "dev-2", "POST", "/v1/logs", 1_700_000_000_000, "nonce-1234567890abcdef");
        assert!(open_bytes(&s_keys.k_c2s, &bad_aad, &env).is_err());
        let mut tampered = env.clone();
        let mut ct = b64_decode(&tampered.ct).unwrap();
        ct[0] ^= 0xff;
        tampered.ct = b64_encode(&ct);
        assert!(open_bytes(&s_keys.k_c2s, &aad, &tampered).is_err());
    }

    #[test]
    fn replay_cache_and_clock_skew() {
        let rc = ReplayCache::new(10_000, 3);
        rc.check_and_record("dev-1", "nonce-0000000000000001", 1000).unwrap();
        assert!(rc.check_and_record("dev-1", "nonce-0000000000000001", 2000).is_err());
        rc.check_and_record("dev-2", "nonce-0000000000000001", 2000).unwrap();
        // After TTL expires, old nonce is evicted
        rc.check_and_record("dev-1", "nonce-0000000000000002", 20_000).unwrap();
        rc.check_and_record("dev-1", "nonce-0000000000000001", 20_001).unwrap();

        assert!(fresh_ts(100_000, 159_999).is_ok());
        assert!(fresh_ts(100_000, 160_001).is_err());
    }

    #[test]
    fn enrollment_parsing_with_and_without_token() {
        let k = format!("04{}", "ab".repeat(64));
        let p1 = parse_enrollment(&format!("https://hub.example#{k}#tok-123")).unwrap();
        assert_eq!((p1.url.as_str(), p1.hub_public_key.as_str(), p1.token.as_deref()), ("https://hub.example", k.as_str(), Some("tok-123")));

        let p2 = parse_enrollment(&format!("https://hub.example/#{k}")).unwrap();
        assert_eq!((p2.url.as_str(), p2.token), ("https://hub.example", None));

        let p3 = parse_enrollment(&format!("agenttame://enroll?url=https%3A%2F%2Fhub.example%2F&key={k}&token=tok-xyz&device_id=ios-1")).unwrap();
        assert_eq!(p3.token.as_deref(), Some("tok-xyz"));
        assert_eq!(p3.device_id.as_deref(), Some("ios-1"));
    }

    #[test]
    fn deterministic_hkdf_vector_for_java_cross_check() {
        // Fixed inputs to cross-check byte-for-byte with Java ChannelTest
        let hub_pub = vec![0x04u8; 65];
        let dev_pub = vec![0x04u8; 65];
        let c_epk = vec![0x04u8; 65];
        let s_epk = vec![0x04u8; 65];
        let shared = [0x11u8; 32];
        let mut salt_in = Vec::new();
        salt_in.extend_from_slice(b"agenttame-e2e-v2");
        salt_in.extend_from_slice(&hub_pub);
        salt_in.extend_from_slice(&dev_pub);
        salt_in.extend_from_slice(&c_epk);
        salt_in.extend_from_slice(&s_epk);
        let salt = sha256(&salt_in);
        let keys = derive_from_secret(&shared, &salt, "sid-test-1").unwrap();
        assert_eq!(hex(&salt), "67f35947c2835b6da71d0f0e3f3723b9069bae9bc109021782c7bf4fd585e082");
        assert_eq!(hex(&keys.k_c2s), "028cb9b5569c68e0d61aa8af40d31993d2ced20543dfb258eef00d6291223def");
        assert_eq!(hex(&keys.k_s2c), "3652ac277119d71bfc9d46af3f695159d79733001a9fb85ecb989050b7bd676a");
    }
}
