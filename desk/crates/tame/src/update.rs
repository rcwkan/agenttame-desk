//! About metadata, GitHub release update check, SHA-256 verification, and installer launch for AgentTame Desk.

use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use ring::digest::{Context, SHA256};
use serde_json::{Value, json};
use ureq::ResponseExt;

pub const DEFAULT_REPO: &str = "rcwkan/agenttame-desk";
pub const PRODUCT_NAME: &str = "AgentTame Desk";
pub const DEVELOPER: &str = "Ross Kan";
pub const EMAIL: &str = "ross.kan@gmail.com";
pub const LICENSE_ID: &str = "Apache-2.0";
pub const LICENSE_NAME: &str = "Apache License 2.0";

const MAX_API_BYTES: u64 = 512 * 1024;
const MAX_CHECKSUM_BYTES: u64 = 64 * 1024;
const MAX_ASSET_BYTES: u64 = 200 * 1024 * 1024;
const MAX_NOTES_BYTES: usize = 16 * 1024;

const ALLOWED_DOWNLOAD_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

#[derive(Clone, Debug)]
pub struct ReleaseAsset {
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub download_url: String,
    pub label: String,
}

#[derive(Clone, Debug)]
struct CachedRelease {
    repo: String,
    tag: String,
    version: String,
    title: String,
    published_at: String,
    release_url: String,
    notes: String,
    checksums_url: Option<String>,
    platform_assets: Vec<ReleaseAsset>,
    recommended_asset: Option<String>,
    checked_ms: u64,
}

static LATEST_RELEASE: OnceLock<Mutex<Option<CachedRelease>>> = OnceLock::new();
static LAST_DOWNLOADED_PATH: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

fn latest_cache() -> &'static Mutex<Option<CachedRelease>> {
    LATEST_RELEASE.get_or_init(|| Mutex::new(None))
}

fn downloaded_cache() -> &'static Mutex<Option<PathBuf>> {
    LAST_DOWNLOADED_PATH.get_or_init(|| Mutex::new(None))
}

fn configured_repo() -> String {
    std::env::var("AGENTTAME_UPDATE_REPO")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| valid_repo_slug(s))
        .unwrap_or_else(|| DEFAULT_REPO.to_string())
}

fn valid_repo_slug(slug: &str) -> bool {
    let Some((owner, name)) = slug.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && [owner, name]
            .into_iter()
            .all(|part| part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
}

pub fn about_info() -> Value {
    let repo = configured_repo();
    let github_url = format!("https://github.com/{repo}");
    json!({
        "product": PRODUCT_NAME,
        "version": env!("CARGO_PKG_VERSION"),
        "developer": DEVELOPER,
        "email": EMAIL,
        "license": LICENSE_ID,
        "license_name": LICENSE_NAME,
        "repo": repo,
        "github_url": github_url,
        "releases_url": format!("https://github.com/{repo}/releases"),
        "license_url": format!("https://github.com/{repo}/blob/main/LICENSE"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "disclaimers": [
            {
                "title": "Warranty & Liability Disclaimer (Apache-2.0)",
                "body": "AgentTame Desk is distributed on an \"AS IS\" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. You are responsible for validating policy rules and backups before enforcing controls in production environments."
            },
            {
                "title": "Defense-in-Depth AI Governance",
                "body": "Runtime hooks, DLP scanners, Rego policies, and prompt checks substantially reduce risky AI tool execution, but cannot guarantee prevention of all unintended commands or prompt injections. Keep least-privilege OS permissions, sandbox boundaries, and Observe mode dry-runs as part of your rollout."
            },
            {
                "title": "Local Telemetry & Privacy",
                "body": "Decision logs, preferences, and downloaded updates stay locally in ~/.agenttame unless you explicitly link AgentTame Desk to an AgentTame Hub. Recording full prompt/answer text is opt-in and off by default."
            },
            {
                "title": "Software Updates",
                "body": "Update checks query GitHub Releases only when you click Check for updates. Downloads are restricted to GitHub HTTPS release hosts and verified against SHA256SUMS.txt before launching or running an installer."
            }
        ]
    })
}

pub fn is_allowed_github_download_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = authority.split(':').next().unwrap_or_default().to_ascii_lowercase();
    ALLOWED_DOWNLOAD_HOSTS.iter().any(|allowed| *allowed == host)
}

pub fn compare_semver(a: &str, b: &str) -> Ordering {
    fn parse(raw: &str) -> ([u64; 3], Option<String>) {
        let trimmed = raw.trim().trim_start_matches(['v', 'V']);
        let (core, pre) = trimmed.split_once('-').map_or((trimmed, None), |(c, p)| (c, Some(p.to_string())));
        let mut nums = [0u64; 3];
        for (i, part) in core.split('.').take(3).enumerate() {
            let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
            nums[i] = digits.parse().unwrap_or(0);
        }
        (nums, pre.filter(|p| !p.is_empty()))
    }
    let (ca, pa) = parse(a);
    let (cb, pb) = parse(b);
    match ca.cmp(&cb) {
        Ordering::Equal => match (pa, pb) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(x), Some(y)) => x.cmp(&y),
        },
        other => other,
    }
}

fn normalized_arch(rust_arch: &str) -> (&'static str, &'static str) {
    match rust_arch {
        "aarch64" | "arm64" => ("arm64", "arm64"),
        "x86_64" | "amd64" => ("x86_64", "amd64"),
        _ => ("unknown", "unknown"),
    }
}

fn asset_kind_and_label(name: &str, os: &str, arch: &str) -> Option<(&'static str, String)> {
    let (arch_tag, deb_arch) = normalized_arch(arch);
    let lower = name.to_ascii_lowercase();
    if os == "macos" {
        let marker = format!("macos-{arch_tag}");
        if !lower.contains(&marker) {
            return None;
        }
        if lower.ends_with(".pkg") {
            Some(("pkg", "macOS Installer (.pkg) — installs App + CLI".into()))
        } else if lower.ends_with(".dmg") {
            Some(("dmg", "macOS Disk Image (.dmg) — drag-and-drop App".into()))
        } else if lower.ends_with(".tar.gz") {
            Some(("tarball", "macOS Portable Archive (.tar.gz)".into()))
        } else {
            None
        }
    } else if os == "linux" {
        if lower.ends_with(&format!("_{deb_arch}.deb")) {
            Some(("deb", "Debian / Ubuntu Package (.deb)".into()))
        } else if lower.contains(&format!("linux-{arch_tag}")) && lower.ends_with(".tar.gz") {
            Some(("tarball", "Linux Universal Archive (.tar.gz + install.sh)".into()))
        } else {
            None
        }
    } else {
        None
    }
}

pub fn is_safe_release_token(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && !s.starts_with('-')
        && !s.contains("..")
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn validate_tar_entries(listing: &str) -> Result<(), String> {
    let mut count = 0usize;
    for raw in listing.lines() {
        let entry = raw.trim_end_matches('\r');
        if entry.is_empty() {
            continue;
        }
        count += 1;
        if entry.starts_with('/') || entry.contains('\\') {
            return Err(format!("unsafe archive entry path: {entry:?}"));
        }
        if entry.split('/').any(|part| part == "..") {
            return Err(format!("path traversal entry in archive: {entry:?}"));
        }
    }
    if count == 0 {
        return Err("update archive is empty".into());
    }
    Ok(())
}

fn create_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

pub fn filter_platform_assets(raw_assets: &[Value], os: &str, arch: &str) -> Vec<ReleaseAsset> {
    let mut out = Vec::new();
    for item in raw_assets {
        let name = item["name"].as_str().unwrap_or_default();
        let url = item["browser_download_url"].as_str().unwrap_or_default();
        let size = item["size"].as_u64().unwrap_or(0);
        if !is_safe_release_token(name) || !is_allowed_github_download_url(url) {
            continue;
        }
        if let Some((kind, label)) = asset_kind_and_label(name, os, arch) {
            out.push(ReleaseAsset {
                name: name.to_string(),
                kind: kind.to_string(),
                size,
                download_url: url.to_string(),
                label,
            });
        }
    }
    out
}

pub fn select_release_asset<'a>(assets: &'a [ReleaseAsset], os: &str, prefer_deb: bool) -> Option<&'a ReleaseAsset> {
    let order: &[&str] = if os == "macos" {
        &["pkg", "dmg", "tarball"]
    } else if os == "linux" && prefer_deb {
        &["deb", "tarball"]
    } else {
        &["tarball", "deb"]
    };
    for wanted in order {
        if let Some(found) = assets.iter().find(|a| a.kind == *wanted) {
            return Some(found);
        }
    }
    assets.first()
}

pub fn parse_sha256_for_file(sums_text: &str, filename: &str) -> Option<String> {
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let hex = parts.next()?.trim();
        let rest = parts.next()?.trim().trim_start_matches('*').trim();
        let base = rest.rsplit(['/', '\\']).next().unwrap_or(rest);
        if (rest == filename || base == filename) && hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hex.to_ascii_lowercase());
        }
    }
    None
}

pub fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut ctx = Context::new(&SHA256);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    Ok(crate::link::hex(ctx.finish().as_ref()))
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n… (truncated)", &s[..end])
}

fn safe_path_segment(s: &str, fallback: &str) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' })
        .collect();
    let trimmed = clean.trim_matches('.');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn github_token() -> Option<String> {
    ["AGENTTAME_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"]
        .into_iter()
        .find_map(|k| std::env::var(k).ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn github_get(http: &ureq::Agent, url: &str) -> Result<ureq::http::Response<ureq::Body>, String> {
    let mut req = http
        .get(url)
        .header("user-agent", &format!("agenttame-desk/{}", env!("CARGO_PKG_VERSION")))
        .header("accept", "application/vnd.github+json");
    if let Some(tok) = github_token()
        && url.starts_with("https://api.github.com/")
    {
        req = req.header("authorization", &format!("Bearer {tok}"));
    }
    req.call().map_err(|e| format!("cannot reach GitHub: {e}"))
}

fn release_to_json(rel: &CachedRelease) -> Value {
    let current = env!("CARGO_PKG_VERSION");
    let update_available = compare_semver(&rel.version, current) == Ordering::Greater;
    let assets: Vec<Value> = rel
        .platform_assets
        .iter()
        .map(|a| {
            json!({
                "name": a.name,
                "kind": a.kind,
                "size": a.size,
                "label": a.label,
            })
        })
        .collect();
    json!({
        "ok": true,
        "repo": rel.repo,
        "current_version": current,
        "latest_version": rel.version,
        "tag": rel.tag,
        "title": rel.title,
        "published_at": rel.published_at,
        "release_url": rel.release_url,
        "notes": rel.notes,
        "update_available": update_available,
        "has_checksums": rel.checksums_url.is_some(),
        "recommended_asset": rel.recommended_asset,
        "platform_assets": assets,
        "checked_ms": rel.checked_ms,
    })
}

fn find_gh_binary() -> Option<PathBuf> {
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join("gh");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for fixed in ["/opt/homebrew/bin/gh", "/usr/local/bin/gh", "/usr/bin/gh"] {
        let candidate = PathBuf::from(fixed);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn check_latest_via_gh(repo: &str) -> Result<Value, String> {
    let gh = find_gh_binary().ok_or_else(|| "GitHub CLI (gh) not found".to_string())?;
    let out = Command::new(&gh)
        .args(["api", &format!("repos/{repo}/releases/latest")])
        .output()
        .map_err(|e| format!("failed launching gh: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(truncate_utf8(stderr.trim(), 256));
    }
    if out.stdout.len() as u64 > MAX_API_BYTES {
        return Err("gh release response exceeded size limit".into());
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("invalid JSON from gh: {e}"))
}

fn download_release_file_via_gh(repo: &str, tag: &str, asset_name: &str, dir: &Path) -> Result<PathBuf, String> {
    if !is_safe_release_token(tag) || !is_safe_release_token(asset_name) {
        return Err("unsafe release tag or asset name".into());
    }
    let gh = find_gh_binary().ok_or_else(|| "GitHub CLI (gh) not found".to_string())?;
    create_private_dir(dir)?;
    let out = Command::new(&gh)
        .args(["release", "download", tag, "--repo", repo, "--pattern", asset_name, "--dir"])
        .arg(dir)
        .arg("--clobber")
        .output()
        .map_err(|e| format!("failed launching gh: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("gh release download failed: {}", truncate_utf8(stderr.trim(), 256)));
    }
    let downloaded = dir.join(asset_name);
    if !downloaded.is_file() {
        return Err(format!("{} was not downloaded by gh", asset_name));
    }
    Ok(downloaded)
}

pub fn check_latest() -> Result<Value, (&'static str, String)> {
    let repo = configured_repo();
    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let http = crate::link::http_agent(Duration::from_secs(15));
    let data: Value = match github_get(&http, &api_url) {
        Ok(mut resp) => {
            let status = resp.status().as_u16();
            if status == 404 || status == 401 {
                if let Ok(v) = check_latest_via_gh(&repo) {
                    v
                } else {
                    return Err((
                        "404 Not Found",
                        format!("No accessible GitHub release found for {repo} (repository may be private or have no published release yet). Click View on GitHub or sign in with gh / GITHUB_TOKEN."),
                    ));
                }
            } else if status == 403 || status == 429 {
                if let Ok(v) = check_latest_via_gh(&repo) {
                    v
                } else {
                    return Err(("429 Too Many Requests", "GitHub API rate limit reached; try again shortly or click View on GitHub.".into()));
                }
            } else if !(200..300).contains(&status) {
                return Err(("502 Bad Gateway", format!("GitHub API returned HTTP {status}")));
            } else {
                let bytes = resp
                    .body_mut()
                    .with_config()
                    .limit(MAX_API_BYTES)
                    .read_to_vec()
                    .map_err(|e| ("502 Bad Gateway", format!("failed reading GitHub release metadata: {e}")))?;
                serde_json::from_slice(&bytes)
                    .map_err(|e| ("502 Bad Gateway", format!("invalid JSON from GitHub Releases API: {e}")))?
            }
        }
        Err(http_err) => {
            if let Ok(v) = check_latest_via_gh(&repo) {
                v
            } else {
                return Err(("502 Bad Gateway", http_err));
            }
        }
    };

    let tag = data["tag_name"].as_str().map(str::trim).filter(|s| is_safe_release_token(s))
        .ok_or(("502 Bad Gateway", "GitHub release response has missing or unsafe tag_name".to_string()))?;
    let version = tag.trim_start_matches(['v', 'V']).to_string();
    let raw_html_url = data["html_url"].as_str().unwrap_or_default();
    let expected_prefix = format!("https://github.com/{repo}/releases/");
    let release_url = if raw_html_url.starts_with(&expected_prefix) {
        raw_html_url.to_string()
    } else {
        format!("https://github.com/{repo}/releases/tag/{tag}")
    };
    let title = data["name"].as_str().filter(|s| !s.trim().is_empty()).unwrap_or(tag).to_string();
    let published_at = data["published_at"].as_str().unwrap_or_default().to_string();
    let notes = truncate_utf8(data["body"].as_str().unwrap_or("No release notes provided."), MAX_NOTES_BYTES);

    let raw_assets = data["assets"].as_array().map_or(&[][..], Vec::as_slice);
    let checksums_url = raw_assets.iter().find_map(|item| {
        let name = item["name"].as_str().unwrap_or_default();
        let url = item["browser_download_url"].as_str().unwrap_or_default();
        (name == "SHA256SUMS.txt" && is_allowed_github_download_url(url)).then(|| url.to_string())
    });

    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let platform_assets = filter_platform_assets(raw_assets, os, arch);
    let prefer_deb = os == "linux" && Path::new("/etc/debian_version").exists();
    let recommended_asset = select_release_asset(&platform_assets, os, prefer_deb).map(|a| a.name.clone());

    let cached = CachedRelease {
        repo,
        tag: tag.to_string(),
        version,
        title,
        published_at,
        release_url,
        notes,
        checksums_url,
        platform_assets,
        recommended_asset,
        checked_ms: crate::link::now_ms(),
    };
    let out = release_to_json(&cached);
    *latest_cache().lock().unwrap_or_else(|e| e.into_inner()) = Some(cached);
    Ok(out)
}

fn download_text_bounded(http: &ureq::Agent, url: &str, max_bytes: u64) -> Result<String, (&'static str, String)> {
    if !is_allowed_github_download_url(url) {
        return Err(("400 Bad Request", "untrusted download URL".into()));
    }
    let mut resp = http
        .get(url)
        .header("user-agent", &format!("agenttame-desk/{}", env!("CARGO_PKG_VERSION")))
        .call()
        .map_err(|e| ("502 Bad Gateway", format!("download failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(("502 Bad Gateway", format!("download returned HTTP {}", resp.status().as_u16())));
    }
    let final_uri = resp.get_uri().to_string();
    if !is_allowed_github_download_url(&final_uri) {
        return Err(("502 Bad Gateway", format!("blocked redirect to untrusted host: {final_uri}")));
    }
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(max_bytes)
        .read_to_vec()
        .map_err(|e| ("502 Bad Gateway", format!("failed reading response: {e}")))?;
    String::from_utf8(bytes).map_err(|_| ("502 Bad Gateway", "checksum file was not valid UTF-8".into()))
}

fn download_file_verified(http: &ureq::Agent, url: &str, dest: &Path, expected_sha256: &str) -> Result<String, (&'static str, String)> {
    if !is_allowed_github_download_url(url) {
        return Err(("400 Bad Request", "untrusted asset download URL".into()));
    }
    let mut resp = http
        .get(url)
        .header("user-agent", &format!("agenttame-desk/{}", env!("CARGO_PKG_VERSION")))
        .call()
        .map_err(|e| ("502 Bad Gateway", format!("failed downloading update asset: {e}")))?;
    if !resp.status().is_success() {
        return Err(("502 Bad Gateway", format!("GitHub returned HTTP {} for asset", resp.status().as_u16())));
    }
    let final_uri = resp.get_uri().to_string();
    if !is_allowed_github_download_url(&final_uri) {
        return Err(("502 Bad Gateway", format!("blocked redirect to untrusted host: {final_uri}")));
    }

    if let Some(parent) = dest.parent() {
        create_private_dir(parent).map_err(|e| ("500 Internal Server Error", e))?;
    }
    let part = dest.with_extension("part");
    let _ = fs::remove_file(&part);

    let mut file = File::create(&part).map_err(|e| ("500 Internal Server Error", format!("{}: {e}", part.display())))?;
    let mut reader = resp.body_mut().as_reader().take(MAX_ASSET_BYTES + 1);
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    let mut ctx = Context::new(&SHA256);

    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let _ = fs::remove_file(&part);
                return Err(("502 Bad Gateway", format!("download stream error: {e}")));
            }
        };
        total += n as u64;
        if total > MAX_ASSET_BYTES {
            let _ = fs::remove_file(&part);
            return Err(("502 Bad Gateway", "release asset exceeded maximum allowed size".into()));
        }
        ctx.update(&buf[..n]);
        if let Err(e) = file.write_all(&buf[..n]) {
            let _ = fs::remove_file(&part);
            return Err(("500 Internal Server Error", format!("{}: {e}", part.display())));
        }
    }
    drop(file);

    let actual_sha256 = crate::link::hex(ctx.finish().as_ref());
    if !crate::hub::ct_eq(actual_sha256.as_bytes(), expected_sha256.as_bytes()) {
        let _ = fs::remove_file(&part);
        return Err(("502 Bad Gateway", format!("SHA-256 verification failed: expected {expected_sha256}, got {actual_sha256}")));
    }

    fs::rename(&part, dest).map_err(|e| {
        let _ = fs::remove_file(&part);
        ("500 Internal Server Error", format!("failed finalizing {}: {e}", dest.display()))
    })?;
    Ok(actual_sha256)
}

fn find_extracted_install_sh(extract_dir: &Path) -> Result<PathBuf, String> {
    let entries = fs::read_dir(extract_dir).map_err(|e| format!("{}: {e}", extract_dir.display()))?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let candidate = p.join("install.sh");
            let meta = fs::symlink_metadata(&candidate).ok();
            if meta.is_some_and(|m| m.is_file() && !m.file_type().is_symlink()) {
                return Ok(candidate);
            }
        }
    }
    Err("archive did not contain install.sh".into())
}

pub fn download_and_install(body: &Value) -> Result<Value, (&'static str, String)> {
    let cached = latest_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or(("409 Conflict", "Check for updates first before installing.".to_string()))?;

    let wanted_name = body["asset_name"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| cached.recommended_asset.clone())
        .ok_or(("404 Not Found", "No compatible installer package was found in this GitHub release.".to_string()))?;

    let asset = cached
        .platform_assets
        .iter()
        .find(|a| a.name == wanted_name)
        .cloned()
        .ok_or(("400 Bad Request", format!("Requested package {wanted_name:?} is not in the checked release.")))?;

    let checksums_url = cached
        .checksums_url
        .as_deref()
        .ok_or(("502 Bad Gateway", "Release is missing SHA256SUMS.txt; refusing unverified download.".to_string()))?;

    let http = crate::link::http_agent(Duration::from_secs(120));
    let updates_root = crate::user_dir().join("updates");
    create_private_dir(&updates_root).map_err(|e| ("500 Internal Server Error", e))?;
    let safe_tag = safe_path_segment(&cached.tag, "release");
    let safe_name = safe_path_segment(&asset.name, "agenttame-desk-update");
    let update_dir = updates_root.join(&safe_tag);
    create_private_dir(&update_dir).map_err(|e| ("500 Internal Server Error", e))?;

    let sums_text = match download_text_bounded(&http, checksums_url, MAX_CHECKSUM_BYTES) {
        Ok(text) => text,
        Err(http_err) => {
            if let Ok(sums_path) = download_release_file_via_gh(&cached.repo, &cached.tag, "SHA256SUMS.txt", &update_dir) {
                let len = fs::metadata(&sums_path)
                    .map_err(|e| ("500 Internal Server Error", format!("{}: {e}", sums_path.display())))?
                    .len();
                if len > MAX_CHECKSUM_BYTES {
                    let _ = fs::remove_file(&sums_path);
                    return Err(("502 Bad Gateway", "SHA256SUMS.txt exceeded maximum allowed size".into()));
                }
                fs::read_to_string(&sums_path).map_err(|e| ("500 Internal Server Error", format!("{}: {e}", sums_path.display())))?
            } else {
                return Err(http_err);
            }
        }
    };
    let expected_sha = parse_sha256_for_file(&sums_text, &asset.name).ok_or((
        "502 Bad Gateway",
        format!("No SHA-256 entry found for {} in SHA256SUMS.txt.", asset.name),
    ))?;

    let dest = update_dir.join(&safe_name);
    let verified_sha = match download_file_verified(&http, &asset.download_url, &dest, &expected_sha) {
        Ok(sha) => sha,
        Err(http_err) => {
            if let Ok(dl_path) = download_release_file_via_gh(&cached.repo, &cached.tag, &asset.name, &update_dir) {
                let len = fs::metadata(&dl_path)
                    .map_err(|e| ("500 Internal Server Error", format!("{}: {e}", dl_path.display())))?
                    .len();
                if len > MAX_ASSET_BYTES {
                    let _ = fs::remove_file(&dl_path);
                    return Err(("502 Bad Gateway", "release asset exceeded maximum allowed size".into()));
                }
                let actual = sha256_file_hex(&dl_path).map_err(|e| ("500 Internal Server Error", e))?;
                if !crate::hub::ct_eq(actual.as_bytes(), expected_sha.as_bytes()) {
                    let _ = fs::remove_file(&dl_path);
                    return Err(("502 Bad Gateway", format!("SHA-256 verification failed: expected {expected_sha}, got {actual}")));
                }
                if dl_path != dest {
                    fs::rename(&dl_path, &dest).map_err(|e| ("500 Internal Server Error", format!("{}: {e}", dest.display())))?;
                }
                actual
            } else {
                return Err(http_err);
            }
        }
    };
    *downloaded_cache().lock().unwrap_or_else(|e| e.into_inner()) = Some(dest.clone());

    match asset.kind.as_str() {
        "pkg" | "dmg" => {
            #[cfg(target_os = "macos")]
            {
                Command::new("open")
                    .arg(&dest)
                    .spawn()
                    .map_err(|e| ("500 Internal Server Error", format!("verified {} cleanly, but failed opening it: {e}", dest.display())))?;
            }
            Ok(json!({
                "ok": true,
                "action": "opened_installer",
                "tag": cached.tag,
                "version": cached.version,
                "asset_name": asset.name,
                "kind": asset.kind,
                "path": dest,
                "sha256": verified_sha,
                "sha256_verified": true,
                "note": format!("Downloaded and verified {} (SHA-256). Opened the macOS installer window; follow its prompts to finish updating.", asset.name),
            }))
        }
        "deb" => {
            #[cfg(target_os = "linux")]
            {
                let _ = Command::new("xdg-open").arg(&dest).spawn();
            }
            let manual_cmd = format!("sudo apt install '{}'", dest.display());
            Ok(json!({
                "ok": true,
                "action": "opened_installer",
                "tag": cached.tag,
                "version": cached.version,
                "asset_name": asset.name,
                "kind": asset.kind,
                "path": dest,
                "sha256": verified_sha,
                "sha256_verified": true,
                "manual_command": manual_cmd,
                "note": format!("Downloaded and verified {} (SHA-256). Opened your software installer; if prompted or headless, run `{manual_cmd}`.", asset.name),
            }))
        }
        "tarball" => {
            let list_out = Command::new("tar")
                .args(["-tzf"])
                .arg(&dest)
                .output()
                .map_err(|e| ("500 Internal Server Error", format!("failed listing update tarball: {e}")))?;
            if !list_out.status.success() {
                let stderr = String::from_utf8_lossy(&list_out.stderr);
                return Err(("500 Internal Server Error", format!("tar inspection failed: {stderr}")));
            }
            let listing = String::from_utf8_lossy(&list_out.stdout);
            validate_tar_entries(&listing).map_err(|e| ("502 Bad Gateway", e))?;

            let extract_dir = update_dir.join("extracted");
            let _ = fs::remove_dir_all(&extract_dir);
            create_private_dir(&extract_dir).map_err(|e| ("500 Internal Server Error", e))?;
            let tar_out = Command::new("tar")
                .args(["-xzf"])
                .arg(&dest)
                .arg("-C")
                .arg(&extract_dir)
                .output()
                .map_err(|e| ("500 Internal Server Error", format!("failed extracting update tarball: {e}")))?;
            if !tar_out.status.success() {
                let stderr = String::from_utf8_lossy(&tar_out.stderr);
                return Err(("500 Internal Server Error", format!("tar extraction failed: {stderr}")));
            }
            let install_sh = find_extracted_install_sh(&extract_dir).map_err(|e| ("500 Internal Server Error", e))?;
            let inst_out = Command::new("bash")
                .arg(&install_sh)
                .output()
                .map_err(|e| ("500 Internal Server Error", format!("failed running installer script: {e}")))?;
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&inst_out.stdout),
                String::from_utf8_lossy(&inst_out.stderr)
            );
            if !inst_out.status.success() {
                return Err(("500 Internal Server Error", format!("installer failed: {}", truncate_utf8(combined.trim(), 1024))));
            }
            Ok(json!({
                "ok": true,
                "action": "installed",
                "installed": true,
                "restart_required": true,
                "tag": cached.tag,
                "version": cached.version,
                "asset_name": asset.name,
                "kind": asset.kind,
                "path": dest,
                "sha256": verified_sha,
                "sha256_verified": true,
                "output": truncate_utf8(combined.trim(), 2048),
                "note": format!("Verified {} (SHA-256) and installed AgentTame Desk {}. Restart AgentTame Desk / the daemon to run the updated version.", asset.name, cached.tag),
            }))
        }
        other => Err(("400 Bad Request", format!("Unsupported asset kind: {other}"))),
    }
}

pub fn open_allowed_link(body: &Value) -> Result<Value, (&'static str, String)> {
    let target = body["target"].as_str().unwrap_or_default();
    let repo = configured_repo();
    match target {
        "github" => {
            let url = format!("https://github.com/{repo}");
            crate::ui::open_external(&url);
            Ok(json!({"ok": true, "url": url}))
        }
        "releases" => {
            let url = format!("https://github.com/{repo}/releases");
            crate::ui::open_external(&url);
            Ok(json!({"ok": true, "url": url}))
        }
        "license" => {
            let url = format!("https://github.com/{repo}/blob/main/LICENSE");
            crate::ui::open_external(&url);
            Ok(json!({"ok": true, "url": url}))
        }
        "email" => {
            let url = format!("mailto:{EMAIL}");
            crate::ui::open_external(&url);
            Ok(json!({"ok": true, "url": url}))
        }
        "release" => {
            let cached = latest_cache().lock().unwrap_or_else(|e| e.into_inner()).clone();
            let prefix = format!("https://github.com/{repo}/releases/");
            let url = cached
                .map(|r| r.release_url)
                .filter(|u| u.starts_with(&prefix))
                .unwrap_or_else(|| format!("https://github.com/{repo}/releases"));
            crate::ui::open_external(&url);
            Ok(json!({"ok": true, "url": url}))
        }
        "reveal_update" => {
            let path = downloaded_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .filter(|p| p.is_file())
                .ok_or(("404 Not Found", "No downloaded update file found yet.".to_string()))?;
            crate::ui::reveal(&path);
            Ok(json!({"ok": true, "path": path}))
        }
        _ => Err(("400 Bad Request", "Unsupported link target".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_tags_and_prereleases() {
        assert_eq!(compare_semver("v0.1.0", "0.1.0"), Ordering::Equal);
        assert_eq!(compare_semver("v0.2.0", "0.1.0"), Ordering::Greater);
        assert_eq!(compare_semver("v0.1.1", "0.1.0"), Ordering::Greater);
        assert_eq!(compare_semver("0.1.0", "v0.1.1"), Ordering::Less);
        assert_eq!(compare_semver("v0.2.0-rc1", "0.2.0"), Ordering::Less);
        assert_eq!(compare_semver("v0.2.0-rc2", "v0.2.0-rc1"), Ordering::Greater);
    }

    #[test]
    fn asset_selection_prefers_native_installers_per_os_and_arch() {
        let raw = vec![
            json!({"name": "agenttame-desk-0.2.0-macos-arm64.tar.gz", "size": 50, "browser_download_url": "https://github.com/rcwkan/agenttame-desk/releases/download/v0.2.0/agenttame-desk-0.2.0-macos-arm64.tar.gz"}),
            json!({"name": "AgentTame-Desk-0.2.0-macos-arm64.dmg", "size": 26, "browser_download_url": "https://github.com/rcwkan/agenttame-desk/releases/download/v0.2.0/AgentTame-Desk-0.2.0-macos-arm64.dmg"}),
            json!({"name": "AgentTame-Desk-0.2.0-macos-arm64.pkg", "size": 34, "browser_download_url": "https://github.com/rcwkan/agenttame-desk/releases/download/v0.2.0/AgentTame-Desk-0.2.0-macos-arm64.pkg"}),
            json!({"name": "agenttame-desk_0.2.0_amd64.deb", "size": 30, "browser_download_url": "https://github.com/rcwkan/agenttame-desk/releases/download/v0.2.0/agenttame-desk_0.2.0_amd64.deb"}),
            json!({"name": "agenttame-desk-0.2.0-linux-x86_64.tar.gz", "size": 40, "browser_download_url": "https://github.com/rcwkan/agenttame-desk/releases/download/v0.2.0/agenttame-desk-0.2.0-linux-x86_64.tar.gz"}),
        ];

        let mac = filter_platform_assets(&raw, "macos", "aarch64");
        assert_eq!(mac.len(), 3);
        assert_eq!(select_release_asset(&mac, "macos", false).unwrap().kind, "pkg");

        let lin = filter_platform_assets(&raw, "linux", "x86_64");
        assert_eq!(lin.len(), 2);
        assert_eq!(select_release_asset(&lin, "linux", true).unwrap().kind, "deb");
        assert_eq!(select_release_asset(&lin, "linux", false).unwrap().kind, "tarball");
    }

    #[test]
    fn sha256_checksum_parser_and_verifier_catches_mismatch() {
        let dir = std::env::temp_dir().join(format!("tame-update-sha-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("AgentTame-Desk-0.1.0-macos-arm64.pkg");
        fs::write(&file, b"hello agenttame").unwrap();

        let digest = sha256_file_hex(&file).unwrap();
        let sums = format!(
            "0000000000000000000000000000000000000000000000000000000000000000  other.tar.gz\n{digest}  AgentTame-Desk-0.1.0-macos-arm64.pkg\n"
        );
        assert_eq!(parse_sha256_for_file(&sums, "AgentTame-Desk-0.1.0-macos-arm64.pkg").as_deref(), Some(digest.as_str()));
        assert!(parse_sha256_for_file(&sums, "missing.pkg").is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn github_url_allowlist_blocks_untrusted_hosts_and_schemes() {
        assert!(is_allowed_github_download_url("https://github.com/rcwkan/agenttame-desk/releases/download/v0.1.0/a.pkg"));
        assert!(is_allowed_github_download_url("https://objects.githubusercontent.com/github-production-release-asset/123"));
        assert!(is_allowed_github_download_url("https://release-assets.githubusercontent.com/abc"));
        assert!(!is_allowed_github_download_url("http://github.com/rcwkan/agenttame-desk"));
        assert!(!is_allowed_github_download_url("https://github.com@evil.example/payload"));
        assert!(!is_allowed_github_download_url("https://evil.example/agenttame.pkg"));
    }

    #[test]
    fn about_info_contains_developer_email_license_and_disclaimers() {
        let info = about_info();
        assert_eq!(info["developer"], "Ross Kan");
        assert_eq!(info["email"], "ross.kan@gmail.com");
        assert_eq!(info["license"], "Apache-2.0");
        assert_eq!(info["version"], env!("CARGO_PKG_VERSION"));
        assert!(info["github_url"].as_str().unwrap().contains("agenttame-desk"));
        assert!(!info["disclaimers"].as_array().unwrap().is_empty());
    }

    #[test]
    fn release_token_validation_blocks_flags_and_traversal() {
        assert!(is_safe_release_token("v0.1.1"));
        assert!(is_safe_release_token("AgentTame-Desk-0.1.1-macos-arm64.pkg"));
        assert!(!is_safe_release_token(""));
        assert!(!is_safe_release_token("-rf"));
        assert!(!is_safe_release_token("--output=evil"));
        assert!(!is_safe_release_token("../secret"));
        assert!(!is_safe_release_token("v0.1.1/../../etc/passwd"));
        assert!(!is_safe_release_token("."));
    }

    #[test]
    fn tar_entry_validator_blocks_absolute_and_parent_paths() {
        assert!(validate_tar_entries("agenttame-desk-0.1.1/\nagenttame-desk-0.1.1/install.sh\n").is_ok());
        assert!(validate_tar_entries("").is_err());
        assert!(validate_tar_entries("/etc/passwd\n").is_err());
        assert!(validate_tar_entries("../evil.sh\n").is_err());
        assert!(validate_tar_entries("pkg/../../evil.sh\n").is_err());
        assert!(validate_tar_entries("pkg\\evil.sh\n").is_err());
    }
}
