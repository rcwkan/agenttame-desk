//! Local AI models storage discovery and management across runtimes (Ollama, Hugging Face Hub,
//! LM Studio, GPT4All, Jan, and AgentTame Desk built-in prompt-check models).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_API_BODY: u64 = 4 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelEntry {
    pub id: String,
    pub name: String,
    pub runtime: String,
    pub runtime_name: String,
    pub path: String,
    pub display_path: String,
    pub store_path: String,
    pub store_abs_path: String,
    pub size_bytes: u64,
    pub unique_bytes: u64,
    pub files: usize,
    pub format: String,
    pub quantization: String,
    pub parameter_size: String,
    pub family: String,
    pub running: bool,
    pub vram_bytes: u64,
    pub modified_ms: u64,
    pub security: String,
    pub security_detail: String,
    pub deletable: bool,
    pub unloadable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeSummary {
    pub id: String,
    pub name: String,
    pub paths: Vec<String>,
    pub abs_paths: Vec<String>,
    pub model_count: usize,
    pub running_count: usize,
    pub total_bytes: u64,
    pub running: bool,
    pub api_port: Option<u16>,
    pub orphan_blob_count: usize,
    pub orphan_blob_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelsInventory {
    pub scanned_ms: u64,
    pub total_bytes: u64,
    pub total_models: usize,
    pub running_count: usize,
    pub runtimes: Vec<RuntimeSummary>,
    pub models: Vec<ModelEntry>,
}

/// Scans all known local model runtimes and caches for `home`.
pub fn scan(home: &Path) -> ModelsInventory {
    scan_with_prompt_dirs(home, &[])
}

/// Scans all known local model runtimes plus any `extra_prompt_dirs` (such as `tamed`'s `prompt_check.dir`).
pub fn scan_with_prompt_dirs(home: &Path, extra_prompt_dirs: &[PathBuf]) -> ModelsInventory {
    let mut prompt_dirs = vec![home.join(".agenttame/prompt-check")];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        prompt_dirs.push(dir.join("prompt-check"));
    }
    prompt_dirs.extend(extra_prompt_dirs.iter().cloned());
    scan_with_options(home, Some(11434), Some(1234), &prompt_dirs)
}

/// Scans local model stores with explicit optional runtime ports and prompt-check directories (useful in tests).
pub fn scan_with_options(
    home: &Path,
    ollama_port: Option<u16>,
    lmstudio_port: Option<u16>,
    extra_prompt_dirs: &[PathBuf],
) -> ModelsInventory {
    let mut runtimes = Vec::new();
    let mut models = Vec::new();

    if let Some((rt, mut ms)) = scan_ollama(home, ollama_port) {
        runtimes.push(rt);
        models.append(&mut ms);
    }
    if let Some((rt, mut ms)) = scan_huggingface(home) {
        runtimes.push(rt);
        models.append(&mut ms);
    }
    if let Some((rt, mut ms)) = scan_lmstudio(home, lmstudio_port) {
        runtimes.push(rt);
        models.append(&mut ms);
    }
    if let Some((rt, mut ms)) = scan_gpt4all(home) {
        runtimes.push(rt);
        models.append(&mut ms);
    }
    if let Some((rt, mut ms)) = scan_jan(home) {
        runtimes.push(rt);
        models.append(&mut ms);
    }
    if let Some((rt, mut ms)) = scan_agenttame(home, extra_prompt_dirs) {
        runtimes.push(rt);
        models.append(&mut ms);
    }

    models.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.runtime.cmp(&b.runtime))
            .then_with(|| a.name.cmp(&b.name))
    });
    runtimes.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then_with(|| a.name.cmp(&b.name)));

    let total_bytes: u64 = runtimes.iter().map(|r| r.total_bytes).sum();
    let total_models = models.len();
    let running_count = models.iter().filter(|m| m.running).count();

    ModelsInventory {
        scanned_ms: crate::link::now_ms(),
        total_bytes,
        total_models,
        running_count,
        runtimes,
        models,
    }
}

// ------------------------------------------------------------------ path & size helpers

fn display_path(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".to_string(),
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    }
}

fn modified_ms(path: &Path) -> u64 {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(unix)]
fn file_inode(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_inode(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

/// Sums regular file sizes in `root` recursively without following symlinks and without double-counting hardlinks.
/// Returns `(bytes, regular_file_count, newest_modified_ms)`.
fn dir_usage_no_symlinks(root: &Path) -> (u64, usize, u64) {
    let Ok(root_meta) = fs::symlink_metadata(root) else {
        return (0, 0, 0);
    };
    if root_meta.file_type().is_symlink() {
        return (0, 0, 0);
    }
    if root_meta.is_file() {
        let mtime = root_meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_millis() as u64);
        return (root_meta.len(), 1, mtime);
    }
    if !root_meta.is_dir() {
        return (0, 0, 0);
    }

    let mut total = 0u64;
    let mut files = 0usize;
    let mut newest = 0u64;
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                files += 1;
                if let Some(mtime) = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                {
                    newest = newest.max(mtime);
                }
                if let Some(ino) = file_inode(&meta) {
                    if seen_inodes.insert(ino) {
                        total = total.saturating_add(meta.len());
                    }
                } else {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    (total, files, newest)
}

fn infer_quant_from_name(name: &str) -> String {
    let upper = name.to_ascii_uppercase();
    for q in [
        "Q2_K", "Q3_K_S", "Q3_K_M", "Q3_K_L", "Q4_0", "Q4_1", "Q4_K_S", "Q4_K_M",
        "Q5_0", "Q5_1", "Q5_K_S", "Q5_K_M", "Q6_K", "Q8_0", "IQ2_XS", "IQ3_XS",
        "IQ4_XS", "FP16", "F16", "BF16", "F32", "FP8", "4BIT", "8BIT", "INT4", "INT8",
    ] {
        if upper.contains(q) {
            return q.to_string();
        }
    }
    String::new()
}

// ------------------------------------------------------------------ loopback HTTP helpers

fn http_agent_loopback(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .proxy(None)
        .build()
        .into()
}

fn loopback_get_json(port: u16, path: &str, timeout: Duration) -> Option<Value> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    if TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_err() {
        return None;
    }
    let agent = http_agent_loopback(timeout);
    let url = format!("http://127.0.0.1:{port}{path}");
    let mut resp = agent.get(&url).call().ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let text = resp.body_mut().with_config().limit(MAX_API_BODY).read_to_string().ok()?;
    serde_json::from_str(&text).ok()
}

fn loopback_json_request(addr: SocketAddr, method: &str, path: &str, body: &Value, timeout: Duration) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(800))
        .map_err(|e| format!("cannot connect to {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let payload = body.to_string();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).map_err(|e| format!("write error: {e}"))?;
    let mut raw = Vec::new();
    Read::by_ref(&mut stream).take(MAX_API_BODY).read_to_end(&mut raw).map_err(|e| format!("read error: {e}"))?;
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((text.as_ref(), ""));
    let status_line = head.lines().next().unwrap_or_default();
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("unexpected HTTP response from {addr}"))?;
    Ok((code, resp_body.trim().to_string()))
}

// ------------------------------------------------------------------ Ollama

fn ollama_root(home: &Path) -> PathBuf {
    if let Some(env_dir) = std::env::var_os("OLLAMA_MODELS").filter(|v| !v.is_empty()) {
        return PathBuf::from(env_dir);
    }
    home.join(".ollama/models")
}

/// Resolves the live Ollama API address, bypassing `tame proxy ollama` when it sits on `port`.
fn resolve_ollama_addr(port: u16) -> Option<SocketAddr> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    if TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_err() {
        return None;
    }
    if let Some(proxy) = loopback_get_json(port, "/tame/proxy", Duration::from_millis(600))
        && proxy["proxy"] == "tame"
        && let Some(up) = proxy["upstream"].as_str().and_then(|s| s.parse::<SocketAddr>().ok())
    {
        return Some(up);
    }
    Some(addr)
}

#[derive(Default)]
struct OllamaApiModel {
    size: u64,
    modified_ms: u64,
    format: String,
    family: String,
    parameter_size: String,
    quantization: String,
}

fn parse_rfc3339_or_empty(s: &str) -> u64 {
    // Minimal RFC3339 parser (YYYY-MM-DDTHH:MM:SS...) -> ms since epoch, best effort.
    let date_time = s.split(['.', 'Z', '+']).next().unwrap_or(s);
    let (date, time) = match date_time.split_once('T') {
        Some(parts) => parts,
        None => return 0,
    };
    let d: Vec<i64> = date.split('-').filter_map(|p| p.parse().ok()).collect();
    let t: Vec<i64> = time.split(':').filter_map(|p| p.parse().ok()).collect();
    if d.len() != 3 || t.len() < 2 {
        return 0;
    }
    let (y, m, day) = (d[0], d[1], d[2]);
    let (hh, mm, ss) = (t[0], t[1], *t.get(2).unwrap_or(&0));
    if !(1970..=2200).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return 0;
    }
    // Howard Hinnant civil-from-days inverse
    let y_adj = y - i64::from(m <= 2);
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hh * 3_600 + mm * 60 + ss;
    if secs < 0 { 0 } else { (secs as u64) * 1000 }
}

fn ollama_manifest_model_name(rel_parts: &[String]) -> String {
    if rel_parts.len() == 4 {
        let (reg, ns, model, tag) = (&rel_parts[0], &rel_parts[1], &rel_parts[2], &rel_parts[3]);
        if reg == "registry.ollama.ai" && ns == "library" {
            return format!("{model}:{tag}");
        }
        if reg == "registry.ollama.ai" {
            return format!("{ns}/{model}:{tag}");
        }
        return format!("{reg}/{ns}/{model}:{tag}");
    }
    if rel_parts.len() >= 2 {
        let last = &rel_parts[rel_parts.len() - 1];
        let name = rel_parts[..rel_parts.len() - 1].join("/");
        return format!("{name}:{last}");
    }
    rel_parts.join("/")
}

fn normalize_digest(d: &str) -> Option<String> {
    let hex = d.strip_prefix("sha256:")?;
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("sha256-{}", hex.to_ascii_lowercase()))
    } else {
        None
    }
}

struct ManifestInfo {
    name: String,
    manifest_path: PathBuf,
    blobs: Vec<(String, u64)>, // (blob_filename e.g. sha256-..., manifest_declared_size)
    is_mlx: bool,
    modified_ms: u64,
}

fn collect_ollama_manifests(root: &Path) -> Vec<ManifestInfo> {
    let manifests_dir = root.join("manifests");
    if !manifests_dir.is_dir() {
        return Vec::new();
    }
    let mut stack = vec![(manifests_dir, Vec::<String>::new())];
    let mut out = Vec::new();

    while let Some((dir, parts)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if file_name.starts_with('.') {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            let mut next_parts = parts.clone();
            next_parts.push(file_name);
            if meta.is_dir() {
                stack.push((path, next_parts));
            } else if meta.is_file() && meta.len() <= MAX_MANIFEST_BYTES {
                let Ok(text) = fs::read_to_string(&path) else { continue };
                let Ok(doc) = serde_json::from_str::<Value>(&text) else { continue };
                let mut seen = BTreeSet::new();
                let mut blobs = Vec::new();
                if let Some(d) = doc.pointer("/config/digest").and_then(Value::as_str).and_then(normalize_digest) {
                    let sz = doc.pointer("/config/size").and_then(Value::as_u64).unwrap_or(0);
                    if seen.insert(d.clone()) {
                        blobs.push((d, sz));
                    }
                }
                let mut is_mlx = false;
                for layer in doc["layers"].as_array().into_iter().flatten() {
                    if let Some(mt) = layer["mediaType"].as_str()
                        && mt.to_ascii_lowercase().contains("mlx")
                    {
                        is_mlx = true;
                    }
                    if let Some(lname) = layer["name"].as_str()
                        && (lname.to_ascii_lowercase().contains("mlx") || lname.ends_with(".safetensors"))
                    {
                        is_mlx = true;
                    }
                    if let Some(d) = layer["digest"].as_str().and_then(normalize_digest) {
                        let sz = layer["size"].as_u64().unwrap_or(0);
                        if seen.insert(d.clone()) {
                            blobs.push((d, sz));
                        }
                    }
                }
                let name = ollama_manifest_model_name(&next_parts);
                if name.to_ascii_lowercase().contains("mlx") {
                    is_mlx = true;
                }
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_millis() as u64);
                out.push(ManifestInfo {
                    name,
                    manifest_path: path,
                    blobs,
                    is_mlx,
                    modified_ms: mtime,
                });
            }
        }
    }
    out
}

fn is_sha256_blob_filename(name: &str) -> bool {
    let Some(hex) = name.strip_prefix("sha256-") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn ollama_blob_stats(root: &Path, manifests: &[ManifestInfo]) -> (HashMap<String, usize>, usize, u64) {
    let mut refcounts: HashMap<String, usize> = HashMap::new();
    for m in manifests {
        for (blob, _) in &m.blobs {
            *refcounts.entry(blob.clone()).or_insert(0) += 1;
        }
    }
    let mut orphan_count = 0usize;
    let mut orphan_bytes = 0u64;
    let blobs_dir = root.join("blobs");
    for entry in fs::read_dir(&blobs_dir).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_sha256_blob_filename(&name) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(entry.path()) else { continue };
        if !meta.is_file() {
            continue;
        }
        if !refcounts.contains_key(&name) {
            orphan_count += 1;
            orphan_bytes = orphan_bytes.saturating_add(meta.len());
        }
    }
    (refcounts, orphan_count, orphan_bytes)
}

fn scan_ollama(home: &Path, port: Option<u16>) -> Option<(RuntimeSummary, Vec<ModelEntry>)> {
    let root = ollama_root(home);
    let has_dir = root.exists() || home.join(".ollama").exists() || Path::new("/Applications/Ollama.app").exists();

    let api_addr = port.and_then(resolve_ollama_addr);
    let mut api_models: BTreeMap<String, OllamaApiModel> = BTreeMap::new();
    let mut running_vram: HashMap<String, u64> = HashMap::new();
    let mut api_running = false;

    if let Some(addr) = api_addr {
        api_running = true;
        if let Some(tags) = loopback_get_json(addr.port(), "/api/tags", Duration::from_millis(1200)) {
            for m in tags["models"].as_array().into_iter().flatten() {
                let Some(name) = m["name"].as_str().map(str::to_string) else { continue };
                let details = &m["details"];
                api_models.insert(
                    name,
                    OllamaApiModel {
                        size: m["size"].as_u64().unwrap_or(0),
                        modified_ms: m["modified_at"].as_str().map_or(0, parse_rfc3339_or_empty),
                        format: details["format"].as_str().unwrap_or_default().to_ascii_uppercase(),
                        family: details["family"].as_str().unwrap_or_default().to_string(),
                        parameter_size: details["parameter_size"].as_str().unwrap_or_default().to_string(),
                        quantization: details["quantization_level"].as_str().unwrap_or_default().to_string(),
                    },
                );
            }
        }
        if let Some(ps) = loopback_get_json(addr.port(), "/api/ps", Duration::from_millis(1200)) {
            for m in ps["models"].as_array().into_iter().flatten() {
                if let Some(name) = m["name"].as_str() {
                    let vram = m["size_vram"].as_u64().or_else(|| m["size"].as_u64()).unwrap_or(0);
                    running_vram.insert(name.to_string(), vram);
                }
            }
        }
    }

    let manifests = collect_ollama_manifests(&root);
    if !has_dir && !api_running && manifests.is_empty() {
        return None;
    }

    let blobs_dir = root.join("blobs");
    let (refcounts, orphan_blob_count, orphan_blob_bytes) = ollama_blob_stats(&root, &manifests);
    let canon_root = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
    let store_disp = display_path(&root, home);
    let mut entries = Vec::new();
    let mut seen_names = HashSet::new();

    for m in &manifests {
        seen_names.insert(m.name.clone());
        let mut size_bytes = 0u64;
        let mut unique_bytes = 0u64;
        for (blob_file, declared) in &m.blobs {
            let actual = fs::symlink_metadata(blobs_dir.join(blob_file))
                .ok()
                .filter(|meta| meta.is_file())
                .map_or(*declared, |meta| meta.len());
            size_bytes = size_bytes.saturating_add(actual);
            if refcounts.get(blob_file).copied().unwrap_or(0) <= 1 {
                unique_bytes = unique_bytes.saturating_add(actual);
            }
        }
        let api = api_models.get(&m.name);
        if size_bytes == 0
            && let Some(a) = api
        {
            size_bytes = a.size;
            unique_bytes = a.size;
        }
        let vram_bytes = running_vram.get(&m.name).copied().unwrap_or(0);
        let is_running = running_vram.contains_key(&m.name);
        let format = if m.is_mlx {
            "MLX".to_string()
        } else if let Some(f) = api.map(|a| a.format.as_str()).filter(|f| !f.is_empty()) {
            f.to_string()
        } else {
            "GGUF".to_string()
        };
        let manifest_abs = fs::canonicalize(&m.manifest_path).unwrap_or_else(|_| m.manifest_path.clone());
        let mod_ms = api.map(|a| a.modified_ms).filter(|&t| t > 0).unwrap_or(m.modified_ms);
        entries.push(ModelEntry {
            id: format!("ollama::{}", m.name),
            name: m.name.clone(),
            runtime: "ollama".to_string(),
            runtime_name: "Ollama".to_string(),
            path: manifest_abs.display().to_string(),
            display_path: display_path(&m.manifest_path, home),
            store_path: store_disp.clone(),
            store_abs_path: canon_root.display().to_string(),
            size_bytes,
            unique_bytes,
            files: m.blobs.len(),
            format,
            quantization: api.map(|a| a.quantization.clone()).filter(|q| !q.is_empty()).unwrap_or_else(|| infer_quant_from_name(&m.name)),
            parameter_size: api.map(|a| a.parameter_size.clone()).unwrap_or_default(),
            family: api.map(|a| a.family.clone()).unwrap_or_default(),
            running: is_running,
            vram_bytes,
            modified_ms: mod_ms,
            security: "safe".to_string(),
            security_detail: String::new(),
            deletable: true,
            unloadable: is_running,
        });
    }

    // Include any API-only models (e.g., if Ollama uses a different model directory than `root`).
    for (name, a) in &api_models {
        if seen_names.contains(name) {
            continue;
        }
        let is_running = running_vram.contains_key(name);
        let format = if name.to_ascii_lowercase().contains("mlx") {
            "MLX".to_string()
        } else if !a.format.is_empty() {
            a.format.clone()
        } else {
            "GGUF".to_string()
        };
        entries.push(ModelEntry {
            id: format!("ollama::{name}"),
            name: name.clone(),
            runtime: "ollama".to_string(),
            runtime_name: "Ollama".to_string(),
            path: canon_root.display().to_string(),
            display_path: store_disp.clone(),
            store_path: store_disp.clone(),
            store_abs_path: canon_root.display().to_string(),
            size_bytes: a.size,
            unique_bytes: a.size,
            files: 0,
            format,
            quantization: if !a.quantization.is_empty() { a.quantization.clone() } else { infer_quant_from_name(name) },
            parameter_size: a.parameter_size.clone(),
            family: a.family.clone(),
            running: is_running,
            vram_bytes: running_vram.get(name).copied().unwrap_or(0),
            modified_ms: a.modified_ms,
            security: "safe".to_string(),
            security_detail: String::new(),
            deletable: true,
            unloadable: is_running,
        });
    }

    let (disk_bytes, _, _) = dir_usage_no_symlinks(&root);
    let total_bytes = if disk_bytes > 0 {
        disk_bytes
    } else {
        entries.iter().map(|m| m.size_bytes).sum()
    };
    let running_count = entries.iter().filter(|m| m.running).count();

    Some((
        RuntimeSummary {
            id: "ollama".to_string(),
            name: "Ollama".to_string(),
            paths: vec![store_disp],
            abs_paths: if root.exists() { vec![canon_root.display().to_string()] } else { Vec::new() },
            model_count: entries.len(),
            running_count,
            total_bytes,
            running: api_running,
            api_port: port,
            orphan_blob_count,
            orphan_blob_bytes,
        },
        entries,
    ))
}

// ------------------------------------------------------------------ Hugging Face Hub

fn hf_hub_root(home: &Path) -> PathBuf {
    if let Some(v) = std::env::var_os("HF_HUB_CACHE").filter(|s| !s.is_empty()) {
        return PathBuf::from(v);
    }
    if let Some(v) = std::env::var_os("HF_HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(v).join("hub");
    }
    home.join(".cache/huggingface/hub")
}

#[derive(Default)]
struct HfSnapshotFormats {
    has_safetensors: bool,
    has_gguf: bool,
    has_onnx: bool,
    has_mlx: bool,
    pickle_files: Vec<String>,
}

fn inspect_hf_snapshots(snapshots_dir: &Path) -> HfSnapshotFormats {
    let mut out = HfSnapshotFormats::default();
    if !snapshots_dir.is_dir() {
        return out;
    }
    let mut stack = vec![(snapshots_dir.to_path_buf(), 4u8)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            // Do not follow directory symlinks infinitely, only inspect entries by metadata/extension.
            let Ok(meta) = fs::symlink_metadata(&path) else { continue };
            if meta.is_dir() && !meta.file_type().is_symlink() {
                if depth > 0 {
                    stack.push((path, depth - 1));
                }
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".safetensors") {
                out.has_safetensors = true;
            } else if lower.ends_with(".gguf") {
                out.has_gguf = true;
            } else if lower.ends_with(".onnx") {
                out.has_onnx = true;
            } else if matches!(
                Path::new(&lower).extension().and_then(|e| e.to_str()),
                Some("bin" | "pt" | "pth" | "ckpt" | "pkl" | "pickle")
            ) {
                out.pickle_files.push(name);
            } else if lower == "weights.npz" {
                out.has_mlx = true;
            }
        }
    }
    out
}

fn scan_huggingface(home: &Path) -> Option<(RuntimeSummary, Vec<ModelEntry>)> {
    let root = hf_hub_root(home);
    if !root.is_dir() {
        return None;
    }
    let canon_root = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
    let store_disp = display_path(&root, home);
    let mut entries = Vec::new();
    let mut total_bytes = 0u64;

    for entry in fs::read_dir(&root).into_iter().flatten().flatten() {
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        let Some(rest) = dir_name.strip_prefix("models--") else { continue };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let model_name = rest.replacen("--", "/", 1);
        let (size_bytes, files, newest) = dir_usage_no_symlinks(&path);
        total_bytes = total_bytes.saturating_add(size_bytes);

        let fmts = inspect_hf_snapshots(&path.join("snapshots"));
        let format = if fmts.has_gguf {
            "GGUF"
        } else if fmts.has_mlx || (fmts.has_safetensors && model_name.to_ascii_lowercase().contains("mlx")) {
            "MLX"
        } else if fmts.has_safetensors {
            "Safetensors"
        } else if fmts.has_onnx {
            "ONNX"
        } else if !fmts.pickle_files.is_empty() {
            "Pickle"
        } else {
            "Safetensors"
        };

        let (security, security_detail) = if !fmts.pickle_files.is_empty() {
            let sample = fmts.pickle_files.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
            let extra = if fmts.has_safetensors { " (safetensors also present)" } else { "" };
            (
                "warning".to_string(),
                format!("Contains Python pickle weights ({sample}{extra}) which can run arbitrary code when loaded."),
            )
        } else {
            ("safe".to_string(), String::new())
        };

        let abs = fs::canonicalize(&path).unwrap_or(path.clone());
        let mod_ms = if newest > 0 { newest } else { modified_ms(&path) };
        entries.push(ModelEntry {
            id: format!("huggingface::{model_name}"),
            name: model_name.clone(),
            runtime: "huggingface".to_string(),
            runtime_name: "Hugging Face Hub".to_string(),
            path: abs.display().to_string(),
            display_path: display_path(&path, home),
            store_path: store_disp.clone(),
            store_abs_path: canon_root.display().to_string(),
            size_bytes,
            unique_bytes: size_bytes,
            files,
            format: format.to_string(),
            quantization: infer_quant_from_name(&model_name),
            parameter_size: String::new(),
            family: String::new(),
            running: false,
            vram_bytes: 0,
            modified_ms: mod_ms,
            security,
            security_detail,
            deletable: true,
            unloadable: false,
        });
    }

    if entries.is_empty() {
        return None;
    }

    Some((
        RuntimeSummary {
            id: "huggingface".to_string(),
            name: "Hugging Face Hub".to_string(),
            paths: vec![store_disp],
            abs_paths: vec![canon_root.display().to_string()],
            model_count: entries.len(),
            running_count: 0,
            total_bytes,
            running: false,
            api_port: None,
            orphan_blob_count: 0,
            orphan_blob_bytes: 0,
        },
        entries,
    ))
}

// ------------------------------------------------------------------ LM Studio, GPT4All, Jan, AgentTame

fn dedup_existing_dirs(candidates: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in candidates {
        if !p.is_dir() {
            continue;
        }
        let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if seen.insert(canon) {
            out.push(p);
        }
    }
    out
}

fn dir_has_mlx_or_safetensors(dir: &Path) -> Option<&'static str> {
    let mut has_st = false;
    let mut has_npz = false;
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let n = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if n.ends_with(".safetensors") {
            has_st = true;
        } else if n == "weights.npz" {
            has_npz = true;
        }
    }
    if has_npz {
        Some("MLX")
    } else if has_st {
        Some("Safetensors")
    } else {
        None
    }
}

fn scan_lmstudio(home: &Path, port: Option<u16>) -> Option<(RuntimeSummary, Vec<ModelEntry>)> {
    let roots = dedup_existing_dirs(vec![home.join(".lmstudio/models"), home.join(".cache/lm-studio/models")]);
    let mut loaded: HashSet<String> = HashSet::new();
    let mut api_running = false;
    if let Some(p) = port
        && let Some(v) = loopback_get_json(p, "/api/v0/models", Duration::from_millis(800))
    {
        api_running = true;
        for m in v["data"].as_array().into_iter().flatten() {
            if m["state"] == "loaded"
                && let Some(id) = m["id"].as_str()
            {
                loaded.insert(id.to_string());
            }
        }
    }
    if roots.is_empty() && !api_running {
        return None;
    }

    let mut entries = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut total_bytes = 0u64;
    let mut paths_disp = Vec::new();
    let mut abs_paths = Vec::new();

    for root in &roots {
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        let store_disp = display_path(root, home);
        paths_disp.push(store_disp.clone());
        abs_paths.push(canon_root.display().to_string());
        let (root_bytes, _, _) = dir_usage_no_symlinks(root);
        total_bytes = total_bytes.saturating_add(root_bytes);

        let mut stack = vec![(root.clone(), 4u8)];
        while let Some((dir, depth)) = stack.pop() {
            if dir != *root
                && let Some(fmt) = dir_has_mlx_or_safetensors(&dir)
            {
                let rel = dir.strip_prefix(root).unwrap_or(&dir).to_string_lossy().replace('\\', "/");
                let (sz, files, newest) = dir_usage_no_symlinks(&dir);
                let abs = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
                let is_running = loaded.iter().any(|id| rel.contains(id) || id.contains(&rel));
                let id = format!("lm-studio::{rel}");
                if seen_ids.insert(id.clone()) {
                    entries.push(ModelEntry {
                        id,
                        name: rel.clone(),
                        runtime: "lm-studio".to_string(),
                        runtime_name: "LM Studio".to_string(),
                        path: abs.display().to_string(),
                        display_path: display_path(&dir, home),
                        store_path: store_disp.clone(),
                        store_abs_path: canon_root.display().to_string(),
                        size_bytes: sz,
                        unique_bytes: sz,
                        files,
                        format: if rel.to_ascii_lowercase().contains("mlx") { "MLX".into() } else { fmt.into() },
                        quantization: infer_quant_from_name(&rel),
                        parameter_size: String::new(),
                        family: String::new(),
                        running: is_running,
                        vram_bytes: 0,
                        modified_ms: newest.max(modified_ms(&dir)),
                        security: "safe".to_string(),
                        security_detail: String::new(),
                        deletable: true,
                        unloadable: false,
                    });
                }
                continue;
            }
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for entry in rd.flatten() {
                let p = entry.path();
                let fname = entry.file_name().to_string_lossy().into_owned();
                if fname.starts_with('.') {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(&p) else { continue };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() && depth > 0 {
                    stack.push((p, depth - 1));
                } else if meta.is_file() && fname.to_ascii_lowercase().ends_with(".gguf") {
                    let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                    let abs = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                    let is_running = loaded.iter().any(|id| rel.contains(id) || id.contains(&fname));
                    let id = format!("lm-studio::{rel}");
                    if seen_ids.insert(id.clone()) {
                        entries.push(ModelEntry {
                            id,
                            name: rel.clone(),
                            runtime: "lm-studio".to_string(),
                            runtime_name: "LM Studio".to_string(),
                            path: abs.display().to_string(),
                            display_path: display_path(&p, home),
                            store_path: store_disp.clone(),
                            store_abs_path: canon_root.display().to_string(),
                            size_bytes: meta.len(),
                            unique_bytes: meta.len(),
                            files: 1,
                            format: "GGUF".to_string(),
                            quantization: infer_quant_from_name(&fname),
                            parameter_size: String::new(),
                            family: String::new(),
                            running: is_running,
                            vram_bytes: 0,
                            modified_ms: modified_ms(&p),
                            security: "safe".to_string(),
                            security_detail: String::new(),
                            deletable: true,
                            unloadable: false,
                        });
                    }
                }
            }
        }
    }

    if entries.is_empty() && !api_running {
        return None;
    }

    let running_count = entries.iter().filter(|m| m.running).count();
    Some((
        RuntimeSummary {
            id: "lm-studio".to_string(),
            name: "LM Studio".to_string(),
            paths: paths_disp,
            abs_paths,
            model_count: entries.len(),
            running_count,
            total_bytes,
            running: api_running,
            api_port: port,
            orphan_blob_count: 0,
            orphan_blob_bytes: 0,
        },
        entries,
    ))
}

fn scan_gpt4all(home: &Path) -> Option<(RuntimeSummary, Vec<ModelEntry>)> {
    let roots = dedup_existing_dirs(vec![
        home.join("Library/Application Support/nomic.ai/GPT4All"),
        home.join(".local/share/nomic.ai/GPT4All"),
        home.join("AppData/Local/nomic.ai/GPT4All"),
    ]);
    if roots.is_empty() {
        return None;
    }
    let mut entries = Vec::new();
    let mut total_bytes = 0u64;
    let mut paths_disp = Vec::new();
    let mut abs_paths = Vec::new();

    for root in &roots {
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        let store_disp = display_path(root, home);
        paths_disp.push(store_disp.clone());
        abs_paths.push(canon_root.display().to_string());
        for entry in fs::read_dir(root).into_iter().flatten().flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            let lower = fname.to_ascii_lowercase();
            if !(lower.ends_with(".gguf") || lower.ends_with(".bin")) {
                continue;
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else { continue };
            if !meta.is_file() || meta.file_type().is_symlink() {
                continue;
            }
            let abs = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            total_bytes = total_bytes.saturating_add(meta.len());
            entries.push(ModelEntry {
                id: format!("gpt4all::{fname}"),
                name: fname.clone(),
                runtime: "gpt4all".to_string(),
                runtime_name: "GPT4All".to_string(),
                path: abs.display().to_string(),
                display_path: display_path(&p, home),
                store_path: store_disp.clone(),
                store_abs_path: canon_root.display().to_string(),
                size_bytes: meta.len(),
                unique_bytes: meta.len(),
                files: 1,
                format: if lower.ends_with(".gguf") { "GGUF".into() } else { "BIN".into() },
                quantization: infer_quant_from_name(&fname),
                parameter_size: String::new(),
                family: String::new(),
                running: false,
                vram_bytes: 0,
                modified_ms: modified_ms(&p),
                security: "safe".to_string(),
                security_detail: String::new(),
                deletable: true,
                unloadable: false,
            });
        }
    }

    if entries.is_empty() {
        return None;
    }

    Some((
        RuntimeSummary {
            id: "gpt4all".to_string(),
            name: "GPT4All".to_string(),
            paths: paths_disp,
            abs_paths,
            model_count: entries.len(),
            running_count: 0,
            total_bytes,
            running: false,
            api_port: Some(4891),
            orphan_blob_count: 0,
            orphan_blob_bytes: 0,
        },
        entries,
    ))
}

fn scan_jan(home: &Path) -> Option<(RuntimeSummary, Vec<ModelEntry>)> {
    let roots = dedup_existing_dirs(vec![
        home.join("Library/Application Support/Jan/data/models"),
        home.join("jan/models"),
        home.join(".config/Jan/data/models"),
        home.join("AppData/Roaming/Jan/data/models"),
    ]);
    if roots.is_empty() {
        return None;
    }
    let mut entries = Vec::new();
    let mut total_bytes = 0u64;
    let mut paths_disp = Vec::new();
    let mut abs_paths = Vec::new();

    for root in &roots {
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        let store_disp = display_path(root, home);
        paths_disp.push(store_disp.clone());
        abs_paths.push(canon_root.display().to_string());
        for entry in fs::read_dir(root).into_iter().flatten().flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with('.') {
                continue;
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            let (sz, files, newest) = dir_usage_no_symlinks(&p);
            if sz == 0 {
                continue;
            }
            total_bytes = total_bytes.saturating_add(sz);
            let abs = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            entries.push(ModelEntry {
                id: format!("jan::{fname}"),
                name: fname.clone(),
                runtime: "jan".to_string(),
                runtime_name: "Jan".to_string(),
                path: abs.display().to_string(),
                display_path: display_path(&p, home),
                store_path: store_disp.clone(),
                store_abs_path: canon_root.display().to_string(),
                size_bytes: sz,
                unique_bytes: sz,
                files,
                format: "GGUF".to_string(),
                quantization: infer_quant_from_name(&fname),
                parameter_size: String::new(),
                family: String::new(),
                running: false,
                vram_bytes: 0,
                modified_ms: newest.max(modified_ms(&p)),
                security: "safe".to_string(),
                security_detail: String::new(),
                deletable: true,
                unloadable: false,
            });
        }
    }

    if entries.is_empty() {
        return None;
    }

    Some((
        RuntimeSummary {
            id: "jan".to_string(),
            name: "Jan".to_string(),
            paths: paths_disp,
            abs_paths,
            model_count: entries.len(),
            running_count: 0,
            total_bytes,
            running: false,
            api_port: Some(1337),
            orphan_blob_count: 0,
            orphan_blob_bytes: 0,
        },
        entries,
    ))
}

fn scan_agenttame(home: &Path, dirs: &[PathBuf]) -> Option<(RuntimeSummary, Vec<ModelEntry>)> {
    let valid_dirs = dedup_existing_dirs(dirs.to_vec());
    if valid_dirs.is_empty() {
        return None;
    }
    let mut entries = Vec::new();
    let mut seen_files = HashSet::new();
    let mut total_bytes = 0u64;
    let mut paths_disp = Vec::new();
    let mut abs_paths = Vec::new();

    for dir in &valid_dirs {
        let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
        let store_disp = display_path(dir, home);
        let mut dir_has_models = false;
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            let lower = fname.to_ascii_lowercase();
            let fmt = if lower.ends_with(".onnx") {
                "ONNX"
            } else if lower.ends_with(".gguf") {
                "GGUF"
            } else {
                continue;
            };
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else { continue };
            if !meta.is_file() || meta.file_type().is_symlink() {
                continue;
            }
            let abs = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if !seen_files.insert(abs.clone()) {
                continue;
            }
            dir_has_models = true;
            total_bytes = total_bytes.saturating_add(meta.len());
            entries.push(ModelEntry {
                id: format!("agenttame::{fname}"),
                name: fname,
                runtime: "agenttame".to_string(),
                runtime_name: "AgentTame Guardrails".to_string(),
                path: abs.display().to_string(),
                display_path: display_path(&p, home),
                store_path: store_disp.clone(),
                store_abs_path: canon_dir.display().to_string(),
                size_bytes: meta.len(),
                unique_bytes: meta.len(),
                files: 1,
                format: fmt.to_string(),
                quantization: String::new(),
                parameter_size: String::new(),
                family: "Prompt / Safety Classifier".to_string(),
                running: false,
                vram_bytes: 0,
                modified_ms: modified_ms(&p),
                security: "safe".to_string(),
                security_detail: String::new(),
                deletable: false,
                unloadable: false,
            });
        }
        if dir_has_models {
            paths_disp.push(store_disp);
            abs_paths.push(canon_dir.display().to_string());
        }
    }

    if entries.is_empty() {
        return None;
    }

    Some((
        RuntimeSummary {
            id: "agenttame".to_string(),
            name: "AgentTame Guardrails".to_string(),
            paths: paths_disp,
            abs_paths,
            model_count: entries.len(),
            running_count: 0,
            total_bytes,
            running: false,
            api_port: None,
            orphan_blob_count: 0,
            orphan_blob_bytes: 0,
        },
        entries,
    ))
}

// ------------------------------------------------------------------ management operations

/// Deletes a discovered model by its stable `id`, never trusting raw client filesystem paths.
pub fn delete_model(home: &Path, id: &str) -> Result<Value, String> {
    delete_model_with_ollama_port(home, id, Some(11434))
}

pub fn delete_model_with_ollama_port(home: &Path, id: &str, ollama_port: Option<u16>) -> Result<Value, String> {
    let mut prompt_dirs = vec![home.join(".agenttame/prompt-check")];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        prompt_dirs.push(dir.join("prompt-check"));
    }
    let inv = scan_with_options(home, ollama_port, Some(1234), &prompt_dirs);
    let model = inv
        .models
        .iter()
        .find(|m| m.id == id)
        .ok_or_else(|| format!("model {id:?} was not found"))?;
    if !model.deletable {
        return Err(format!("{} is a built-in governance model and cannot be deleted here", model.name));
    }

    if model.runtime == "ollama" {
        if let Some(port) = ollama_port
            && let Some(addr) = resolve_ollama_addr(port)
        {
            let (code, body) = loopback_json_request(
                addr,
                "DELETE",
                "/api/delete",
                &json!({"name": model.name}),
                Duration::from_secs(15),
            )?;
            if (200..300).contains(&code) {
                return Ok(json!({
                    "ok": true,
                    "deleted": model.name,
                    "freed_bytes": model.unique_bytes,
                    "method": "ollama_api",
                }));
            }
            if code != 404 {
                return Err(format!("Ollama refused delete (HTTP {code}): {body}"));
            }
        }
        // Offline Ollama manifest + orphan blob cleanup.
        let root = ollama_root(home);
        let manifests_root = fs::canonicalize(root.join("manifests"))
            .map_err(|e| format!("Ollama manifests folder not accessible: {e}"))?;
        let target = fs::canonicalize(&model.path)
            .map_err(|e| format!("manifest not found: {e}"))?;
        if !target.starts_with(&manifests_root) || target == manifests_root {
            return Err("refusing to delete outside Ollama manifests directory".into());
        }
        fs::remove_file(&target).map_err(|e| format!("could not delete manifest: {e}"))?;
        // Prune empty parent directories up to `manifests_root`.
        let mut parent = target.parent();
        while let Some(dir) = parent {
            if dir == manifests_root {
                break;
            }
            if fs::remove_dir(dir).is_err() {
                break;
            }
            parent = dir.parent();
        }
        let (_, freed_blobs) = prune_ollama_blobs_in(&root)?;
        return Ok(json!({
            "ok": true,
            "deleted": model.name,
            "freed_bytes": freed_blobs.max(model.unique_bytes),
            "method": "filesystem",
        }));
    }

    let store_root = fs::canonicalize(&model.store_abs_path)
        .map_err(|e| format!("store folder not accessible: {e}"))?;
    let target = fs::canonicalize(&model.path)
        .map_err(|e| format!("model path not found: {e}"))?;
    if !target.starts_with(&store_root) || target == store_root {
        return Err("refusing to delete outside the runtime's model directory".into());
    }
    let meta = fs::symlink_metadata(&target).map_err(|e| format!("cannot inspect {}: {e}", target.display()))?;
    if meta.is_dir() {
        fs::remove_dir_all(&target).map_err(|e| format!("could not delete folder: {e}"))?;
    } else {
        fs::remove_file(&target).map_err(|e| format!("could not delete file: {e}"))?;
    }
    if model.runtime == "huggingface"
        && let Some(dir_name) = target.file_name()
    {
        let lock_dir = store_root.join(".locks").join(dir_name);
        if lock_dir.is_dir() {
            let _ = fs::remove_dir_all(&lock_dir);
        }
    }
    Ok(json!({
        "ok": true,
        "deleted": model.name,
        "freed_bytes": model.unique_bytes,
        "method": "filesystem",
    }))
}

/// Unloads a running Ollama model from memory (`keep_alive: 0`).
pub fn unload_model(home: &Path, id: &str) -> Result<Value, String> {
    unload_model_with_ollama_port(home, id, 11434)
}

pub fn unload_model_with_ollama_port(home: &Path, id: &str, ollama_port: u16) -> Result<Value, String> {
    let inv = scan_with_options(home, Some(ollama_port), None, &[]);
    let model = inv
        .models
        .iter()
        .find(|m| m.id == id)
        .ok_or_else(|| format!("model {id:?} was not found"))?;
    if model.runtime != "ollama" {
        return Err("unloading from memory is currently supported for Ollama models only".into());
    }
    let addr = resolve_ollama_addr(ollama_port)
        .ok_or_else(|| "Ollama is not running on this device".to_string())?;
    let (code, body) = loopback_json_request(
        addr,
        "POST",
        "/api/generate",
        &json!({"model": model.name, "keep_alive": 0}),
        Duration::from_secs(10),
    )?;
    if !(200..300).contains(&code) {
        return Err(format!("Ollama failed to unload {} (HTTP {code}): {body}", model.name));
    }
    Ok(json!({"ok": true, "unloaded": model.name}))
}

/// Deletes unreferenced `sha256-<64-hex>` blobs in Ollama's `blobs/` directory.
pub fn prune_orphan_blobs(home: &Path) -> Result<Value, String> {
    let root = ollama_root(home);
    let (removed_count, freed_bytes) = prune_ollama_blobs_in(&root)?;
    Ok(json!({
        "ok": true,
        "removed_count": removed_count,
        "freed_bytes": freed_bytes,
    }))
}

fn prune_ollama_blobs_in(root: &Path) -> Result<(usize, u64), String> {
    let manifests = collect_ollama_manifests(root);
    let mut referenced = HashSet::new();
    for m in manifests {
        for (blob, _) in m.blobs {
            referenced.insert(blob);
        }
    }
    let blobs_dir = root.join("blobs");
    if !blobs_dir.is_dir() {
        return Ok((0, 0));
    }
    let mut removed = 0usize;
    let mut freed = 0u64;
    for entry in fs::read_dir(&blobs_dir).map_err(|e| format!("{}: {e}", blobs_dir.display()))?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_sha256_blob_filename(&name) || referenced.contains(&name) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if !meta.is_file() || meta.file_type().is_symlink() {
            continue;
        }
        let sz = meta.len();
        if fs::remove_file(&path).is_ok() {
            removed += 1;
            freed = freed.saturating_add(sz);
        }
    }
    Ok((removed, freed))
}

/// Resolves a verified local path to reveal in the file manager for a model `id` or `runtime` store.
pub fn resolve_reveal_path(home: &Path, id: Option<&str>, runtime: Option<&str>, extra_prompt_dirs: &[PathBuf]) -> Result<PathBuf, String> {
    let mut dirs = vec![home.join(".agenttame/prompt-check")];
    dirs.extend(extra_prompt_dirs.iter().cloned());
    let inv = scan_with_options(home, Some(11434), Some(1234), &dirs);
    if let Some(mid) = id.filter(|s| !s.is_empty()) {
        let m = inv.models.iter().find(|m| m.id == mid).ok_or_else(|| format!("model {mid:?} not found"))?;
        let p = PathBuf::from(&m.path);
        return if p.exists() { Ok(p) } else { Ok(PathBuf::from(&m.store_abs_path)) };
    }
    if let Some(rid) = runtime.filter(|s| !s.is_empty()) {
        let rt = inv.runtimes.iter().find(|r| r.id == rid).ok_or_else(|| format!("runtime {rid:?} not found"))?;
        if let Some(p) = rt.abs_paths.iter().map(PathBuf::from).find(|p| p.exists()) {
            return Ok(p);
        }
        return Err(format!("no storage folder found for {}", rt.name));
    }
    Err("specify a model id or runtime".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tame-models-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn huggingface_skips_symlinks_detects_pickles_and_deletes_safely() {
        let home = temp_home("hf");
        let hub = home.join(".cache/huggingface/hub");
        let safe_repo = hub.join("models--Qwen--Qwen2.5-0.5B");
        let safe_blobs = safe_repo.join("blobs");
        let safe_snaps = safe_repo.join("snapshots/rev1");
        fs::create_dir_all(&safe_blobs).unwrap();
        fs::create_dir_all(&safe_snaps).unwrap();
        fs::create_dir_all(hub.join(".locks/models--Qwen--Qwen2.5-0.5B")).unwrap();

        let blob_file = safe_blobs.join("abc123");
        fs::write(&blob_file, vec![0u8; 4096]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("../../blobs/abc123", safe_snaps.join("model.safetensors")).unwrap();
        #[cfg(not(unix))]
        fs::write(safe_snaps.join("model.safetensors"), vec![0u8; 4096]).unwrap();

        let pkl_repo = hub.join("models--org--pickled");
        fs::create_dir_all(pkl_repo.join("blobs")).unwrap();
        fs::create_dir_all(pkl_repo.join("snapshots/rev1")).unwrap();
        fs::write(pkl_repo.join("blobs/def456"), vec![1u8; 1024]).unwrap();
        fs::write(pkl_repo.join("snapshots/rev1/pytorch_model.bin"), b"pkl").unwrap();

        // Force env isolation: use explicit test path only when HF env vars aren't overriding, or check via direct scan when unset.
        // Note: if user has HF_HUB_CACHE set in env, test helper checks; here we only run HF env if unset.
        if std::env::var_os("HF_HUB_CACHE").is_none() && std::env::var_os("HF_HOME").is_none() {
            let inv = scan_with_options(&home, None, None, &[]);
            assert_eq!(inv.models.len(), 2);
            let qwen = inv.models.iter().find(|m| m.name == "Qwen/Qwen2.5-0.5B").unwrap();
            // Symlink in snapshots must NOT double-count the 4096-byte blob!
            assert_eq!(qwen.size_bytes, 4096);
            assert_eq!(qwen.format, "Safetensors");
            assert_eq!(qwen.security, "safe");

            let pkl = inv.models.iter().find(|m| m.name == "org/pickled").unwrap();
            assert_eq!(pkl.security, "warning");
            assert!(pkl.security_detail.contains("pickle"));

            let res = delete_model_with_ollama_port(&home, &qwen.id, None).unwrap();
            assert_eq!(res["ok"], true);
            assert!(!safe_repo.exists());
            assert!(!hub.join(".locks/models--Qwen--Qwen2.5-0.5B").exists());
        }

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn ollama_offline_shared_blobs_orphan_prune_and_safe_delete() {
        if std::env::var_os("OLLAMA_MODELS").is_some() {
            return;
        }
        let home = temp_home("ollama-offline");
        let root = home.join(".ollama/models");
        let blobs = root.join("blobs");
        let m_dir = root.join("manifests/registry.ollama.ai/library/llama3");
        let m2_dir = root.join("manifests/registry.ollama.ai/library/qwen3");
        fs::create_dir_all(&blobs).unwrap();
        fs::create_dir_all(&m_dir).unwrap();
        fs::create_dir_all(&m2_dir).unwrap();

        let shared_hex = "a".repeat(64);
        let uniq1_hex = "b".repeat(64);
        let uniq2_hex = "c".repeat(64);
        let orphan_hex = "d".repeat(64);
        let partial_hex = format!("sha256-{}-partial", "e".repeat(64));

        fs::write(blobs.join(format!("sha256-{shared_hex}")), vec![0u8; 1000]).unwrap();
        fs::write(blobs.join(format!("sha256-{uniq1_hex}")), vec![0u8; 2000]).unwrap();
        fs::write(blobs.join(format!("sha256-{uniq2_hex}")), vec![0u8; 3000]).unwrap();
        fs::write(blobs.join(format!("sha256-{orphan_hex}")), vec![0u8; 500]).unwrap();
        fs::write(blobs.join(&partial_hex), vec![0u8; 123]).unwrap();

        let m1_json = json!({
            "config": {"digest": format!("sha256:{shared_hex}"), "size": 1000},
            "layers": [{"digest": format!("sha256:{uniq1_hex}"), "size": 2000}]
        });
        let m2_json = json!({
            "config": {"digest": format!("sha256:{shared_hex}"), "size": 1000},
            "layers": [{"digest": format!("sha256:{uniq2_hex}"), "size": 3000}]
        });
        fs::write(m_dir.join("8b"), m1_json.to_string()).unwrap();
        fs::write(m2_dir.join("4b-mlx"), m2_json.to_string()).unwrap();

        let inv = scan_with_options(&home, None, None, &[]);
        let rt = inv.runtimes.iter().find(|r| r.id == "ollama").unwrap();
        assert_eq!(rt.model_count, 2);
        assert_eq!(rt.orphan_blob_count, 1);
        assert_eq!(rt.orphan_blob_bytes, 500);
        // Total bytes on disk: 1000+2000+3000+500+123 + manifest sizes
        assert!(rt.total_bytes >= 6623 && rt.total_bytes < 7500, "unexpected total_bytes {}", rt.total_bytes);

        let llama = inv.models.iter().find(|m| m.name == "llama3:8b").unwrap();
        assert_eq!((llama.size_bytes, llama.unique_bytes, llama.format.as_str()), (3000, 2000, "GGUF"));
        let qwen = inv.models.iter().find(|m| m.name == "qwen3:4b-mlx").unwrap();
        assert_eq!((qwen.size_bytes, qwen.unique_bytes, qwen.format.as_str()), (4000, 3000, "MLX"));

        // Prune orphan blobs leaves partial & referenced blobs intact.
        let pruned = prune_orphan_blobs(&home).unwrap();
        assert_eq!(pruned["removed_count"], 1);
        assert_eq!(pruned["freed_bytes"], 500);
        assert!(!blobs.join(format!("sha256-{orphan_hex}")).exists());
        assert!(blobs.join(&partial_hex).exists());

        // Delete llama3:8b offline: removes manifest + uniq1, keeps shared_hex because qwen3 still uses it!
        let del = delete_model_with_ollama_port(&home, &llama.id, None).unwrap();
        assert_eq!(del["ok"], true);
        assert!(!m_dir.join("8b").exists());
        assert!(!blobs.join(format!("sha256-{uniq1_hex}")).exists());
        assert!(blobs.join(format!("sha256-{shared_hex}")).exists());
        assert!(blobs.join(format!("sha256-{uniq2_hex}")).exists());

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn ollama_live_api_scan_unload_and_delete() {
        if std::env::var_os("OLLAMA_MODELS").is_some() {
            return;
        }
        let home = temp_home("ollama-api");
        let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let calls_srv = Arc::clone(&calls);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let mut reader = BufReader::new(&conn);
                let mut req_line = String::new();
                let _ = reader.read_line(&mut req_line);
                let mut content_len = 0usize;
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body_buf = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body_buf);
                }
                let req_body = String::from_utf8_lossy(&body_buf).to_string();
                let target = req_line.split_whitespace().nth(1).unwrap_or("/");
                let method = req_line.split_whitespace().next().unwrap_or("GET");
                calls_srv.lock().unwrap().push(format!("{method} {target} {req_body}"));

                let (status, resp_body) = if target == "/api/tags" {
                    (
                        "200 OK",
                        r#"{"models":[{"name":"gemma4:26b","size":16000000000,"modified_at":"2026-11-05T15:00:00Z","details":{"format":"gguf","family":"gemma","parameter_size":"26B","quantization_level":"Q4_K_M"}}]}"#,
                    )
                } else if target == "/api/ps" {
                    ("200 OK", r#"{"models":[{"name":"gemma4:26b","size_vram":15000000000}]}"#)
                } else if method == "POST" && target == "/api/generate" {
                    ("200 OK", r#"{"done":true}"#)
                } else if method == "DELETE" && target == "/api/delete" {
                    ("200 OK", r#"{"status":"success"}"#)
                } else {
                    ("404 Not Found", "{}")
                };
                let _ = write!(
                    &conn,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
            }
        });

        let inv = scan_with_options(&home, Some(port), None, &[]);
        assert_eq!(inv.models.len(), 1);
        let m = &inv.models[0];
        assert!(m.running && m.unloadable);
        assert_eq!(m.vram_bytes, 15_000_000_000);
        assert_eq!(m.quantization, "Q4_K_M");
        assert_eq!(m.parameter_size, "26B");

        let unloaded = unload_model_with_ollama_port(&home, &m.id, port).unwrap();
        assert_eq!(unloaded["unloaded"], "gemma4:26b");

        let deleted = delete_model_with_ollama_port(&home, &m.id, Some(port)).unwrap();
        assert_eq!(deleted["method"], "ollama_api");

        let seen = calls.lock().unwrap().join("\n");
        assert!(seen.contains("POST /api/generate") && seen.contains("\"keep_alive\":0"), "{seen}");
        assert!(seen.contains("DELETE /api/delete") && seen.contains("gemma4:26b"), "{seen}");

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn refuses_unknown_and_builtin_model_deletion() {
        let home = temp_home("guard");
        let pc = home.join(".agenttame/prompt-check");
        fs::create_dir_all(&pc).unwrap();
        fs::write(pc.join("mini-jev.onnx"), b"onnx").unwrap();

        let inv = scan_with_options(&home, None, None, std::slice::from_ref(&pc));
        let builtin = inv.models.iter().find(|m| m.runtime == "agenttame").unwrap();
        assert!(!builtin.deletable);
        assert!(delete_model_with_ollama_port(&home, &builtin.id, None).is_err());
        assert!(delete_model_with_ollama_port(&home, "huggingface::does-not-exist", None).is_err());

        let _ = fs::remove_dir_all(&home);
    }
}
