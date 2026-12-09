<div align="center">

# AgentTame Desk

**A free, open-source AI safety app that lets you see and control what coding assistants, AI plugins, and local models do on your computer—before secrets leak or risky commands run.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/badge/Release-v0.1.2-success.svg)](https://github.com/rcwkan/agenttame-desk/releases)
[![Website](https://img.shields.io/badge/Website-agenttame.makecade.com-25c6d8.svg)](https://agenttame.makecade.com/)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](https://github.com/rcwkan/agenttame-desk/releases)

[**Download**](#-download--install) · [**Quick start**](#-quick-start) · [**Features**](#-features) · [**Manage AI**](#-manage-ai-models-mcp--skills) · [**Uninstall**](#-complete-uninstall) · [**Build from source**](#-build-from-source) · [**Website**](https://agenttame.makecade.com/)

</div>

---

## 🛡️ What is AgentTame Desk?

AgentTame Desk sits quietly between your installed AI tools and your files, terminal, and network. Start safely in **Observe only** mode to see everything your AI assistants touch, or turn on blocking with one click—all running locally on your own machine with no account or cloud dependency.

* 🔒 **Your data stays yours.** Activity logs, preferences, canary honeytokens, and security checks stay on your computer in `~/.agenttame/`. No cloud account, no subscription, no lock-in.
* 👀 **Auto-discover 50+ AI tools.** Finds Claude Code, Cursor, Codex, Windsurf, Gemini CLI, Google Antigravity, GitHub Copilot, OpenClaw, Hermes, Ollama, LM Studio, and more automatically.
* 🧠 **Manage local AI models & disk space.** See every downloaded model across Ollama, Hugging Face Hub, LM Studio, GPT4All, and Jan with storage charts, active RAM/VRAM usage, unload, delete, and orphan blob cleanup.
* 🔌 **Control MCP servers & skills.** Approve or block MCP servers and add-on skills, wrap stdio servers with schema pinning, review trust & poisoning signals, and preview external repository links safely.
* 📊 **Edit policies inline & export proof.** Update MCP approval states and skill statuses right inside **Reports → Monitoring**, and export signed offline HTML, CSV, JSON, or OCSF reports.
* ⏸️ **One-click approvals & kill switch.** Allow a flagged command once or for your session, or hit the emergency Kill Switch anytime to pause AI tool execution immediately.
* 🧹 **Clean, complete uninstall.** Revert AI hooks and MCP wrappers, stop services, and remove everything anytime from inside the app or CLI.

> [!NOTE]
> This repository is published as a standalone open-source distribution; open issues and PRs here.

---

## ⬇️ Download & Install

Download the latest release from the [Releases page](https://github.com/rcwkan/agenttame-desk/releases/latest):

| System | Download |
| :--- | :--- |
| **macOS** (Apple Silicon `.pkg`, Recommended) | `AgentTame-Desk-<version>-macos-arm64.pkg` |
| **macOS** (Apple Silicon `.dmg`, Drag-and-drop) | `AgentTame-Desk-<version>-macos-arm64.dmg` |
| **macOS** (Portable `.tar.gz` + `install.sh`) | `agenttame-desk-<version>-macos-arm64.tar.gz` |
| **Linux** Debian / Ubuntu (`.deb`) | `agenttame-desk_<version>_amd64.deb` |
| **Linux** any distribution (`.tar.gz` + `install.sh`) | `agenttame-desk-<version>-linux-x86_64.tar.gz` |

### One-command terminal install (macOS & Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/rcwkan/agenttame-desk/main/scripts/install_desk.sh | bash
```

### Installing on macOS

1. **Recommended (`.pkg`):** Download `AgentTame-Desk-<version>-macos-arm64.pkg` and open it (or run `sudo installer -pkg AgentTame-Desk-*.pkg -target /`) to install `/Applications/AgentTame Desk.app` and CLI links (`tame`, `tamed`, `tamehub`, `agenttame-desk`) in `/usr/local/bin`.
2. **Drag-and-drop (`.dmg`):** Open the disk image and drag **AgentTame Desk.app** into **Applications**.
3. If macOS Gatekeeper warns on first launch of an ad-hoc signed build, Right-click the app → **Open**, or run:
   ```bash
   xattr -dr com.apple.quarantine "/Applications/AgentTame Desk.app"
   ```

> [!NOTE]
> Don't choose **Move to Trash** on an ad-hoc Gatekeeper warning. Use Right-click → **Open** or the `xattr` command above instead.

### Installing on Linux

- **Debian / Ubuntu (`.deb`):** `sudo apt install ./agenttame-desk_<version>_amd64.deb`
- **Portable `.tar.gz` (any distro):**
  ```bash
  tar -xzf agenttame-desk-*.tar.gz && cd agenttame-desk-*
  ./install.sh                  # User install (~/.local/bin + desktop entry)
  # or: sudo ./install.sh --system   # System-wide (/usr/local/bin)
  ```
- **Desktop libraries (non-`.deb` distros):** install WebKitGTK 4.1 + GTK 3 (`libwebkit2gtk-4.1-0 libgtk-3-0` on Debian/Ubuntu, `webkit2gtk4.1 gtk3` on Fedora/Arch).

### Checking your download (optional)

Each release includes `SHA256SUMS.txt` (verified automatically by the in-app updater too):

```bash
# macOS
shasum -a 256 AgentTame-Desk-0.1.2-macos-arm64.pkg

# Linux
sha256sum -c SHA256SUMS.txt
```

---

## 🚀 Quick Start

1. **Launch AgentTame Desk** from Applications, your Linux app menu, or by running `agenttame-desk`.
2. **Choose safe starting defaults** in the First-Run dialog:
   - **Enforcement:** defaults to **Observe only** (records activity without blocking while you evaluate).
   - **Default level:** defaults to **Audit**.
   - **Prompt check (`mini-Jev`):** defaults to **Off** (turn on anytime in Settings).
3. **Connect your AI tools.** Toggle installed assistants right in the UI or run `tame setup` in Terminal.
4. **Explore Manage AI & Reports.** Free disk space from unused local models, review MCP servers and skills, update policies inline in **Reports → Monitoring**, or check for updates under **Settings → About**.

---

## ✨ Features

### Secret & credential protection

- **Credential vaults locked down:** Blocks reads from `~/.aws/credentials`, `~/.ssh`, `~/.kube/config`, Keychain files, and browser cookies.
- **DLP & obfuscation defense:** Scans for 65+ secret and PII patterns even when hidden behind `sh -c`, Base64, Hex, or Unicode tags.
- **Toxic chain & decoy detection:** Flags multi-step read-secret-then-upload patterns and plants canary honeytokens to catch tampering early.
- **Optional on-device prompt check:** Screen prompts locally with `mini-Jev` ONNX inference without sending prompts to external APIs.

### Reporting, approvals & updates

- **Explainable decisions:** Inspect exact rule triggers, signal scores, and redacted arguments in **Logs**; allow once or for your session in one click.
- **Inline policy edits:** Update MCP server **Approved** states and skill **Status** directly inside **Reports → Monitoring**.
- **Tamper-proof exports:** Every decision is hash-chained (`SHA-256`) and signed (`ECDSA P-256`). Export standalone HTML, CSV, JSON, or OCSF reports anytime.
- **In-app release updater:** Check GitHub Releases under **Settings → About**, read release notes, verify `SHA256SUMS.txt`, and launch native installers.

---

## 🧠 Manage AI: Models, MCP & Skills

Open the **Manage AI** workspace tab to audit and clean up every AI runtime, plugin, and add-on on your machine:

| Area | What you can manage |
| :--- | :--- |
| **Local Models & Storage** | Scans **Ollama**, **Hugging Face Hub**, **LM Studio**, **GPT4All**, **Jan**, and **Guardrails**; shows storage breakdown charts, disk paths, active RAM/VRAM status, active model unload, pickle weight alerts, safe single/batch deletion, and one-click **orphan Ollama blob cleanup**. |
| **MCP Servers** | Toggle servers on/off, assign policy (`Approved`, `Not approved`, `Ask every time`, `Blocked`), view trust scores, **wrap/unwrap** stdio servers through `tame mcp-shim` (schema pinning + rug-pull protection), reveal config files, or remove entries. |
| **Add-On Skills** | Review trust scores, provenance, and prompt-poisoning signals; inspect **external repository URLs** behind a safety warning dialog; install curated skills from **Trusted Sources**; export `.zip` backups; or delete user skills. |

---

## 🗑️ Complete Uninstall

AgentTame Desk cleanly reverts every hook, MCP wrapper, Ollama proxy, disabled item, LaunchAgent, and local file it created:

- **In the Desktop App:** Go to **Settings → Service → Uninstall AgentTame Desk** (requires typing `UNINSTALL`).
- **From CLI:**
  ```bash
  tame uninstall --dry-run    # preview everything that will be reverted or removed
  tame uninstall              # complete uninstall (supports --keep-data / --keep-app)
  ```
- **From Archive or Installer Script:**
  ```bash
  ./uninstall.sh              # inside extracted .tar.gz archive
  # or:
  ./scripts/uninstall_desk.sh
  # or remote script (add --purge to remove ~/.agenttame too):
  curl -fsSL https://raw.githubusercontent.com/rcwkan/agenttame-desk/main/scripts/install_desk.sh | bash -s -- --uninstall --purge
  ```
- **Debian / Ubuntu `.deb`:** `sudo apt remove agenttame-desk` (run `tame uninstall --keep-app` beforehand to clean hooks and `~/.agenttame`).

---

## 🛠️ Build from Source & Technical Reference

### Repository Structure

- `desk/` — Rust workspace (`tame`, `tame-desktop`, `tame-macos`, `tame-linux`, `tame-windows`), autonomous agent integrations (`integrations/openclaw`, `integrations/hermes`), and `scripts/export_minijev_onnx.py`.
- `shared/` — Canonical Rego policy (`shared/policy/{toolcall.rego,data.json}`) and shared Rust modules (`shared/rust/`).
- `scripts/` — Build, daemon, installer/uninstaller, packaging, and hook verification scripts.

### Key CLI Commands (`tame`)

```bash
tame version                             # print version
tame status                              # daemon, policy, settings & agents as JSON
tame setup [--remove] [AGENT...]         # connect or disconnect hooks (or `ollama`)
tame setup --wrap-mcp | --unwrap-mcp     # wrap/unwrap stdio MCP servers through tame mcp-shim
tame mcp-shim --server ID -- CMD...      # L2 stdio MCP security gateway
tame verify <decisions.jsonl>            # offline SHA-256 chain & ECDSA P-256 verification
tame report --html [--out report.html]   # standalone offline evidence report
tame kill-switch <on|off|status>         # emergency fail-closed kill switch
tame eval                                # SHADE-Arena red-team evaluation benchmark
tame diagnostics [--out bundle.json]     # DLP-redacted diagnostic bundle
tame uninstall [--dry-run] [--yes]       # complete uninstaller
```

### Channel v2 Hub Security

When linked to an AgentTame Hub, Desk uses single-use enrollment tokens (`<origin>#<hub_pubkey>#<token>`), binds a Hub-signed `DeviceCert` to its ECDSA P-256 key (`receipt.pk8` / `device.pk8`), seals `/v1/*` telemetry and skill payloads end-to-end with ephemeral P-256 ECDH + HKDF-SHA256 + AES-256-GCM (`aes256gcm-v2`), and verifies `x-tame-control-sig` before trusting remote kill switches or collections. Plain `http://` is restricted to loopback unless `allow_insecure_http` or `TAME_ALLOW_INSECURE_HTTP=1` is set.

### Build, Test & Package

```bash
./scripts/build.sh                           # build binaries & desktop app
./scripts/run_desk.sh                        # launch AgentTame Desk from source
./scripts/package_desk_installers.sh         # output .pkg, .dmg, .deb, .tar.gz + SHA256SUMS
./scripts/test_hooks.sh                      # automated hook verification suite
NO_PROXY=127.0.0.1,localhost cargo test --manifest-path desk/Cargo.toml
```

See [desk/README.md](desk/README.md) for full architecture and policy details.

---

## 📄 License

AgentTame Desk is licensed under the **Apache License 2.0 (`Apache-2.0`)** — see [LICENSE](LICENSE).
