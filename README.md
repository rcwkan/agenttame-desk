# AgentTame Desk

**Website:** https://agenttame.makecade.com/

**AgentTame Desk** is the native workstation app (`AgentTame Desk.app` / `agenttame-desk`), local daemon (`tamed`), and fast hook shim (`tame`) that lets you see and control what coding assistants, AI plugins, and local models do on your computer—on macOS, Linux, and Windows.

> This repository is published as a standalone open-source distribution; open issues and PRs here.

---

## What You Can Do with AgentTame Desk

- **See Every AI Tool on Your Machine:** Automatically discovers AI coding assistants (Claude Code, Cursor, Codex, Windsurf, Gemini CLI, Google Antigravity, GitHub Copilot, Aider, OpenClaw, Hermes) and local runtimes, starting in safe **Observe only** mode so nothing is blocked while you inspect activity.
- **Manage AI Workspace (Models, MCP Servers & Skills):**
  - **Local AI Models & Storage:** List every local model across Ollama, Hugging Face Hub, LM Studio, GPT4All, Jan, and Guardrails with interactive storage breakdown charts, exact paths on disk, active RAM/VRAM status, active model unload, single/batch deletion, unsafe pickle alerts, and one-click orphan Ollama blob cleanup.
  - **MCP Server Management:** Approve, require approval (`Ask every time`), or block servers; wrap/unwrap stdio servers through `tame mcp-shim` (tool schema pinning + DLP/injection screening); open config locations; or remove entries cleanly.
  - **Skills Management:** Audit trust scores, provenance, and prompt-poisoning signals; inspect external repository links behind an external-URL safety warning modal; install curated skills from Trusted Sources; export `.zip` archives; or remove user skills.
- **Inline Policy Updates from Reports:** Change MCP server **Approved** status and skill **Status** directly inside **Reports → Monitoring**, and export offline HTML, CSV, JSON, or OCSF reports.
- **Protect Secrets & Catch Prompt Injections:** Blocks access to credential stores (`~/.aws`, `~/.ssh`, Keychain, cookies), redacts 65+ secret patterns, detects obfuscated shell wrappers and toxic exfiltration chains, plants canary honeytokens, and optionally runs local `mini-Jev` ONNX prompt screening.
- **One-Click Approvals, Kill Switch & Clean Uninstall:** Approve sensitive steps once or for a session, trigger an instant Kill Switch, check for signed GitHub release updates under **Settings → About**, or completely uninstall Desk anytime from inside the app or CLI.

---

## Easy Install (macOS & Linux)

Download packages from the [Releases](https://github.com/rcwkan/agenttame-desk/releases) page, or use the one-command terminal installer below.

### macOS (Apple Silicon)

- **Option 1 — `.pkg` Installer (Recommended):**
  Download `AgentTame-Desk-<version>-macos-arm64.pkg` and double-click it (or run `sudo installer -pkg AgentTame-Desk-*.pkg -target /`).
  Installs `/Applications/AgentTame Desk.app` and links `tame`, `tamed`, `tamehub`, and `agenttame-desk` into `/usr/local/bin`.

- **Option 2 — `.dmg` Disk Image (Drag-and-Drop):**
  Download `AgentTame-Desk-<version>-macos-arm64.dmg`, open it, and drag **AgentTame Desk.app** into **Applications**.
  *(If macOS Gatekeeper warns on first launch of an ad-hoc signed release, Right-click the app → **Open**, or run:)*
  ```bash
  xattr -dr com.apple.quarantine "/Applications/AgentTame Desk.app"
  ```

- **Option 3 — One-Command Terminal Installer (or Portable `.tar.gz`):**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/rcwkan/agenttame-desk/main/scripts/install_desk.sh | bash
  ```
  Or offline from `agenttame-desk-<version>-macos-arm64.tar.gz`:
  ```bash
  tar -xzf agenttame-desk-*.tar.gz && cd agenttame-desk-* && ./install.sh
  ```

### Linux (x86_64)

- **Option 1 — Debian / Ubuntu (`.deb`):**
  ```bash
  sudo apt install ./agenttame-desk_<version>_amd64.deb
  ```
  Installs binaries into `/usr/bin/`, a desktop launcher entry, icons, and GTK/WebKitGTK runtime dependencies.

- **Option 2 — Universal Archive (`.tar.gz`, any distro):**
  ```bash
  tar -xzf agenttame-desk-*.tar.gz && cd agenttame-desk-*
  ./install.sh            # User install (~/.local/bin + desktop entry)
  # or: sudo ./install.sh --system   # System-wide (/usr/local/bin)
  ```

- **Option 3 — One-Command Terminal Installer:**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/rcwkan/agenttame-desk/main/scripts/install_desk.sh | bash
  ```

- **Desktop runtime libraries (non-`.deb` distros):**
  - Debian / Ubuntu: `sudo apt install libwebkit2gtk-4.1-0 libgtk-3-0`
  - Fedora: `sudo dnf install webkit2gtk4.1 gtk3`
  - Arch: `sudo pacman -S webkit2gtk-4.1 gtk3`

---

## User Guide: First Launch & Daily Workflow

1. **Launch AgentTame Desk** from Applications, your Linux app menu, or by running `agenttame-desk`.
2. **First-Run Setup:** Pick your initial defaults:
   - **Enforcement:** defaults to **Observe only** (records decisions without blocking tools while you evaluate).
   - **Default level:** defaults to **Audit**.
   - **Prompt check (`mini-Jev`):** defaults to **Off** (toggle anytime in Settings).
3. **Connect Your AI Agents:** Toggle agents in the UI or run `tame setup` in Terminal.
4. **Manage Models, MCP & Skills:** Use the **Manage AI** tab to review storage usage, unload or delete unused models, prune orphan Ollama blobs, manage MCP approvals/wrappers, and review skills.
5. **Check Updates & Uninstall:** Open **Settings → About** to review GitHub Releases with SHA-256 verification.

### Complete Uninstall

You can remove AgentTame Desk cleanly (disconnecting AI hooks, unwrapping stdio MCP configs, restoring disabled items, stopping LaunchAgents/daemons, deleting `~/.agenttame`, and removing installed binaries/app bundles):

- **In the Desktop App:** **Settings → Service → Uninstall AgentTame Desk** (requires typing `UNINSTALL`).
- **From CLI:**
  ```bash
  tame uninstall --dry-run    # preview what will be removed
  tame uninstall              # interactive complete uninstall (or --keep-data / --keep-app)
  ```
- **From Archive / Repo Scripts:**
  ```bash
  ./uninstall.sh              # inside extracted .tar.gz archive
  # or:
  ./scripts/uninstall_desk.sh
  # or uninstall via remote installer script (add --purge to also delete ~/.agenttame):
  curl -fsSL https://raw.githubusercontent.com/rcwkan/agenttame-desk/main/scripts/install_desk.sh | bash -s -- --uninstall --purge
  ```
- **Debian / Ubuntu `.deb`:** `sudo apt remove agenttame-desk` (run `tame uninstall --keep-app` beforehand to disconnect hooks and clean `~/.agenttame`).

---

## Technical Reference & Build from Source

### Structure

- `desk/` — Rust workspace (`tame`, `tame-desktop`, `tame-macos`, `tame-linux`, `tame-windows`), autonomous agent integrations (`integrations/openclaw`, `integrations/hermes`), and `scripts/export_minijev_onnx.py`.
- `shared/` — Canonical Rego policy (`shared/policy/{toolcall.rego,data.json}`) and shared Rust governance modules (`shared/rust/`).
- `scripts/` — Build, daemon, desktop installer/uninstaller, packaging, and hook verification scripts.

### Channel v2 Hub Security

AgentTame Desk links to **AgentTame Hub** with single-use enrollment tokens (`<origin>#<hub_pubkey>#<token>`), receives a Hub-signed `DeviceCert` bound to the workstation's ECDSA P-256 key (`receipt.pk8` / `device.pk8`), signs every `/v1/*` request, seals telemetry and collected skill payloads end-to-end with ECDH P-256 + HKDF-SHA256 + AES-256-GCM (`aes256gcm-v2`), and verifies `x-tame-control-sig` before trusting kill switches or collection orders. Plain `http://` is limited to loopback unless `allow_insecure_http` or `TAME_ALLOW_INSECURE_HTTP=1` is set.

### Build, Test & Package Installers

```bash
# Verify CLI and daemon status
tame version
tame status

# Build binaries and desktop app
./scripts/build.sh

# Build native installers (.pkg, .dmg, .deb, .tar.gz + SHA256SUMS-*.txt) into dist/installers/v<version>/
./scripts/package_desk_installers.sh

# Launch the AgentTame Desk desktop app from source
./scripts/run_desk.sh

# Run automated hook verification (private daemon)
./scripts/test_hooks.sh

# Run full Rust test suite
NO_PROXY=127.0.0.1,localhost cargo test --manifest-path desk/Cargo.toml
```

See [desk/README.md](desk/README.md) for detailed CLI, policy, and daemon documentation.

## License

AgentTame Desk is licensed under the **Apache License 2.0 (`Apache-2.0`)** — see [LICENSE](LICENSE).
