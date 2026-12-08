# AgentTame Desk

**AgentTame Desk** is the workstation runtime AI governance agent (`AgentTame Desk.app` / `agenttame-desk`, local daemon `tamed`, and hook shim `tame`) for macOS, Linux, and Windows.

**Website:** https://agenttame.pages.dev/

> This repository is published from a private primary; open issues and PRs here.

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

### First Launch & Initial Setup

1. Launch **AgentTame Desk** from Applications, your Linux app menu, or by running `agenttame-desk`.
2. On a fresh standalone setup, a **First-Run Setup** dialog prompts you for initial defaults:
   - **Enforcement:** defaults to **Observe only** (records decisions without blocking your AI tools while you evaluate).
   - **Default level:** defaults to **Audit** (monitors tool calls safely).
   - **Prompt check (mini-Jev):** defaults to **Off** (enable anytime in Settings).
3. Click **Save & Start**, then connect your installed AI coding agents (Claude Code, Cursor, Windsurf, Gemini CLI, etc.) in the app or run:
   ```bash
   tame setup --all
   ```

### Verify & Uninstall

```bash
# Verify CLI and daemon status
tame version
tame status
```

- **Uninstall (`.tar.gz` / script install):**
  ```bash
  ./uninstall.sh
  # or:
  curl -fsSL https://raw.githubusercontent.com/rcwkan/agenttame-desk/main/scripts/install_desk.sh | bash -s -- --uninstall
  ```
- **Uninstall (`.deb`):** `sudo apt remove agenttame-desk`
- Your local configuration and audit history in `~/.agenttame/` are preserved on uninstall unless removed manually.

### Build Installers from Source

```bash
./scripts/package_desk_installers.sh
# Outputs packages + SHA256SUMS-*.txt to dist/installers/v<version>/
```

## Structure

- `desk/` — Rust workspace (`tame`, `tame-desktop`, `tame-macos`, `tame-linux`, `tame-windows`), autonomous agent integrations (`integrations/openclaw`, `integrations/hermes`), and `scripts/export_minijev_onnx.py`.
- `shared/` — Canonical Rego policy (`shared/policy/{toolcall.rego,data.json}`) and shared Rust governance modules (`shared/rust/`).
- `scripts/` — Build, daemon, desktop packaging, and hook verification scripts.

## Channel v2 Hub Security

AgentTame Desk links to **AgentTame Hub** with single-use enrollment tokens (`<origin>#<hub_pubkey>#<token>`), receives a Hub-signed `DeviceCert` bound to the workstation's ECDSA P-256 key (`receipt.pk8` / `device.pk8`), signs every `/v1/*` request, seals telemetry and collected skill payloads end-to-end with ECDH P-256 + HKDF-SHA256 + AES-256-GCM (`aes256gcm-v2`), and verifies `x-tame-control-sig` before trusting kill switches or collection orders. Plain `http://` is limited to loopback unless `allow_insecure_http` or `TAME_ALLOW_INSECURE_HTTP=1` is set.

## Quickstart

```bash
# Build binaries and desktop app
./scripts/build.sh

# Launch the AgentTame Desk desktop app
./scripts/run_desk.sh

# Run automated hook verification (private daemon)
./scripts/test_hooks.sh

# Run Rust test suite (including Channel v2 Hub integration tests)
NO_PROXY=127.0.0.1,localhost cargo test --manifest-path desk/Cargo.toml
```

See [desk/README.md](desk/README.md) for full CLI, daemon, and policy documentation.

## License

AgentTame Desk is licensed under the **Apache License 2.0 (`Apache-2.0`)** — see [LICENSE](LICENSE).
