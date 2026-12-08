# desk

**Website:** https://agenttame.pages.dev/

Scaffold of the AgentTame Desk agent from Appendix A of
*AgentTame Approaches v2.docx*: one Rust codebase, three platform builds.

| Path | Contents |
|---|---|
| `crates/tame` | Shared core (tool-call model, agent dialects, Rego policy via regorus, socket/pipe transport, AgentTame Hub link) and three binaries: `tame` (hook shim and Ollama proxy), `tamed` (daemon), `tamehub` (development AgentTame Hub) |
| `crates/tame-macos`, `tame-linux`, `tame-windows` | Per-OS adapters. Each compiles to an empty crate off its own OS |
| `crates/tame/ui/` | The two web UIs (plain HTML, CSS and JS, embedded in the binaries): workstation and AgentTame Hub |
| `crates/tame-desktop` | Native desktop app (`agenttame-desk`, AgentTame Desk; see [Desktop apps](#desktop-apps)) |
| `policy/` | Rego policy and data (including the AI agent catalog): the bootstrap policy, and the source `tamehub publish` signs into bundles |
| `integrations/` | Hooks for autonomous agents: the OpenClaw `tame-governance` plugin and the Hermes Agent hook config (see [Agentic AI](#agentic-ai-openclaw-hermes-agent-and-others)) |
| `scripts/` | `export_minijev_onnx.py` (prompt-check ONNX export); stack, server, installer (`install_desk.sh`, `package_desk_installers.sh`), test and desktop packaging scripts live in `../scripts/` |

## Easy Install (macOS & Linux)

Prebuilt packages (`.pkg`, `.dmg`, `.deb`, `.tar.gz`, and `SHA256SUMS.txt`) are published on the [AgentTame Desk Releases](https://github.com/rcwkan/agenttame-desk/releases) page.

- **macOS (`.pkg` / `.dmg` / CLI):**
  - **`.pkg` (Recommended):** Double-click `AgentTame-Desk-<version>-macos-arm64.pkg` (or `sudo installer -pkg AgentTame-Desk-*.pkg -target /`) to install `/Applications/AgentTame Desk.app` and `/usr/local/bin/{tame,tamed,tamehub,agenttame-desk}`.
  - **`.dmg`:** Open `AgentTame-Desk-<version>-macos-arm64.dmg` and drag `AgentTame Desk.app` to `Applications`. If Gatekeeper warns on an ad-hoc signed build, Right-click → **Open** or run `xattr -dr com.apple.quarantine "/Applications/AgentTame Desk.app"`.
  - **One-line installer (macOS & Linux, verifies SHA-256):**
    ```bash
    curl -fsSL https://raw.githubusercontent.com/rcwkan/agenttame-desk/main/scripts/install_desk.sh | bash
    ```
- **Linux (`.deb` / universal `.tar.gz`):**
  - **Debian / Ubuntu:** `sudo apt install ./agenttame-desk_<version>_amd64.deb`
  - **Any Linux distro:** `tar -xzf agenttame-desk-*.tar.gz && cd agenttame-desk-* && ./install.sh` (installs under `~/.local`; pass `sudo ./install.sh --system` for `/usr/local`). Non-Debian distros need GTK 3 + WebKitGTK 4.1 (`webkit2gtk4.1` on Fedora, `webkit2gtk-4.1` on Arch).
- **First launch & verify:** Open **AgentTame Desk**, review the **First-Run Setup** defaults (**Observe only**, **Audit**, **mini-Jev Off**), click **Save & Start**, and run `tame version && tame status`.
- **Uninstall:** Run `./uninstall.sh` (or `../scripts/install_desk.sh --uninstall`), or `sudo apt remove agenttame-desk` on Debian/Ubuntu. Local settings and logs in `~/.agenttame/` are kept unless deleted manually.
- **Build installers locally:** Run `../scripts/package_desk_installers.sh` from `desk/` (outputs `.pkg`, `.dmg`, `.deb`, `.tar.gz`, and checksums in `../dist/installers/v<version>/`).

## Build and test

```bash
cargo test
(cd integrations/openclaw && node --test)
```

```bash
cargo build --release
```

Windows builds need Visual Studio's **MSVC Spectre-mitigated libs** component, which regorus' `std` feature links.
Cross-checking Linux or Windows from a Mac fails in `ring`'s C build (no target C toolchain); use native runners.

## Try it without root

Start the daemon (add `--observe` to log decisions without blocking):

```bash
TAME_SOCKET=/tmp/tamed.sock target/release/tamed --policy policy
```

Send it a Claude Code hook payload from another terminal:

```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat ~/.aws/credentials"}}' | TAME_SOCKET=/tmp/tamed.sock target/release/tame hook claude-code
```

To try it in a real Claude Code session, add a `PreToolUse` hook to `~/.claude/settings.json` whose command is
`TAME_SOCKET=/tmp/tamed.sock /absolute/path/to/target/release/tame hook claude-code`. Fleet deployment uses
managed settings instead (design A.6).

Agents: `claude-code`, `codex`, `cursor`, `windsurf`, `gemini`, `antigravity`, `copilot`, `openclaw`, `hermes`.
Unknown names use the exit-code-2 dialect.

## Modes: Standalone or AgentTame Hub

The Workstation UI's **Settings › Mode** switches between them.

- **Standalone** (no link file): the device governs AI on its own, with no AgentTame Hub. Everything an AgentTame Hub
  would decide is set on the device: levels, rule sets (add, rename, delete, and what each makes of each rule),
  protected paths, approved MCP servers, each AI's status (approved, restricted, blocked), exceptions, detection and
  enforcement. They live in the settings file (`policy`, `agents.<id>.status`), on top of the local policy
  (`--policy DIR`, `./policy` or built in), and tamed rebuilds its policy when they change. Evidence stays in the decision
  log.
- **AgentTame Hub**: picking it shows the link form, and the device switches only once the link succeeds: the Control
  Center answered with policy signed by the enrollment code's key, and (when linked via a Channel v2 one-time token `<address>#<key>#<token>`) issues a `device_cert` bound to this workstation's ECDSA P-256 key, authenticates every `/v1/*` request, seals telemetry/collections with AES-256-GCM, and verifies Hub-signed control headers (`x-tame-control-sig`) before acting on kill switches or skill collections. Plain `http://` is restricted to loopback unless `allow_insecure_http` or `TAME_ALLOW_INSECURE_HTTP=1` is set. That policy is kept as last-known-good at once, so
  from then on the device keeps enforcing it while the AgentTame Hub is offline, across restarts, even past its expiry,
  until a newer one arrives; evidence queues on the device and uploads when it is back. The UI shows the link as
  Offline, not failed. Picking Standalone again unlinks, and the device's own choices apply again.

## Detect, monitor, audit, govern

**Detection.** The catalog in `policy/data.json` (`agents`) lists about 50 kinds of AI with where each leaves a trace:
coding agents and their editor extensions (Claude Code, Codex, Cursor, Windsurf, Gemini CLI, Google Antigravity,
GitHub Copilot, Cline, Roo Code, Continue, Amazon Q, Kiro, OpenCode, Aider, ...), autonomous agents (OpenClaw, Hermes
Agent, Goose, ...), AI assistant apps (Claude, ChatGPT, Gemini, Copilot, Perplexity), local model runtimes (Ollama,
LM Studio, Jan, GPT4All, Hugging Face cache) and agentic browsers. `~/` paths are checked in every home, absolute
paths once per device, and a trailing `*` matches versioned folder names such as editor extensions. The Control
Center can extend or change the catalog in any bundle.

**Settings** (`tamed --settings FILE`, default `/Library/Application Support/tame/settings.json`, `/etc/tame/settings.json` or
`C:\ProgramData\tame\settings.json`):

```json
{
  "default_mode": "govern",
  "agents": {
    "cursor": {"mode": "audit"},
    "acme-agent": {"name": "Acme Agent", "class": "autonomous", "homes": ["~/.acme", "/Applications/Acme.app"], "mode": "monitor"}
  },
  "scan_seconds": 300,
  "history_days": 30,
  "observe": false
}
```

- **monitor**: detected and posture-checked; its tool calls are never blocked, and a missing hook is not a finding.
- **audit**: every tool call is recorded with the decision policy would make (`"mode": "observe"` in evidence), nothing
  is blocked.
- **govern** (default): recorded and enforced.

The organization's catalog sets the floor: an entry's `min_mode`, and always govern for `blocked` agents, so device
settings can raise a level but never lower it. tamed re-reads the file when it changes. Only root or the account tamed runs
as may change it through the socket (`{"op":"settings"}`, which the Workstation UI uses); everyone else sees it
read-only. `"observe": true` records what policy decides for every AI and enforces none of it (the Workstation UI's
Settings, Enforcement); `--observe` does the same whatever the settings say.

**Prompt and answer text.** Off by default, a decision record has the model and time of a prompt but not what was
said. `"record_chat_text": true` (Settings › Advanced) keeps the text in the decision log, and in the AgentTame Hub
while linked: Ollama's prompts, thinking and answers (through `tame proxy ollama` and from the Ollama app's history), and
the prompts and final answers that hooks report, which today means Claude Code (`UserPromptSubmit`, `Stop`) and Cursor
(`beforeSubmitPrompt`, `afterAgentResponse`; answers have no thinking). A device connected before this needs `tame setup
claude-code` and `tame setup cursor` run again to add the answer hooks. A call to tamed is one line of at most 64 KiB, so
each text is cut to fit and says how much was left out: a hook's prompt or answer to 32 KiB, an Ollama request's
strings to 18 KiB each, and an answer's thinking and text to 28 KiB each. Ollama records also leave out images and the
earlier turns of a long conversation. Secrets in the text are not redacted: turn it on only where the log may hold them.
Codex, Gemini CLI, Windsurf and Antigravity send no answer text to tame yet.

**Managed by the AgentTame Hub.** While a device is linked, its organization can set these settings for it: the
policy data's `device` section (`default_mode`, `observe`, `record_chat_text`, `scan_seconds`, `history_days`,
`governance`, and `agents.<id>.mode`), edited on the console's Settings page under **Device settings**, per group on
the Groups page, or for one workstation on the Devices page (Manage), and published like the rest of the policy.
`governance: false` switches governance off for the device: every AI's calls pass unrecorded, except for AIs the
catalog requires a level for (blocked ones, or a minimum level); `governance: true` locks the switch on and leaves the
connecting of hooks to the person. What it sets is in force over the device's own choice, the Workstation UI shows it as "Set by
your organization" and locks it, and the device's own value comes back when it unlinks. `tame status` shows the device's
own settings, the ones in force, and the managed keys.

**Decision log.** Every decision also goes to `decisions.jsonl` next to the settings file (mode 600; moved to
`decisions.1.jsonl` past 16 MiB), kept `history_days` days (default 30). It refills the recent decisions when tamed
restarts and feeds the reports; `{"op":"history","since_ms":N}` returns the caller's own entries.

**Setup.** `tame setup [AGENT...]` connects the governance hook in the signed-in user's own agent configuration, for
every installed agent with a `setup` entry in the catalog (Claude Code, Cursor, Windsurf, Gemini CLI, Antigravity),
skipping agents set to monitor; `tame setup --remove` disconnects. It adds or removes only entries that run tame, keeps
the original as `<file>.tame-backup`, refuses JSON files with comments, and writes `TAME_SOCKET` into the hook when the
daemon is not on its default socket. Named, it also sets up the AIs that need more than a hook entry: `tame setup
ollama` puts Ollama behind `tame proxy ollama` (see [Local models](#local-models-ollama)), and an AI without a hook gets
the risky settings its monitors flag put back to safe values (each catalog check's `fix`: OpenCode asks before shell
commands, Aider's `yes-always` and Goose's `auto` mode go off, bash leaves Crush's allowed tools, and so on). The
Workstation UI's Connect and Disconnect buttons run the same code, and ask first when Connect restarts Ollama or edits
an AI's settings.

## AgentTame Hub link

Signed policy bundles flow down, OTLP evidence flows up (design A.7). Locally, with the development AgentTame Hub:

```bash
target/release/tamehub keygen signing.pk8          # prints the public key (hex) to pin in agents
target/release/tamehub publish --key signing.pk8 --policy policy --bundles bundles
target/release/tamehub serve --bundles bundles --evidence evidence.jsonl
```

Agent configuration (`agent.json`; MDM would template `device_id` from the serial number):

```json
{"control_center": "http://127.0.0.1:8480", "bundle_public_key": "<hex from keygen>",
 "state_dir": "/tmp/tame-state", "device_id": "mac-001", "poll_seconds": 60, "flush_seconds": 30}
```

```bash
TAME_SOCKET=/tmp/tamed.sock target/release/tamed --config agent.json --policy policy
```

- **Bundles** are one JSON document (Rego, data, a strictly increasing `revision`, `expires_ms`) signed with
  ECDSA P-256/SHA-256, the signature format every cloud KMS produces. The agent polls `GET /v1/bundle` with
  `If-None-Match` and activates a bundle only if the signature matches the pinned key, it has not expired, its
  revision is newer than the running one (no replay of old signed policy), and it compiles. The policy is swapped
  live, with no restart.
- **Last-known-good**: the accepted bundle is kept in `state_dir`, from the moment of linking, so a restart without
  network still enforces it.
  A rejected bundle's ETag is remembered, so it is not downloaded again on every poll.
- **Groups.** The console's Groups page puts workstations, by device ID and one group each, in a group with its own
  rule set, per-AI choices (status, minimum level, rule set, extra blocked or approved skills) and device settings.
  They are the policy data's `groups` section (`name`, `devices`, `assignments` shaped like `assignments.<device>`,
  and `device` shaped like the top-level `device`), signed into the same bundle as the rest, so publishing is the
  sync: members pick the revision up on their next poll. A workstation applies the catalog, then its group, then its
  own `assignments.<device>` entry, which beats the group's. A group's and a device's entries add their MCP server and
  skill names to the catalog's lists, so neither lifts a block, or an ask-every-time, that the catalog sets: to lift
  one, change the catalog. The Groups and Devices pages show who runs the current revision, and `tame status` and the
  Workstation UI show the device's `group`.
- **Workstations.** The Devices page's Manage sets one workstation's device settings over its group's and the
  organization's (`data.workstations.<device>.device`, the same keys), or grants it its own management
  (`manage: "self"`): then nothing in `data.device` is managed for it (`data.self_managed` tells it so), and its own level,
  enforcement, governance switch, scan interval, history and chat text count, set by its administrator (the signed-in
  user, in the desktop app). It may also add its own exceptions from its log (`settings.exceptions`), allows included:
  those let through what the organization's rules flag, though the catalog's fixed rules and the organization's own
  block and ask exceptions still win. That is all it releases: rules, rule sets, protected paths, MCP servers and skills
  stay the organization's to set, and a workstation that chooses observe only is no longer enforced, the catalog's
  minimum levels included. The Devices table tags what is managed, from the published policy. The device ID is
  what a device calls itself until mTLS, so a grant goes to whoever links with that ID.
- **Skills.** The Groups page also holds a skill library: import a folder with a `SKILL.md` in it (from the computer
  the AgentTame Hub runs on: up to 200 files and 8 MB, dotfiles and links left out), then install it for an AI in a
  group. That is `skills_install`, a list of library names in an AI's catalog entry or in an `assignments` entry of a
  group (which adds to the catalog's list) or a device. The signed policy carries only each skill's SHA-256
  (`data.skill_library`); the package comes from `GET /v1/skills/<sha256>` and is checked against that hash, and every
  path in it, before anything is written, so the file server needs no trust. A linked `tamed` looks at its skills
  folders on every poll: it copies a missing or changed skill into the AI's skills folder (the first plain `skills`
  folder in `~` of its catalog entry, for every user who has the AI when `tamed` is root, otherwise for its own user
  only), marks it with `.agenttame-managed`, and removes marked skills that nothing installs any more or that the policy
  blocks. A folder without the marker (a skill of the user's own with the same name) is never touched, and a skill
  the user switched off, in `.agenttame-disabled`, stays off. A pushed folder is managed whole: an update replaces it, so
  edits inside it are lost. When `tamed` is root, the writing is done by `tamed --apply-skills`, a child dropped to the
  folder owner's uid. Unlinking leaves pushed skills in place; linking to another AgentTame Hub prunes them at its
  first sync. What an AI is told to install counts as approved for it, unless the registry monitors it for that AI. Unix only for now; `tame status` shows the last
  result under `link.status.last_skills`. Imports leave out dotfiles and links, so a skill that relies on a `.env`
  arrives without it. Packages are as public as the bundle (`GET /v1/skills/<sha256>` has no access control, and
  every device can read every hash): keep secrets out of skills until devices have an identity of their own (mTLS).
- **Skills from trusted sources.** Sixteen catalogs (`skills::SOURCES`), each read whole from GitHub's archive server at
  its newest commit (no API, so no rate limit), all at once (about 6 seconds, 36 MB, for some 1,160 skills; a source
  that takes over 20 seconds, or has no skills where its list says, shows as that source's error), cached an hour (5
  minutes when a source could not be read). Search them under Find skills in trusted sources: on the console's Groups page, and in the Workstation
  app's Settings › Skills & MCP. Each result shows its source and topic (Community for a project no company stands
  behind), commit, license (its own license file's first line, else its front matter's `license:`, else the
  repository's) and size; skills over 200 files or 8 MB are listed but not installed. Every skill's `SKILL.md` and
  scripts go through the scanner a workstation runs on an installed skill (prompt injection, hidden text, risky
  commands, credentials): a flagged skill shows why and is not installed from here, so review it and import its folder
  yourself if you trust it. About 2% are flagged (shown as Flagged, beside the policy status), mostly API examples
  (`curl -X POST`) and scripts that read tokens.

  | Source | Repository | Topic | License |
  |---|---|---|---|
  | Anthropic | `anthropics/skills` | Documents, design, development | Apache-2.0 per skill |
  | OpenAI | `openai/skills` (curated; frozen, deprecated by OpenAI) | Development | per skill: Apache-2.0, some vendor terms (Figma, Notion) |
  | Anthropic knowledge work | `anthropics/knowledge-work-plugins` | Industries and roles: sales, finance, legal, HR, marketing, data, support, bio-research | Apache-2.0 |
  | Anthropic financial services | `anthropics/financial-services` | Banking, equity research, private equity, fund administration | Apache-2.0 |
  | Anthropic life sciences | `anthropics/life-sciences` | Life sciences | Apache-2.0 per skill |
  | Google | `google/skills` | Google Cloud, Ads, Firebase | Apache-2.0 |
  | Microsoft | `MicrosoftDocs/Agent-Skills` | Azure | CC-BY-4.0 (docs), MIT (code) |
  | Cloudflare | `cloudflare/skills` | Cloud and development | Apache-2.0 |
  | Hugging Face | `huggingface/skills` | AI and machine learning | Apache-2.0 |
  | Sentry | `getsentry/skills` | Development, code and security review | Apache-2.0 |
  | Expo | `expo/skills` | Mobile development | MIT |
  | Trail of Bits | `trailofbits/skills` | Security: audits, static analysis, fuzzing, smart contracts | CC-BY-SA-4.0 |
  | Superpowers (community) | `obra/superpowers` | Development workflow: planning, TDD, debugging | MIT |
  | Game dev skills (community) | `gamedev-skills/awesome-gamedev-agent-skills` | 3D and games: Godot, Unity, Unreal, three.js | Apache-2.0 |
  | Blender skills (community) | `arjun988/blender-skills` | 3D modeling: Blender | MIT |
  | Three.js skills (community) | `CloudAI-X/threejs-skills` | 3D for the web | MIT |

  Vetted on 2026-11-26: published by the company behind what the skills cover (or, for community projects, used
  widely: over 4,000 GitHub stars each), openly licensed, active, not archived, read whole in under 15 MB, and every
  skill scanned. Left out: Vercel's and Anthropic's healthcare catalogs, Firely's FHIR skills and OpenAI's newer
  `openai/plugins` (no license; one of its skills says "Proprietary - Internal Use Only"), K-Dense's
  scientific skills (a 245 MB archive), `microsoft/skills` (its skills link to files outside them), GitHub's
  awesome-copilot (113 MB), Scenario's (needs its own paid service). A repository's skills folder can be nested
  (`plugins/*/skills`); where a name appears twice in one source, the first folder is offered, since both would
  install to one place. In the console, Apply packs the skill at that commit into the library (its entry keeps
  `origin`: source, repo, commit, path, license) and installs it for the AI on every workstation; Remove takes it off
  and drops it from the library when nothing else installs it. `tamehub skills index` and `tamehub skills fetch --path` do
  the reading for the Java policy service. On a workstation that manages itself, Install writes the skill into the AI's
  skills folder for you, marked `.agenttame-source` (a sync never prunes it), and Remove deletes only such a folder; a skill
  of your own, the organization's, or another source's with the same name is left alone. A linked workstation
  installs only what its policy approves or monitors, and offers Request for the rest. Skill policy is by name, so
  two sources' `pdf` share one.
- **Monitored skills.** Between approved and blocked: `skills_monitored` per AI, or `skills_registry` status
  `monitored`. The skill runs, and each use (a path in its folder) is recorded with the decision as `noted`
  (`WS-SKL-02`, a Rego `notice`: no rule set or exception changes it). Blocked beats monitored, and an AI's own
  approval beats the registry's monitoring, as with MCP servers that ask every time.
- **Requests.** A person on a linked workstation can ask for an MCP server or a skill to be approved: with Request
  beside an item nobody has decided yet (not approved, asked about or blocked), or under the decision that stopped an
  MCP server (Logs), or the form, in Settings › Skills & MCP. `tamed` takes who is asking from the kernel (`{"op":"request"}`, sent by `tame ui` as `/api/request`), checks it
  names an AI in the catalog, keeps it in `requests.jsonl` beside the settings, and sends it as a `tame.request` evidence
  event. The Agents page lists the ones nobody has answered. Approve or Block applies to that device, its group or all
  workstations, is saved in the draft and published like any change, and the person sees the answer as the policy their
  device then runs: approved, blocked, or still waiting (Dismiss sends no reply). The console's answers are kept in the
  data folder (`requests.json`), not in the evidence, because any device can write to that. The Agents page also has a
  Make request form for anyone signed in, viewers too (`POST /api/requests/new`): it is checked the same way and joins the list as a request
  from "AgentTame Hub" (device `console`, with who asked), answerable for all workstations. The same page's skills and
  MCP table can be narrowed to one device, with the MCP servers its AIs called (some, like the desktop app's own, are in
  no config file), and set for that device, its group or everyone.
- **Evidence** goes to an append-only outbox in `state_dir` (at-least-once delivery across restarts) and ships
  as OTLP/HTTP JSON logs to `POST /v1/logs`, the payload an OpenTelemetry Collector accepts unchanged. Records
  carry device, user, pids, agent, tool, decision, rules and policy revision. Each decision is also printed to stdout.
- `control_center` should be `https://`, which is verified against the OS trust store where MDM installs the
  enterprise CA. Plain `http://` is accepted for loopback, `.local` names and private IPv4 addresses (an AgentTame Hub
  on the office or home network, such as a NAS). Policy stays safe there, since every bundle and skill package is
  checked against the pinned signing key, but evidence (commands, paths and, when kept, prompt and answer text) crosses
  that network in clear text: use `https://` wherever the network is not trusted.

## Agentic AI (OpenClaw, Hermes Agent and others)

Autonomous agents take orders from chat channels, run on schedules and install their own skills, so the same daemon
and policy govern them with two extra inputs (design A.11):

- **Origin.** Each call carries the channel it came from, whether the sender is the agent's owner, and the trigger
  (`user`, `cron`, `memory`, `heartbeat`). Agent tool names map to shared action kinds (`shell`, `write`, `message`,
  `schedule`, `control`, `secrets`, ...), so one rule covers every agent.
- **Catalog.** `policy/data.json` lists each agent's class (`coding`, `autonomous`, `browser`) and status
  (`approved`, `restricted`, `blocked`). OpenClaw, Hermes Agent, Goose and the agentic browsers start
  `restricted`; pre-rename Clawdbot/Moltbot builds are `blocked`.

Rules `WS-AGT-01`..`07` in `policy/toolcall.rego` deny blocked agents, high-risk actions requested by non-owners, and
self-installs of plugins or skills. They ask before outbound messages, scheduled jobs, unattended high-risk actions,
and shell, write or secrets use by restricted agents. Origin only ever tightens a decision.

**OpenClaw.** Install the plugin (it fails closed if `tame` errors or times out). Then list every plugin you allow,
including `tame-governance`, in `plugins.allow`; the scanner flags configs without an allowlist.

```bash
openclaw plugins install --link "$PWD/integrations/openclaw" && openclaw plugins enable tame-governance
```

**Hermes Agent.** Merge `integrations/hermes/config-snippet.yaml` into `~/.hermes/config.yaml` (per profile) and copy
`integrations/hermes/shell-hooks-allowlist.json` to `~/.hermes/`. Keep `fail_closed: true`: Hermes proceeds when a
hook fails without it, and gateway and cron sessions skip hooks that are not in the allowlist.

Try a WhatsApp message from someone other than the owner asking OpenClaw to read a key (blocked by `WS-AGT-02`
and `WS-CRED-01`):

```bash
echo '{"tool_name":"exec","tool_input":{"command":"cat ~/.ssh/id_ed25519"},"channel":"whatsapp","sender_is_owner":false}' | TAME_SOCKET=/tmp/tamed.sock target/release/tame hook openclaw
```

**Posture scanner.** Every `TAME_SCAN_SECONDS` (default 300, or `scan_seconds` in the settings; settings changes and
`tame setup` trigger an immediate rescan) `tamed` looks for catalog agents in every readable home (or the OS path list in
`TAME_SCAN_HOMES`). It checks risky settings (OpenClaw gateway on the LAN or without auth, open
DMs, unrestricted exec, Hermes hooks that fail open) and whether the governance hook is connected. Ollama is checked
through its API: the models installed and running now (a model stays loaded for a few minutes after use, so each scan
sees recent use), whether `tame proxy ollama` stands in front of it, whether Ollama is reachable from the network
(`RT-EXPOSED`), and whether any website may call it (`RT-ANY-ORIGIN`). The inventory goes
to the AgentTame Hub as a `tame.inventory` event when it changes, and every 6 hours. Secret values are never read;
channels come from credential directory and variable names.

## Local models (Ollama)

Ollama has no hooks, so `tame proxy ollama` stands where its clients expect it (`127.0.0.1:11434`) and passes their
requests on to Ollama, moved to a private port (`127.0.0.1:11435`). Each prompt (`/api/generate`, `/api/chat`,
`/api/embed`, and the OpenAI- and Anthropic-compatible `/v1/...` routes) and each model change (pull, push, create,
copy, delete) goes to tamed first, as a `prompt` or `model` call whose target is the model. It is recorded at every
level, and under govern a denied request gets a 403 in the API's own error format. Prompt and answer text are never
recorded, and everything else (listing models, `/api/show`, uploads) passes through unrecorded. `WS-MDL-01` blocks
Ollama's cloud models (tags ending in `cloud`), whose prompts leave the device.

**Connect** (in the Workstation UI, or `tame setup ollama`) does this on macOS with the Ollama app. It refuses while
**Expose Ollama to the network** is on (the app then starts its server with `OLLAMA_HOST=0.0.0.0`, on every interface),
so turn that off first. It then sets `OLLAMA_HOST=127.0.0.1:11435` for your login (`launchctl setenv`), restarts
Ollama onto that address, and installs a login item (`~/Library/LaunchAgents/com.agenttame.ollama-proxy.plist`) that runs
`tame proxy ollama --manage` now and at every login. The managed proxy sets the address again each login, and if the
Ollama app started first and took its usual port, it restarts Ollama onto the private one. Disconnect removes the
login item, clears the address and restarts Ollama on its usual port. By hand, the same steps are:

```bash
launchctl setenv OLLAMA_HOST 127.0.0.1:11435
```

```bash
target/release/tame proxy ollama
```

Without the app, `OLLAMA_HOST=127.0.0.1:11435 ollama serve` does the same; on Linux, set it in the systemd unit's
`Environment=`. The proxy answers `GET /tame/proxy` itself, so the scanner shows Ollama as governed, and it still flags
Ollama if it stays reachable from the network, which would let other computers go around the proxy. Requests pass
through byte for byte, one per connection, with Host and Origin unchanged, so Ollama's own DNS-rebinding and browser
checks still apply. A program that knows the private port bypasses the proxy, as any program can bypass agent hooks.

## Prompt check (mini-Jev)

With **Settings › Enforcement › Prompt check** on (`"prompt_check": true` in the settings), tamed checks every prompt
(Claude Code, Codex, Cursor and Gemini prompt hooks, and Ollama prompts through `tame proxy ollama`) against the input
prompt policy before the AI gets it. [mini-Jev](https://huggingface.co/samatv256/mini-Jev), a small decision model
(Qwen3-0.6B with a LoRA adapter and a decision head), picks which of the policy's categories (`prompt_policy` in
`policy/data.json`: a question, `min_probability`, and categories with `id`, `label`, `description`, `allowed`) the
prompt falls in. `WS-PRM-01` blocks a prompt in a category that is not allowed, at least `min_probability` sure; rule sets
can make it ask or turn it off. The verdict (`call.prompt_check`: category and probability) is recorded; the check
keeps no text, and the prompt's text is in the decision log only while `record_chat_text` is on.

tamed runs the model itself with ONNX Runtime (the `ort` crate, statically linked; the build downloads its prebuilt
library), on the CPU: about 0.9 GB of memory while on and about half a second per prompt on an M4 Max. It needs two
files in the `prompt-check` folder next to the settings file (the desktop app: `~/.agenttame/prompt-check`). Make them once, on
any computer with Python, and deploy them with the rest of tame:

```bash
pip install torch transformers peft safetensors huggingface_hub onnx onnxscript onnxruntime
```

```bash
python3 scripts/export_minijev_onnx.py ./prompt-check
```

It merges the adapter into the base model, puts pooling and the decision head in the graph (all categories in one
batch), quantizes the weights (matrices 8-bit, embeddings 4-bit, activations float32: 530 MB, within 0.03 of float32),
refuses a result that drifts, and copies the tokenizer. A prompt passes unchecked while the model loads, when the files
are missing (Settings says so), and past its first 4,000 characters.

mini-Jev is an early checkpoint built for choosing tools, not for policy classification. On a small test set the default
categories blocked none of 12 ordinary prompts and 6 of 12 clearly unwanted ones: it catches plain requests for secrets,
malware and disabling security, and misses subtler exfiltration. Treat it as a tripwire; tune the categories and
`min_probability` for your organization, and `cargo test` checks the real model when `TAME_MINIJEV_DIR` names the files.

## AIs without a hook

Forty AIs in the catalog have no pre-tool hook tame can connect, so nothing stops their actions before they happen.
For each one the catalog sets up monitors tailored to where that AI keeps what matters, and an explanation that both
UIs show next to it (**How tamed watches it**): what it can do, what tamed watches and why, what tamed cannot see, and
what governs the rest. Monitors read names, dates and the settings they name, never secrets or contents:

- `mcp`: the MCP servers it is configured to call (a JSON pointer, a YAML section, or one folder per desktop
  extension), checked against `mcp_registry` (`AG-MCP-UNAPPROVED`), and tools in a server's `autoApprove` or
  `alwaysAllow` list, which run without asking (`AG-MCP-AUTOAPPROVE`).
- `checks`: settings that take a person out of the loop, each its own finding: a line of a YAML file, or a JSON
  pointer equal to a value, containing one, or `missing` when the AI's own default is the unsafe one (OpenCode).
- `activity`: files whose newest date tells when it was last used.
- `skills`: folders of add-on skills (`AG-SKILLS`).
- `api`: a local model server on its catalog port (`ollama`, `lmstudio`, or `openai` for OpenAI-compatible ones):
  the models it serves and has loaded, whether other computers can reach it (`RT-EXPOSED`), and whether any website
  may call it (`RT-ANY-ORIGIN`).
- `models_dir`: models on disk; Hugging Face weights stored as pickles, which can run code when loaded, are flagged
  (`RT-PICKLE`).
- Desktop apps listed by their `.app` path count as running while a process from that bundle runs (macOS).
- An AI whose hook made a tool call in the last 10 minutes counts as running too, which is how command-line AIs show as
  running. The daemon adds this to the status it answers; the stored inventory and the evidence sent to the Control
  Center keep only what a scan sees.

Each MCP server and skill a scan finds also carries a `trust` evaluation, shown in the Workstation UI under Settings →
Skills & MCP: a 0–100 `score`, its `level` (`high` 75+, `medium` 50+, else `low`) and the signed `factors` that add up
to it. It starts from what policy decided (approved 80, ask every time 60, not approved or not reviewed 40, blocked
always 0), then adds or subtracts for what the item can do (a remote server, tools that run without asking, bundled
scripts, no description) and for where it comes from (built in, a plugin or extension), and takes 10 off an item that is
not approved on an AI whose hook is not connected, since policy cannot enforce its decision there. It is a heuristic from
policy status and settings: it never reads a server's command or environment or a skill's scripts, nothing enforces on
it, and a high score is not a safety verdict.

| AI | What tamed watches | What it flags |
|---|---|---|
| Aider | last used | `AID-YES-ALWAYS` |
| Amazon Q Developer | MCP servers (`mcp.json`), last used, running | `AG-MCP-UNAPPROVED` |
| Amp | MCP servers (`settings.json`) | `AMP-ALLOW-ALL`, `AG-MCP-UNAPPROVED` |
| Augment Code | MCP servers (`settings.json`), last used | `AG-MCP-UNAPPROVED` |
| Cline | MCP servers (`cline_mcp_settings.json`), last used | `AG-MCP-UNAPPROVED`, `AG-MCP-AUTOAPPROVE` |
| Codex (editor extension) | last used | — |
| Continue | MCP servers (`config.yaml`), last used | `AG-MCP-UNAPPROVED` |
| Crush | MCP servers (`crush.json`), last used | `CRU-BASH-ALLOWED`, `AG-MCP-UNAPPROVED` |
| Factory Droid | MCP servers (`mcp.json`), last used | `FAC-AUTONOMY-HIGH`, `AG-MCP-UNAPPROVED` |
| Gemini Code Assist | install only | — |
| GitHub Copilot (editor extension) | MCP servers (`mcp.json`) | `GHC-AUTO-APPROVE`, `AG-MCP-UNAPPROVED` |
| GitHub Copilot CLI | MCP servers (`mcp-config.json`), add-on skills, last used | `AG-MCP-UNAPPROVED`, `AG-SKILLS` |
| Kilo Code | MCP servers (`mcp_settings.json`), last used | `AG-MCP-UNAPPROVED`, `AG-MCP-AUTOAPPROVE` |
| Kiro | MCP servers (`mcp.json`), last used, running | `AG-MCP-UNAPPROVED`, `AG-MCP-AUTOAPPROVE` |
| OpenCode | MCP servers (`opencode.json`), add-on skills, last used | `OPC-BASH-ALLOW`, `AG-MCP-UNAPPROVED`, `AG-SKILLS` |
| OpenHands | last used | — |
| Qwen Code | MCP servers (`settings.json`), last used | `QWN-YOLO`, `AG-MCP-UNAPPROVED` |
| Roo Code | MCP servers (`mcp_settings.json`), last used | `AG-MCP-UNAPPROVED`, `AG-MCP-AUTOAPPROVE` |
| Sourcegraph Cody | install only | — |
| Tabnine | last used | — |
| Trae | MCP servers (`mcp.json`), running | `AG-MCP-UNAPPROVED` |
| Warp | running | — |
| Windsurf plugin (Codeium) | install only | — |
| Clawdbot / Moltbot (pre-2026 OpenClaw) | install only | `AG-BLOCKED` |
| Goose | MCP servers (`config.yaml`), last used, running | `GSE-AUTO`, `AG-MCP-UNAPPROVED` |
| Open Interpreter | last used | `OI-AUTO-RUN` |
| ChatGPT (desktop app) | running | — |
| Claude (desktop app) | MCP servers (`claude_desktop_config.json`, `Claude Extensions`), running | `CLD-SCHEDULED`, `AG-MCP-UNAPPROVED` |
| Gemini (desktop app) | running | — |
| Microsoft Copilot | running | — |
| Perplexity (desktop app) | running | — |
| AnythingLLM | last used, running | — |
| GPT4All | local API on 4891, models on disk | `RT-EXPOSED`, `RT-ANY-ORIGIN` |
| Hugging Face models (local cache) | models on disk, last used | `RT-PICKLE` |
| Jan | local API on 1337, running | `RT-EXPOSED`, `RT-ANY-ORIGIN` |
| LM Studio | local API on 1234, running | `RT-EXPOSED`, `RT-ANY-ORIGIN` |
| Ollama | local API on 11434, running | `RT-EXPOSED`, `RT-ANY-ORIGIN` |
| ChatGPT Atlas | running | — |
| Dia | running | — |
| Opera Neon | running | — |
| Perplexity Comet | running | — |

The AgentTame Hub can change any of this per AI in a bundle, the explanation people read included.

## User interfaces

Both UIs are served by the binaries themselves: no Node toolchain, no GUI framework, the same on all three OSes.

**Workstation (`tame ui`).** Run as the signed-in user; it opens the browser on a loopback-only page with three views:

- **Overview**: enforcement mode, the policy revision and its expiry, the AgentTame Hub link and upload queue, the AI
  agents installed for that user with their findings, and *that user's* recent tool-call decisions, each with the rule
  that fired, the channel it came from, and what to do about it.
- **Reports**: that user's decisions from the decision log over 24 hours, 7 or 30 days, or all it keeps: totals,
  decisions over time, and breakdowns by AI, action, rule, target, origin and local model; then monitoring (coverage,
  findings, MCP servers and whether they are approved, when each AI was last used, local models). **Export CSV** and
  **Export JSON** save the decisions to Downloads (CSV cells a spreadsheet would run as formulas are neutralized).
- **Settings**: Enforcement (enforce or observe only), Mode (Standalone, or linked to an AgentTame Hub), each AI's
  level, rule set, status and Connect (or Connect all), detection, rule sets and what the rules protect (editable while
  standalone), Advanced (scan interval, days of history, homes to scan), the
  **Governance service** (see [Desktop apps](#desktop-apps)), and **This app**: theme (System, Light or Dark), how
  often pages refresh (or paused), the view to open on, relative or absolute times, density, rows per table, and in the
  desktop app what closing it does to governance.
  These preferences live in `~/.agenttame/ui.json`, so the desktop app and the browser share them.

`tame status` prints the daemon's data as JSON.

```bash
target/release/tame ui
```

**AgentTame Hub console (`tamehub serve`, then open `/`).** Overview (KPIs, policy rollout, decisions over time,
most-triggered rules, latest blocks), Reports (the workstation reports across the fleet, or for one device, with
breakdowns by device and user, and Export CSV or JSON of the evidence), Devices (policy currency and check-ins),
Groups (workstations that share rule sets, skills and settings of their own, whether each runs the latest
revision, and the skill library they install from), Agents (installs by agent, ungoverned installs, findings by severity, remediation per install), Evidence
(filterable, with the full record), Policy (live bundle, rollout, sensitive paths, MCP registry, source, publish
command), and Settings (link workstations, rule sets, protected paths and MCP servers, Device settings for linked
workstations, the agent catalog, publishing, Cluster (the AgentTame Hubs linked to this one; `#cluster` still opens
it), and This console: the same theme and display preferences, kept in its data folder).

**Cluster of AgentTame Hubs (Settings › Cluster; needs `--data`).** AgentTame Hubs, server or desktop, form a cluster: start one on
the first (it makes a secret), then join from each other with the address of any node and that secret. Each node keeps
its own data folder, signing key and revision numbers and works alone; every 5 seconds (`TAMEHUB_CLUSTER_INTERVAL_MS`) it
pulls from every other node, so they converge once they can talk: eventual consistency, last writer wins. Each shared value
carries a stamp (version, then datetime, then node id) and a node takes a peer's only when its stamp is greater, so a
node is sent only what is newer, and two nodes that edit at once agree on one winner. A local change is found by comparing
what the node holds with what it stamped last, so the console's edits and `tamehub publish` count alike. Shared: the
**published** policy (a node that takes it rewrites its policy folder and publishes it with its own key, so its
workstations still verify the key they pinned; an unpublished draft it had is kept in `cluster-backup/` first, and its
skill packages are fetched from the peer by hash), device names, answers to requests, device check-ins, device removals
(evidence and check-ins from after a removal bring a device back), and evidence (each node's file is read from a byte
offset and deduplicated, so a record arrives once, by any route). Not shared: sign-in accounts, console preferences,
drafts and signing keys. A workstation stays with the node it is linked to; it does not move to another. Joining
replaces the node's own policy, names and answers with the cluster's. The policy is one value: edits to it made at once on two
nodes keep the later whole. Keep the clocks in step. Nodes talk over `/v1/cluster/*` on the listener, on the shared secret
alone and in plain HTTP unless something adds TLS (`https://` addresses work), so keep them on a trusted network. A desktop
AgentTame Hub listens on 127.0.0.1: start it with `--listen 0.0.0.0:8480` to take nodes from other computers.

**On this workstation.** One command starts the AgentTame Hub & Web UI server, `tamed` linked to it as this device, hooks installed agents, and launches the AgentTame Desk desktop app (see `../scripts/README.md`):

```bash
../scripts/run_stack.sh
```

To link other workstations, put `tamehub serve --listen 0.0.0.0:8480` behind a TLS terminator and point their
`control_center` at its `https://` address (plain `http://` only on loopback or a private network, see
[AgentTame Hub link](#hub-link)). Without `--web` the console keeps answering loopback clients only, and
only with its one-time key (see [Security model of the UIs](#security-model-of-the-uis)).

## Desktop apps

AgentTame Desk ships as a native desktop app (`agenttame-desk`), running its server in-process on loopback and showing the page in the
OS webview (WKWebView on macOS, WebView2 on Windows, WebKitGTK on Linux), so there is no bundled browser engine and
the app is about 2 MB. The AgentTame Hub and its console run as a backend server (`../hub/`).

- **AgentTame Desk** (`agenttame-desk`): `tame ui` in a window, for the signed-in user. It runs standalone: when no
  governance daemon answers on the device (no managed install), **Start the governance service** (on the
  not-reachable banner, or Settings, Governance service) installs the `tamed` the app carries as the user's own login
  item (`~/Library/LaunchAgents/com.agenttame.tamed.plist`), kept running, with its socket, settings, AgentTame Hub link and
  decision log in `~/.agenttame`. It enforces the built-in policy until you link it to an AgentTame Hub from Settings; from
  then on the AgentTame Hub's policy, rule sets and device settings govern it. Stop removes the login item and keeps
  `~/.agenttame`. `tame`, `tame ui` and the hooks find that socket by themselves when no device-wide daemon runs.
  Without the service, the app starts that `tamed` itself (on `~/.agenttame/tamed.sock`) while it is open, and Settings ›
  This App › **When this app closes** decides what closing does: *Stop governing* (the default) stops the daemon the
  app started and disconnects only the hooks the app connected, so AI tools are not blocked while it is closed;
  *Keep governing* leaves the daemon running until you log out. A daemon the app did not start (device-wide, the
  service, a development one) and hooks it did not add are never touched. The Overview says which applies.
macOS (Apple silicon) app bundle (`AgentTame Desk.app`), ad-hoc signed, in `target/desktop/`:

```bash
../scripts/package_desk.sh
```

To run the AgentTame Desk desktop app on its own (or against an existing `tamed` socket):

```bash
../scripts/run_desk.sh
```

Linux and Windows: `cargo build --release -p tame-desktop --bin agenttame-desk`. Linux needs the WebKitGTK 4.1 and GTK 3 development
packages (Debian and Ubuntu: `libwebkit2gtk-4.1-dev`); Windows 11 includes WebView2. A plain `cargo build` or
`cargo test` leaves the desktop crate out, so agent builds need no GUI libraries.

The windows never leave their own loopback origin: links elsewhere and new windows are refused. On macOS the apps
have the standard menu bar, so copy, paste, hide and quit work as usual. `TAME_APP_SMOKE=1` prints the start of the
text the page shows after a few seconds and exits, so CI can check that an app renders on each OS.

## Security model of the UIs


- **Strict browser lockdown.** Every page is served with a CSP of `script-src 'self'` and no inline scripts, and
  all data is inserted as text, never HTML, because evidence contains agent-controlled strings.
- **Loopback only.** Both servers check that the Host header names the loopback address, which defeats DNS
  rebinding.
- **Workstation access.** `tame ui` requires a one-time random token from the printed URL (it lives in the fragment,
  so it never reaches logs or a Referer). The daemon returns only the caller's own decisions, identified by kernel
  peer credentials; root sees all users. On Windows, decision history stays hidden until user attribution lands.
- **Console access.** Without `--web`, the console answers only loopback clients, and its API only with the one-time
  key in the address `tamehub serve` prints and the desktop app opens (`#t=`, kept in that tab only), so other local
  processes, the AI agents it governs included, cannot publish policy through it. With `--web`: accounts with admin or viewer roles,
  sign-in that is rate-limited per address, and every account can change its own password. Production adds OIDC
  sign-in (design A.7).
- **Socket trust.** Hooks, `tame` and the UIs talk only to a daemon socket owned by root or by the user running them, and
  read the settings beside it only on the same terms: anyone can create `/tmp/tamed.sock`, and a socket another user
  planted there would otherwise hear every hook's commands and prompts and could answer "allow".

## Behavior worth knowing

- **Allow is silent.** The shim prints nothing, so the agent's own permission prompt still applies.
  Governance only tightens.
- **Fail closed for high-risk tools.** Shell, MCP and write calls are denied (`WS-FAIL-00`) if the daemon
  doesn't answer within `TAME_DEADLINE_MS` (default 1500 ms). Reads and prompts fail open.
- **Identity comes from the kernel.** `tamed` takes the caller's uid and pid from socket peer credentials, never
  from the payload. On Windows it records the pipe client's pid only for now.
- **An AI changing its own governance asks first.** `WS-SELF-01` flags a write to tame's own files (`governance_paths`
  in the policy data: `~/.agenttame/`, the service's login items, the device-wide settings, the desktop AgentTame Hub's
  data), to any AI's hook configuration (its catalog `hook_files`), and shell commands that name them, the daemon's
  socket or service, kill `tamed` or run `tame setup --remove`. It asks under Standard, so a person can still have their AI
  edit its own settings, and blocks under Strict and Essentials. A AgentTame Hub that seeded its policy folder from an
  earlier release needs the rule and `governance_paths` copied in. It is a tripwire: an AI running as the same user as
  a per-user daemon can still reach that daemon by other means; a daemon running as root (managed install) is the guard.
- **Ollama requests are judged by the path Ollama serves.** `tame proxy ollama` decodes `%XX` escapes before deciding
  what a request is (Ollama routes `/api/%63hat` as `/api/chat`), and refuses paths with `.`, `..` or `//` segments.

## Not built yet (design phase in brackets)

- mTLS client identity from Secure Enclave / TPM keys with enrollment; until then `device_id` is self-asserted (1).
- gRPC push stream for bundle notices and response commands, replacing polling (1).
- Staged rollout rings and health-based automatic rollback in the AgentTame Hub (1).
- Local OTLP receiver on :4318 for coding agents' native telemetry (1).
- `tame mcp` governed proxy, `tame key` short-lived gateway keys, and prompt secret/DLP scanning (2).
- OS backstop in the adapters: Endpoint Security (`endpoint-sec`), eBPF (`libbpf-rs`) and ETW (`ferrisetw`) (2).
- Writing the rest of the agent hook configuration from the catalog: system-wide managed settings, Codex
  (`requirements.toml`), the OpenClaw plugin, Hermes per-user hooks and allowlist; `tame setup` covers the per-user JSON
  configurations today (1).
- Hooks for Copilot CLI and OpenCode, and process-based detection of running agents on Linux and Windows (today: ports, and app bundles on macOS) (1).
- The desktop app's own governance service on Linux (systemd user unit) and Windows; today it installs on macOS (1).
- Ollama proxy: a LaunchAgent / systemd unit to keep it running, prompt hashes and lengths in evidence, an approved
  model registry, and the same proxy for LM Studio and other OpenAI-compatible runtimes (1).
- Goose extensions through `tame mcp`; agentic-browser controls beyond inventory (2).
- Desktop app distribution: Developer ID signing and notarization (macOS), MSI (Windows) and .deb/AppImage (Linux)
  packages, auto-update, and a menu-bar status icon (1).
- Windows: verify that the pipe server is SYSTEM before trusting it, restrict the `state_dir` ACL, and attribute
  the user SID (before enforcing).
