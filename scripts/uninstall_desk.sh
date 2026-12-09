#!/usr/bin/env bash
# Complete uninstaller for AgentTame Desk (macOS and Linux).
# Stops running services/processes, disconnects AI hooks, unwraps stdio MCP servers,
# restores locally disabled skills/MCPs, removes ~/.agenttame data, and removes
# installed app bundles, CLI binaries, and desktop entries.

set -euo pipefail

PREFIX=""
APP_DIR=""
SYSTEM_INSTALL=0
KEEP_DATA=0
KEEP_APP=0
KEEP_HOOKS=0
KEEP_DISABLED=0
DRY_RUN=0
YES=0

usage() {
    cat <<'EOF'
Usage: uninstall_desk.sh [OPTIONS]

Completely uninstall AgentTame Desk from this workstation.

Options:
  --dry-run        Show what would be removed without making any changes
  --keep-data      Keep local settings, honeytokens, and logs in ~/.agenttame
  --keep-app       Keep installed app bundle, CLI binaries, and desktop entries
  --keep-hooks     Keep AI agent hooks, wrapped MCP configs, and Ollama proxy
  --keep-disabled  Do not restore skills/MCP servers disabled by AgentTame
  --prefix <dir>   CLI prefix used during install (default: ~/.local, or /usr/local with --system)
  --app-dir <dir>  macOS .app directory (default: checks /Applications and ~/Applications)
  --system         Include system-wide paths (/usr/local and /Applications)
  -y, --yes        Skip confirmation prompt
  -h, --help       Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)        DRY_RUN=1; shift ;;
        --keep-data)      KEEP_DATA=1; shift ;;
        --keep-app)       KEEP_APP=1; shift ;;
        --keep-hooks)     KEEP_HOOKS=1; shift ;;
        --keep-disabled)  KEEP_DISABLED=1; shift ;;
        --prefix)         PREFIX="${2:-}"; shift 2 ;;
        --app-dir)        APP_DIR="${2:-}"; shift 2 ;;
        --system)         SYSTEM_INSTALL=1; shift ;;
        -y|--yes)         YES=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *)
            echo "Error: Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

log()  { printf '[agenttame-desk] %s\n' "$*"; }
warn() { printf '[agenttame-desk] WARNING: %s\n' "$*" >&2; }

OS_RAW="$(uname -s)"
case "${OS_RAW}" in
    Darwin) OS_NAME="macos" ;;
    Linux)  OS_NAME="linux" ;;
    *)      OS_NAME="other" ;;
esac

if [[ -z "${PREFIX}" ]]; then
    if [[ "${SYSTEM_INSTALL}" -eq 1 || "${EUID:-$(id -u)}" -eq 0 ]]; then
        PREFIX="/usr/local"
    else
        PREFIX="${HOME}/.local"
    fi
fi
PREFIX="${PREFIX%/}"
BIN_DIR="${PREFIX}/bin"

find_tame_bin() {
    local candidates=(
        "${BIN_DIR}/tame"
        "${HOME}/.local/bin/tame"
        "/usr/local/bin/tame"
        "/Applications/AgentTame Desk.app/Contents/MacOS/tame"
        "${HOME}/Applications/AgentTame Desk.app/Contents/MacOS/tame"
    )
    for c in "${candidates[@]}"; do
        if [[ -x "${c}" ]]; then
            printf '%s\n' "${c}"
            return 0
        fi
    done
    if command -v tame >/dev/null 2>&1; then
        command -v tame
        return 0
    fi
    return 1
}

TAME_BIN="$(find_tame_bin || true)"

TAME_ARGS=()
[[ "${KEEP_DATA}" -eq 1 ]] && TAME_ARGS+=(--keep-data)
[[ "${KEEP_APP}" -eq 1 ]] && TAME_ARGS+=(--keep-app)
[[ "${KEEP_HOOKS}" -eq 1 ]] && TAME_ARGS+=(--keep-hooks)
[[ "${KEEP_DISABLED}" -eq 1 ]] && TAME_ARGS+=(--keep-disabled)

if [[ "${DRY_RUN}" -eq 1 ]]; then
    if [[ -n "${TAME_BIN}" ]]; then
        exec "${TAME_BIN}" uninstall --dry-run "${TAME_ARGS[@]+"${TAME_ARGS[@]}"}"
    fi
    log "Dry-run (tame binary not found; showing shell cleanup plan):"
    [[ "${KEEP_HOOKS}" -eq 0 ]] && log "  - Stop LaunchAgents (com.agenttame.tamed, com.agenttame.ollama-proxy) and logs"
    [[ "${KEEP_DATA}" -eq 0 && -e "${HOME}/.agenttame" ]] && log "  - Remove ${HOME}/.agenttame"
    if [[ "${KEEP_APP}" -eq 0 ]]; then
        for d in "${BIN_DIR}" "${HOME}/.local/bin" "/usr/local/bin"; do
            for b in tame tamed tamehub agenttame-desk; do
                [[ -e "${d}/${b}" || -L "${d}/${b}" ]] && log "  - Remove ${d}/${b}"
            done
        done
        if [[ "${OS_NAME}" == "macos" ]]; then
            for a in ${APP_DIR:+"${APP_DIR}/AgentTame Desk.app"} "/Applications/AgentTame Desk.app" "${HOME}/Applications/AgentTame Desk.app"; do
                [[ -e "${a}" ]] && log "  - Remove ${a}"
            done
        fi
    fi
    exit 0
fi

if [[ "${YES}" -ne 1 ]]; then
    printf 'This will uninstall AgentTame Desk'
    [[ "${KEEP_HOOKS}" -eq 0 ]] && printf ', disconnect AI hooks & unwrap MCP servers'
    [[ "${KEEP_DATA}" -eq 0 ]] && printf ', delete %s/.agenttame' "${HOME}"
    [[ "${KEEP_APP}" -eq 0 ]] && printf ', and remove installed binaries/apps'
    printf '.\n'
    if [[ ! -t 0 ]]; then
        warn "Non-interactive terminal detected; pass --yes to confirm or --dry-run to preview."
        exit 2
    fi
    read -r -p "Proceed with complete uninstall? [y/N] " reply
    case "${reply}" in
        [yY]|[yY][eE][sS]) ;;
        *) log "Uninstall cancelled."; exit 0 ;;
    esac
fi

# 1. Stop running desktop UI first so it doesn't re-hook agents on teardown or race binary removal
if command -v pkill >/dev/null 2>&1; then
    pkill -x "AgentTame Desk" >/dev/null 2>&1 || true
    pkill -x "agenttame-desk" >/dev/null 2>&1 || true
fi

# 2. Run built-in `tame uninstall` if available (cleans hooks, MCP wrappers, disabled items, Ollama proxy, LaunchAgents)
if [[ -n "${TAME_BIN}" ]]; then
    log "Running ${TAME_BIN} uninstall..."
    "${TAME_BIN}" uninstall --yes "${TAME_ARGS[@]+"${TAME_ARGS[@]}"}" || true
fi

# 3. Ensure user daemon / LaunchAgents / sockets are cleaned even if `tame` was missing
if [[ "${OS_NAME}" == "macos" ]] && command -v launchctl >/dev/null 2>&1; then
    UID_CUR="$(id -u)"
    launchctl bootout "gui/${UID_CUR}/com.agenttame.tamed" >/dev/null 2>&1 || true
    launchctl bootout "gui/${UID_CUR}/com.agenttame.ollama-proxy" >/dev/null 2>&1 || true
fi

rm -f "${HOME}/Library/LaunchAgents/com.agenttame.tamed.plist" \
      "${HOME}/Library/LaunchAgents/com.agenttame.ollama-proxy.plist" \
      "${HOME}/Library/Logs/tame-ollama-proxy.log"

if command -v pkill >/dev/null 2>&1; then
    pkill -u "$(id -u)" -x "tamed" >/dev/null 2>&1 || true
fi

if [[ -O "/tmp/tamed.sock" ]]; then
    rm -f "/tmp/tamed.sock" || true
fi
rm -f "${HOME}/.agenttame/tamed.sock" >/dev/null 2>&1 || true

# 4. Data directory removal
if [[ "${KEEP_DATA}" -eq 0 && -n "${HOME:-}" && ( -e "${HOME}/.agenttame" || -L "${HOME}/.agenttame" ) ]]; then
    if [[ -L "${HOME}/.agenttame" ]]; then
        rm -f "${HOME}/.agenttame"
    else
        rm -rf "${HOME}/.agenttame"
    fi
    log "Removed ${HOME}/.agenttame"
fi

# 5. Installed binaries, app bundles & Linux desktop files
NEEDS_SUDO=()
remove_target() {
    local target="${1:-}"
    case "${target}" in
        ""|"/"|"${HOME:-}"|"${HOME:-}/")
            warn "Refusing unsafe removal target: '${target}'"
            return 1
            ;;
    esac
    if [[ ! -e "${target}" && ! -L "${target}" ]]; then
        return 0
    fi
    local parent
    parent="$(dirname "${target}")"
    if [[ -w "${parent}" || "${EUID:-$(id -u)}" -eq 0 ]]; then
        if [[ -L "${target}" ]]; then
            rm -f "${target}"
        else
            rm -rf "${target}"
        fi
        log "Removed ${target}"
    else
        NEEDS_SUDO+=("${target}")
    fi
}

if [[ "${KEEP_APP}" -eq 0 ]]; then
    SEEN_BINS=()
    for dir in "${BIN_DIR}" "${HOME}/.local/bin" "/usr/local/bin"; do
        for bin in tame tamed tamehub agenttame-desk; do
            p="${dir}/${bin}"
            skip=0
            for s in "${SEEN_BINS[@]+"${SEEN_BINS[@]}"}"; do
                [[ "${s}" == "${p}" ]] && skip=1 && break
            done
            [[ "${skip}" -eq 1 ]] && continue
            SEEN_BINS+=("${p}")
            remove_target "${p}"
        done
    done

    if [[ "${OS_NAME}" == "macos" ]]; then
        SEEN_APPS=()
        for app_parent in ${APP_DIR:+"${APP_DIR}"} "/Applications" "${HOME}/Applications"; do
            p="${app_parent%/}/AgentTame Desk.app"
            skip=0
            for s in "${SEEN_APPS[@]+"${SEEN_APPS[@]}"}"; do
                [[ "${s}" == "${p}" ]] && skip=1 && break
            done
            [[ "${skip}" -eq 1 ]] && continue
            SEEN_APPS+=("${p}")
            remove_target "${p}"
        done
    else
        for share_dir in "${PREFIX}/share" "${HOME}/.local/share" "/usr/local/share"; do
            remove_target "${share_dir}/applications/agenttame-desk.desktop"
            remove_target "${share_dir}/icons/hicolor/256x256/apps/agenttame-desk.png"
            remove_target "${share_dir}/icons/hicolor/scalable/apps/agenttame-desk.svg"
            if [[ -d "${share_dir}/applications" ]] && command -v update-desktop-database >/dev/null 2>&1; then
                update-desktop-database "${share_dir}/applications" >/dev/null 2>&1 || true
            fi
            if [[ -d "${share_dir}/icons/hicolor" ]] && command -v gtk-update-icon-cache >/dev/null 2>&1; then
                gtk-update-icon-cache -q -t -f "${share_dir}/icons/hicolor" >/dev/null 2>&1 || true
            fi
        done
    fi

    PKG_FORGET=0
    if [[ "${OS_NAME}" == "macos" ]] && command -v pkgutil >/dev/null 2>&1; then
        if pkgutil --pkg-info com.agenttame.desk >/dev/null 2>&1; then
            if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
                pkgutil --forget com.agenttame.desk >/dev/null 2>&1 || true
            else
                PKG_FORGET=1
            fi
        fi
    fi

    if [[ "${#NEEDS_SUDO[@]}" -gt 0 || "${PKG_FORGET:-0}" -eq 1 ]]; then
        warn "Some system-wide items require administrator privileges to remove:"
        if [[ "${#NEEDS_SUDO[@]}" -gt 0 ]]; then
            printf '  sudo rm -rf'
            for item in "${NEEDS_SUDO[@]}"; do
                printf ' %q' "${item}"
            done
            if [[ "${PKG_FORGET:-0}" -eq 1 ]]; then
                printf ' && sudo pkgutil --forget com.agenttame.desk'
            fi
            printf '\n'
        elif [[ "${PKG_FORGET:-0}" -eq 1 ]]; then
            printf '  sudo pkgutil --forget com.agenttame.desk\n'
        fi
    fi
fi

log "AgentTame Desk uninstall finished."
