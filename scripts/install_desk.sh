#!/usr/bin/env bash
# AgentTame Desk installer & uninstaller for macOS and Linux.
# Works three ways:
#   1. Directly from an extracted release archive:  ./install.sh
#   2. From a local release tarball:                ./scripts/install_desk.sh --from-archive agenttame-desk-*.tar.gz
#   3. One-command remote install (with SHA-256 verification):
#        curl -fsSL https://raw.githubusercontent.com/rcwkan/agenttame-desk/main/scripts/install_desk.sh | bash

set -euo pipefail

REPO="${AGENTTAME_DESK_REPO:-rcwkan/agenttame-desk}"
VERSION="${AGENTTAME_DESK_VERSION:-latest}"
FROM_ARCHIVE=""
PREFIX=""
APP_DIR=""
SYSTEM_INSTALL=0
UNINSTALL=0
KEEP_HOOKS=0
KEEP_DISABLED=0
PURGE=0
DRY_RUN=0
YES=0

usage() {
    cat <<'EOF'
Usage: install_desk.sh [OPTIONS]

Install or uninstall AgentTame Desk (AgentTame Desk.app / agenttame-desk, tame, tamed, tamehub).

Options:
  --version <vX.Y.Z>       Release tag to download (default: latest)
  --repo <owner/repo>      GitHub repository slug (default: rcwkan/agenttame-desk)
  --from-archive <file>    Install offline from a local .tar.gz release archive
  --prefix <dir>           Install CLI prefix (default: ~/.local, or /usr/local with --system)
  --app-dir <dir>          macOS .app destination (default: /Applications if writable, else ~/Applications)
  --system                 Install system-wide (/usr/local and /Applications)
  --uninstall              Remove AgentTame Desk binaries, desktop entry, services, and app bundle
  --purge                  When uninstalling, also remove ~/.agenttame (complete uninstall)
  --keep-hooks             When uninstalling, keep AI agent hooks, MCP wrappers, and Ollama proxy
  --keep-disabled          When uninstalling, do not restore skills/MCPs disabled by AgentTame
  --dry-run                When uninstalling, preview actions without deleting anything
  -y, --yes                Skip confirmation prompts when uninstalling --purge
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            VERSION="${2:-}"
            shift 2
            ;;
        --repo)
            REPO="${2:-}"
            shift 2
            ;;
        --from-archive)
            FROM_ARCHIVE="${2:-}"
            shift 2
            ;;
        --prefix)
            PREFIX="${2:-}"
            shift 2
            ;;
        --app-dir)
            APP_DIR="${2:-}"
            shift 2
            ;;
        --system)
            SYSTEM_INSTALL=1
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        --purge)
            PURGE=1
            shift
            ;;
        --keep-hooks)
            KEEP_HOOKS=1
            shift
            ;;
        --keep-disabled)
            KEEP_DISABLED=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -y|--yes)
            YES=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

log()  { printf '[agenttame-desk] %s\n' "$*"; }
warn() { printf '[agenttame-desk] WARNING: %s\n' "$*" >&2; }
die()  { printf '[agenttame-desk] ERROR: %s\n' "$*" >&2; exit 1; }

OS_RAW="$(uname -s)"
case "${OS_RAW}" in
    Darwin) OS_NAME="macos" ;;
    Linux)  OS_NAME="linux" ;;
    *)      die "Unsupported operating system: ${OS_RAW} (supported: macOS, Linux)" ;;
esac

ARCH_RAW="$(uname -m)"
case "${ARCH_RAW}" in
    arm64|aarch64) ARCH_NAME="arm64" ;;
    x86_64|amd64)  ARCH_NAME="x86_64" ;;
    *)             die "Unsupported architecture: ${ARCH_RAW}" ;;
esac
PLATFORM="${OS_NAME}-${ARCH_NAME}"

if [[ -z "${PREFIX}" ]]; then
    if [[ "${SYSTEM_INSTALL}" -eq 1 || "${EUID:-$(id -u)}" -eq 0 ]]; then
        PREFIX="/usr/local"
    else
        PREFIX="${HOME}/.local"
    fi
fi
PREFIX="${PREFIX%/}"
BIN_DIR="${PREFIX}/bin"
DATA_DIR="${PREFIX}/share"

if [[ "${OS_NAME}" == "macos" && -z "${APP_DIR}" ]]; then
    if [[ "${SYSTEM_INSTALL}" -eq 1 || "${EUID:-$(id -u)}" -eq 0 || -w "/Applications" ]]; then
        APP_DIR="/Applications"
    else
        APP_DIR="${HOME}/Applications"
    fi
fi
APP_DIR="${APP_DIR%/}"

sha256_verify() {
    local checksum_file="$1"
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 -c "${checksum_file}"
    elif command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c "${checksum_file}"
    else
        die "Neither shasum nor sha256sum is installed to verify download integrity"
    fi
}

refresh_linux_caches() {
    local data_dir="$1"
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database "${data_dir}/applications" >/dev/null 2>&1 || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -q -t -f "${data_dir}/icons/hicolor" >/dev/null 2>&1 || true
    fi
}

do_uninstall() {
    local tame_bin=""
    for c in "${BIN_DIR}/tame" "${APP_DIR}/AgentTame Desk.app/Contents/MacOS/tame" "${HOME}/.local/bin/tame" "/usr/local/bin/tame"; do
        if [[ -x "${c}" ]]; then
            tame_bin="${c}"
            break
        fi
    done

    local args=(--keep-data)
    [[ "${PURGE}" -eq 1 ]] && args=()
    [[ "${KEEP_HOOKS}" -eq 1 ]] && args+=(--keep-hooks)
    [[ "${KEEP_DISABLED}" -eq 1 ]] && args+=(--keep-disabled)

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        if [[ -n "${tame_bin}" ]]; then
            "${tame_bin}" uninstall --dry-run "${args[@]+"${args[@]}"}"
            return 0
        fi
        log "Dry-run: would stop services and remove binaries under ${BIN_DIR}${APP_DIR:+ and ${APP_DIR}/AgentTame Desk.app}"
        return 0
    fi

    if [[ "${PURGE}" -eq 1 && "${YES}" -ne 1 ]]; then
        if [[ ! -t 0 ]]; then
            die "Non-interactive terminal with --purge: pass --yes to confirm deleting ${HOME}/.agenttame"
        fi
        read -r -p "Uninstall AgentTame Desk and delete all data in ${HOME}/.agenttame? [y/N] " reply
        case "${reply}" in
            [yY]|[yY][eE][sS]) ;;
            *) log "Uninstall cancelled."; return 0 ;;
        esac
    fi

    if command -v pkill >/dev/null 2>&1; then
        pkill -x "AgentTame Desk" >/dev/null 2>&1 || true
        pkill -x "agenttame-desk" >/dev/null 2>&1 || true
    fi

    if [[ -n "${tame_bin}" ]]; then
        log "Cleaning up hooks, MCP wrappers, and services via ${tame_bin}..."
        "${tame_bin}" uninstall --yes "${args[@]+"${args[@]}"}" || true
    fi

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
    [[ -O "/tmp/tamed.sock" ]] && rm -f "/tmp/tamed.sock" || true
    rm -f "${HOME}/.agenttame/tamed.sock" >/dev/null 2>&1 || true

    for bin in tame tamed tamehub agenttame-desk; do
        if [[ -e "${BIN_DIR}/${bin}" || -L "${BIN_DIR}/${bin}" ]]; then
            rm -f "${BIN_DIR}/${bin}"
            log "Removed ${BIN_DIR}/${bin}"
        fi
    done

    if [[ "${OS_NAME}" == "macos" ]]; then
        if [[ -d "${APP_DIR}/AgentTame Desk.app" ]]; then
            rm -rf "${APP_DIR}/AgentTame Desk.app"
            log "Removed ${APP_DIR}/AgentTame Desk.app"
        fi
    else
        rm -f "${DATA_DIR}/applications/agenttame-desk.desktop"
        rm -f "${DATA_DIR}/icons/hicolor/256x256/apps/agenttame-desk.png"
        rm -f "${DATA_DIR}/icons/hicolor/scalable/apps/agenttame-desk.svg"
        refresh_linux_caches "${DATA_DIR}"
        log "Removed desktop entry and icons under ${DATA_DIR}"
    fi

    if [[ "${PURGE}" -eq 1 ]]; then
        if [[ -e "${HOME}/.agenttame" || -L "${HOME}/.agenttame" ]]; then
            rm -rf "${HOME}/.agenttame"
            log "Removed ${HOME}/.agenttame"
        fi
        log "Complete uninstall finished."
    else
        log "Uninstall complete. Local settings and decision logs in ${HOME}/.agenttame were preserved (re-run with --purge to remove them too)."
    fi
}

if [[ "${UNINSTALL}" -eq 1 ]]; then
    do_uninstall
    exit 0
fi

TMP_DIR=""
cleanup() {
    if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
        rm -rf "${TMP_DIR}"
    fi
}
trap cleanup EXIT

SCRIPT_PATH="${BASH_SOURCE[0]:-$0}"
SCRIPT_DIR=""
if [[ -f "${SCRIPT_PATH}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${SCRIPT_PATH}")" && pwd)"
fi

SRC_DIR=""
if [[ -n "${FROM_ARCHIVE}" ]]; then
    [[ -f "${FROM_ARCHIVE}" ]] || die "Archive not found: ${FROM_ARCHIVE}"
    TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/agenttame-install.XXXXXX")"
    tar -C "${TMP_DIR}" -xzf "${FROM_ARCHIVE}"
    SRC_DIR="$(find "${TMP_DIR}" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
    [[ -n "${SRC_DIR}" && -d "${SRC_DIR}/bin" ]] || die "Invalid AgentTame Desk archive: ${FROM_ARCHIVE}"
elif [[ -n "${SCRIPT_DIR}" && -x "${SCRIPT_DIR}/bin/tame" ]]; then
    SRC_DIR="${SCRIPT_DIR}"
else
    command -v curl >/dev/null 2>&1 || die "curl is required for remote installation"
    TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/agenttame-install.XXXXXX")"

    AUTH_HEADER=()
    TOKEN="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
    if [[ -n "${TOKEN}" ]]; then
        AUTH_HEADER=(-H "Authorization: Bearer ${TOKEN}")
    fi

    if [[ "${VERSION}" == "latest" ]]; then
        log "Resolving latest AgentTame Desk release from ${REPO}..."
        TAG=""
        API_JSON="$(curl -fsSL ${AUTH_HEADER[@]+"${AUTH_HEADER[@]}"} "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null || true)"
        if [[ -n "${API_JSON}" ]]; then
            TAG="$(printf '%s' "${API_JSON}" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
        fi
        if [[ -z "${TAG}" ]] && command -v gh >/dev/null 2>&1; then
            TAG="$(gh release view --repo "${REPO}" --json tagName --jq '.tagName' 2>/dev/null || true)"
        fi
        [[ -n "${TAG}" ]] || die "Could not resolve latest release tag for ${REPO}. Pass --version v0.1.2 or --from-archive."
    else
        if [[ "${VERSION}" == v* ]]; then
            TAG="${VERSION}"
        else
            TAG="v${VERSION}"
        fi
    fi

    VER_NUM="${TAG#v}"
    TAR_NAME="agenttame-desk-${VER_NUM}-${PLATFORM}.tar.gz"
    BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

    log "Downloading ${TAR_NAME} (${TAG})..."
    if ! curl -fsSL ${AUTH_HEADER[@]+"${AUTH_HEADER[@]}"} -o "${TMP_DIR}/${TAR_NAME}" "${BASE_URL}/${TAR_NAME}" 2>/dev/null \
       || ! curl -fsSL ${AUTH_HEADER[@]+"${AUTH_HEADER[@]}"} -o "${TMP_DIR}/SHA256SUMS.txt" "${BASE_URL}/SHA256SUMS.txt" 2>/dev/null; then
        if command -v gh >/dev/null 2>&1; then
            gh release download "${TAG}" --repo "${REPO}" --pattern "${TAR_NAME}" --pattern "SHA256SUMS.txt" --dir "${TMP_DIR}" --clobber
        else
            die "Failed to download ${TAR_NAME} or SHA256SUMS.txt from ${BASE_URL}"
        fi
    fi

    grep -F "  ${TAR_NAME}" "${TMP_DIR}/SHA256SUMS.txt" > "${TMP_DIR}/verify.sha256" \
        || grep -F " ${TAR_NAME}" "${TMP_DIR}/SHA256SUMS.txt" > "${TMP_DIR}/verify.sha256" \
        || die "Checksum entry for ${TAR_NAME} missing from SHA256SUMS.txt"

    log "Verifying SHA-256 checksum..."
    (cd "${TMP_DIR}" && sha256_verify "verify.sha256")

    mkdir -p "${TMP_DIR}/extracted"
    tar -C "${TMP_DIR}/extracted" -xzf "${TMP_DIR}/${TAR_NAME}"
    SRC_DIR="$(find "${TMP_DIR}/extracted" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
    [[ -n "${SRC_DIR}" && -d "${SRC_DIR}/bin" ]] || die "Extracted archive is missing bin/"
fi

mkdir -p "${BIN_DIR}" || die "Cannot create ${BIN_DIR} (try sudo or --prefix ~/.local)"

if [[ "${OS_NAME}" == "macos" && -d "${SRC_DIR}/AgentTame Desk.app" ]]; then
    mkdir -p "${APP_DIR}" || die "Cannot create ${APP_DIR} (try sudo or --app-dir ~/Applications)"
    DEST_APP="${APP_DIR}/AgentTame Desk.app"
    rm -rf "${DEST_APP}"
    cp -R "${SRC_DIR}/AgentTame Desk.app" "${DEST_APP}"
    xattr -dr com.apple.quarantine "${DEST_APP}" 2>/dev/null || true
    for bin in tame tamed agenttame-desk; do
        ln -sf "${DEST_APP}/Contents/MacOS/${bin}" "${BIN_DIR}/${bin}"
    done
    cp "${SRC_DIR}/bin/tamehub" "${BIN_DIR}/tamehub"
    chmod 755 "${BIN_DIR}/tamehub"
    log "Installed ${DEST_APP}"
    log "Linked CLI binaries in ${BIN_DIR}"
else
    for bin in tame tamed tamehub agenttame-desk; do
        [[ -f "${SRC_DIR}/bin/${bin}" ]] || die "Missing binary in package: bin/${bin}"
        cp "${SRC_DIR}/bin/${bin}" "${BIN_DIR}/${bin}"
        chmod 755 "${BIN_DIR}/${bin}"
    done
    log "Installed CLI and desktop binaries in ${BIN_DIR}"

    if [[ "${OS_NAME}" == "linux" ]]; then
        mkdir -p "${DATA_DIR}/applications" \
                 "${DATA_DIR}/icons/hicolor/256x256/apps" \
                 "${DATA_DIR}/icons/hicolor/scalable/apps"
        cat > "${DATA_DIR}/applications/agenttame-desk.desktop" <<EOF
[Desktop Entry]
Name=AgentTame Desk
Comment=Workstation runtime AI governance
Exec=${BIN_DIR}/agenttame-desk
Icon=agenttame-desk
Terminal=false
Type=Application
Categories=Utility;Security;System;
StartupWMClass=agenttame-desk
EOF
        chmod 644 "${DATA_DIR}/applications/agenttame-desk.desktop"
        if [[ -f "${SRC_DIR}/share/icons/desk.png" ]]; then
            cp "${SRC_DIR}/share/icons/desk.png" "${DATA_DIR}/icons/hicolor/256x256/apps/agenttame-desk.png"
            chmod 644 "${DATA_DIR}/icons/hicolor/256x256/apps/agenttame-desk.png"
        fi
        if [[ -f "${SRC_DIR}/share/icons/desk.svg" ]]; then
            cp "${SRC_DIR}/share/icons/desk.svg" "${DATA_DIR}/icons/hicolor/scalable/apps/agenttame-desk.svg"
            chmod 644 "${DATA_DIR}/icons/hicolor/scalable/apps/agenttame-desk.svg"
        fi
        refresh_linux_caches "${DATA_DIR}"
        log "Installed desktop launcher in ${DATA_DIR}/applications/agenttame-desk.desktop"
    fi
fi

echo
log "AgentTame Desk installed successfully."
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    echo "  Add to PATH:  export PATH=\"${BIN_DIR}:\$PATH\""
fi
if [[ "${OS_NAME}" == "macos" && -d "${APP_DIR}/AgentTame Desk.app" ]]; then
    echo "  Launch UI:    open -a \"${APP_DIR}/AgentTame Desk.app\""
else
    echo "  Launch UI:    agenttame-desk"
fi
echo "  Verify CLI:   \"${BIN_DIR}/tame\" version && \"${BIN_DIR}/tame\" status"
