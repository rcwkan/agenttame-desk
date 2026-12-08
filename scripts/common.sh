#!/usr/bin/env bash
# Common environment and helper functions for AgentTame Desk scripts.

# Strict mode
set -euo pipefail

# Ensure Cargo/Rust binaries are discovered even in subshells (e.g. Conda) where PATH lacks ~/.cargo/bin
if ! command -v cargo >/dev/null 2>&1; then
    if [[ -f "${HOME}/.cargo/env" ]]; then
        # shellcheck source=/dev/null
        source "${HOME}/.cargo/env" 2>/dev/null || true
    fi
    if ! command -v cargo >/dev/null 2>&1; then
        for rust_dir in "${HOME}/.cargo/bin" "/opt/homebrew/bin" "/usr/local/bin"; do
            if [[ -x "${rust_dir}/cargo" ]]; then
                export PATH="${rust_dir}:${PATH}"
                break
            fi
        done
    fi
fi

# Directory locations
SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPTS_DIR}/.." && pwd)"
AGENT_DIR="${PROJECT_ROOT}/desk"
MOBILE_AGENT_DIR="${PROJECT_ROOT}/go"
POLICY_DIR="${PROJECT_ROOT}/shared/policy"
DEV_RUNTIME_DIR="${DEV_RUNTIME_DIR:-${PROJECT_ROOT}/.dev_runtime}"

# Binary paths
BUILD_PROFILE="${BUILD_PROFILE:-release}"
TARGET_DIR="${AGENT_DIR}/target/${BUILD_PROFILE}"
BIN_TAME="${TARGET_DIR}/tame"
BIN_TAMED="${TARGET_DIR}/tamed"
BIN_TAMEHUB="${TARGET_DIR}/tamehub"
BIN_TAME_APP="${TARGET_DIR}/agenttame-desk"

# Workstation Desktop App path (macOS .app bundle)
DESKTOP_DIR="${AGENT_DIR}/target/desktop"
APP_WORKSTATION="${DESKTOP_DIR}/AgentTame Desk.app"
APP_DESK="${APP_WORKSTATION}"

has_desk() { [[ -d "${AGENT_DIR}" ]]; }
has_go() { [[ -d "${MOBILE_AGENT_DIR}" ]]; }
has_hub() { [[ -d "${CONTROL_CENTER_DIR}" ]]; }

# The AgentTame Hub & Web UI server (Java services, Kafka, and Angular console served by gateway)
CONTROL_CENTER_DIR="${PROJECT_ROOT}/hub"
HUB_RUN_DIR="${HUB_RUN_DIR:-${DEV_RUNTIME_DIR}/hub}"

# Default network and socket configuration
# Note: /tmp/tamed.sock avoids macOS /var/run permissions and sun_path length limits
TAME_SOCKET="${TAME_SOCKET:-/tmp/tamed.sock}"
HUB_HOST="${HUB_HOST:-127.0.0.1}"
HUB_PORT="${HUB_PORT:-8480}"
HUB_URL="http://${HUB_HOST}:${HUB_PORT}"

# This workstation's identity at the AgentTame Hub: the host name unless TAME_DEVICE_ID says otherwise
# (MDM templates the serial number in managed deployments).
DEVICE_ID="${TAME_DEVICE_ID:-$({ scutil --get LocalHostName 2>/dev/null || hostname -s 2>/dev/null; } | tr -c 'A-Za-z0-9._-' '-' | sed 's/-*$//')}"
DEVICE_ID="${DEVICE_ID:-workstation}"

# Runtime paths within DEV_RUNTIME_DIR
RUNTIME_STATE_DIR="${DEV_RUNTIME_DIR}/state"
RUNTIME_AGENT_CONFIG="${DEV_RUNTIME_DIR}/agent.json"
RUNTIME_SETTINGS="${DEV_RUNTIME_DIR}/settings.json"
RUNTIME_TAMED_LOG="${DEV_RUNTIME_DIR}/tamed.log"
RUNTIME_TAME_APP_PID="${DEV_RUNTIME_DIR}/agenttame-desk.pid"
RUNTIME_TAME_APP_LOG="${DEV_RUNTIME_DIR}/agenttame-desk.log"

# Colors for terminal output
if [[ -t 1 ]]; then
    BOLD="\033[1m"
    DIM="\033[2m"
    RESET="\033[0m"
    RED="\033[0;31m"
    GREEN="\033[0;32m"
    YELLOW="\033[0;33m"
    BLUE="\033[0;34m"
    MAGENTA="\033[0;35m"
    CYAN="\033[0;36m"
else
    BOLD=""
    DIM=""
    RESET=""
    RED=""
    GREEN=""
    YELLOW=""
    BLUE=""
    MAGENTA=""
    CYAN=""
fi

log_info() {
    echo -e "${BLUE}[INFO]${RESET} $*"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${RESET} $*"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${RESET} $*"
}

log_error() {
    echo -e "${RED}[ERROR]${RESET} $*" >&2
}

log_step() {
    echo -e "\n${BOLD}${CYAN}==>${RESET} ${BOLD}$*${RESET}"
}

ensure_runtime_dir() {
    mkdir -p "${DEV_RUNTIME_DIR}"
    mkdir -p "${RUNTIME_STATE_DIR}"
}

# Returns the local browser/client HTTP URL for an AgentTame Hub gateway bind host and port.
hub_console_url() {
    local host="${1:-${HUB_HOST}}"
    local port="${2:-${HUB_PORT}}"
    if [[ "${host}" == "0.0.0.0" || "${host}" == "::" ]]; then
        host="127.0.0.1"
    fi
    echo "http://${host}:${port}/"
}

# Agent link configuration for this workstation: the local AgentTame Hub, its pinned key, this device's identity.
write_agent_config() {
    local pubkey="$1"
    local cc_endpoint="${2:-${HUB_URL}}"
    # Normalize wildcard bind addresses (0.0.0.0 / ::) to loopback for the local daemon link
    cc_endpoint="${cc_endpoint/http:\/\/0.0.0.0:/http://127.0.0.1:}"
    cc_endpoint="${cc_endpoint/http:\/\/\[::\]:/http://127.0.0.1:}"
    cc_endpoint="${cc_endpoint/http:\/\/:::/http://127.0.0.1:}"
    cat > "${RUNTIME_AGENT_CONFIG}" <<CONFIG
{
  "control_center": "${cc_endpoint%/}",
  "bundle_public_key": "${pubkey}",
  "state_dir": "${RUNTIME_STATE_DIR}",
  "device_id": "${DEVICE_ID}",
  "poll_seconds": 10,
  "flush_seconds": 5
}
CONFIG
}

check_cargo() {
    if ! command -v cargo >/dev/null 2>&1; then
        if [[ -f "${HOME}/.cargo/env" ]]; then
            # shellcheck source=/dev/null
            source "${HOME}/.cargo/env" 2>/dev/null || true
        elif [[ -x "${HOME}/.cargo/bin/cargo" ]]; then
            export PATH="${HOME}/.cargo/bin:${PATH}"
        fi
    fi
    if ! command -v cargo >/dev/null 2>&1; then
        log_error "cargo is not installed or not in PATH."
        log_info "If installed via rustup, run: source ~/.cargo/env"
        log_info "Or install Rust from: https://rustup.rs"
        exit 1
    fi
}

ensure_binaries() {
    if ! has_desk; then
        log_info "skipping desk (not in this repository)"
        return 1
    fi
    local missing=0
    for bin in "${BIN_TAME}" "${BIN_TAMED}" "${BIN_TAMEHUB}"; do
        if [[ ! -x "${bin}" ]]; then
            missing=1
            break
        fi
    done

    if [[ "${missing}" -eq 1 ]]; then
        log_warn "Binaries not found in ${TARGET_DIR}. Building them now..."
        "${SCRIPTS_DIR}/build.sh" --agent-only --"${BUILD_PROFILE}"
    fi
}

# Builds the AgentTame Hub server and Angular console UI if missing (or unconditionally when $1 == 1).
ensure_hub() {
    if ! has_hub; then
        log_info "skipping hub (not in this repository)"
        return 0
    fi
    if [[ "${1:-0}" -eq 1 || ! -f "${CONTROL_CENTER_DIR}/gateway/target/gateway-0.1.1-exec.jar" || ! -d "${CONTROL_CENTER_DIR}/dev-kafka/target/lib" \
        || ! -f "${CONTROL_CENTER_DIR}/admin-ui/dist/admin-ui/browser/index.html" || ! -x "${AGENT_DIR}/target/release/tamehub" ]]; then
        log_step "Building the AgentTame Hub server and Web UI..."
        "${CONTROL_CENTER_DIR}/run.sh" build
    fi
}

# First start only: copies an earlier tamehub data folder into DATA, so workstations that pin its signing key stay linked.
# The folder is left as it is. Without IMPORT it is the one these scripts used, unless the data folder was chosen (OWN).
seed_hub_data() {
    local data="$1" import="$2" own="$3"
    if [[ -f "${data}/signing.pk8" ]]; then
        if [[ -n "${import}" ]]; then
            log_error "${data} has data already: --import is for the first start."
            exit 1
        fi
        return 0
    fi
    local legacy=0
    if [[ -z "${import}" ]]; then
        [[ -n "${own}" ]] && return 0
        if [[ -f "${DEV_RUNTIME_DIR}/cc/signing.pk8" ]]; then
            import="${DEV_RUNTIME_DIR}/cc"
        elif [[ -f "${DEV_RUNTIME_DIR}/signing.pk8" ]]; then
            import="${DEV_RUNTIME_DIR}"
            legacy=1
        else
            return 0
        fi
    elif [[ ! -f "${import}/signing.pk8" ]]; then
        log_error "${import} is not a tamehub data folder: it has no signing.pk8."
        exit 1
    fi
    log_step "Copying ${import} (signing key, policy, evidence) into ${data}..."
    local f files=(signing.pk8 policy bundles skills auth.json audit audit.jsonl console.json evidence.jsonl devices.json requests.json kill_switches.json alerts.json)
    [[ "${legacy}" -eq 1 ]] && files=(signing.pk8 bundles evidence.jsonl)
    (
        umask 077
        mkdir -p "${data}"
        for f in "${files[@]}"; do
            # The key last: until it is there, the copy starts over.
            [[ "${f}" != signing.pk8 && -e "${import}/${f}" ]] && cp -R "${import}/${f}" "${data}/"
        done
        cp "${import}/signing.pk8" "${data}/signing.pk8.part" && mv "${data}/signing.pk8.part" "${data}/signing.pk8"
    )
    log_success "Copied. ${import} is unchanged."
}

# The public half (hex) of a data folder's signing key: what workstations pin.
hub_public_key() {
    openssl pkey -inform DER -in "$1/signing.pk8" -pubout -outform DER | tail -c 65 | od -An -v -tx1 | tr -d ' \n'
}

stop_hub() {
    if ! has_hub; then
        log_info "skipping hub (not in this repository)"
        return 0
    fi
    HUB_RUN_DIR="${HUB_RUN_DIR}" "${CONTROL_CENTER_DIR}/run.sh" stop
}

ensure_desktop_binaries() {
    ensure_binaries
    if [[ ! -x "${BIN_TAME_APP}" ]]; then
        log_warn "Workstation desktop app binary not found in ${TARGET_DIR}. Building agenttame-desk..."
        check_cargo
        local profile_args=()
        if [[ "${BUILD_PROFILE}" == "release" ]]; then
            profile_args=(--release)
        fi
        (cd "${AGENT_DIR}" && cargo build "${profile_args[@]}" -p tame-desktop --bin agenttame-desk)
    fi
}

ensure_desktop_apps() {
    ensure_desktop_binaries
    if [[ "$(uname -s)" == "Darwin" ]]; then
        if [[ ! -d "${APP_WORKSTATION}" ]]; then
            log_warn "macOS app bundle not found in ${DESKTOP_DIR}. Packaging AgentTame Desk.app..."
            "${SCRIPTS_DIR}/package_desk.sh"
        fi
    fi
}

kill_process_by_pid_file() {
    local pid_file="$1"
    local name="$2"

    if [[ -f "${pid_file}" ]]; then
        local pid
        pid=$(cat "${pid_file}" 2>/dev/null || true)
        # Only a process of this project: after a restart the number may be someone else's.
        if [[ -n "${pid}" && "$(ps -o command= -p "${pid}" 2>/dev/null)" == *"${PROJECT_ROOT}"* ]]; then
            log_info "Stopping ${name} (PID: ${pid})..."
            kill "${pid}" 2>/dev/null || true
            for _ in {1..30}; do
                if ! kill -0 "${pid}" 2>/dev/null; then
                    break
                fi
                sleep 0.1
            done
            if kill -0 "${pid}" 2>/dev/null; then
                log_warn "${name} did not stop gracefully; sending SIGKILL..."
                kill -9 "${pid}" 2>/dev/null || true
            fi
        fi
        rm -f "${pid_file}"
    fi
}

wait_for_socket() {
    local socket_path="$1"
    local timeout_secs="${2:-5}"
    local waited=0
    local step=0.1

    while [[ ! -S "${socket_path}" ]]; do
        sleep "${step}"
        waited=$(echo "${waited} + ${step}" | bc 2>/dev/null || awk "BEGIN {print ${waited} + ${step}}")
        if (( $(echo "${waited} >= ${timeout_secs}" | bc -l 2>/dev/null || awk "BEGIN {print (${waited} >= ${timeout_secs})}") )); then
            return 1
        fi
    done
    return 0
}

wait_for_port() {
    local host="$1"
    local port="$2"
    local timeout_secs="${3:-5}"
    local waited=0
    local step=0.1

    while ! nc -z "${host}" "${port}" >/dev/null 2>&1; do
        sleep "${step}"
        waited=$(echo "${waited} + ${step}" | bc 2>/dev/null || awk "BEGIN {print ${waited} + ${step}}")
        if (( $(echo "${waited} >= ${timeout_secs}" | bc -l 2>/dev/null || awk "BEGIN {print (${waited} >= ${timeout_secs})}") )); then
            return 1
        fi
    done
    return 0
}

open_url_in_browser() {
    local url="$1"
    if [[ "$(uname)" == "Darwin" ]]; then
        open "${url}" >/dev/null 2>&1 || true
    elif command -v xdg-open >/dev/null 2>&1; then
        xdg-open "${url}" >/dev/null 2>&1 || true
    elif [[ -n "${WINDIR:-}" ]] && command -v cmd.exe >/dev/null 2>&1; then
        cmd.exe /C start "" "${url}" >/dev/null 2>&1 || true
    fi
}

# Locates the first local AgentTame Hub data directory containing signing.pk8 (empty if none).
mobile_cc_data_dir() {
    local candidate
    for candidate in "${1:-}" "${HUB_RUN_DIR}/data" "${DEV_RUNTIME_DIR}/hub/data" "${DEV_RUNTIME_DIR}/hub/data" "${DEV_RUNTIME_DIR}/cc" "${DEV_RUNTIME_DIR}"; do
        if [[ -n "${candidate}" && -f "${candidate}/signing.pk8" ]]; then
            echo "${candidate}"
            return 0
        fi
    done
    return 0
}

# Builds an agenttame://enroll?url=...&key=...[&device_id=...] deep link for iOS Simulator / Android Emulator.
mobile_enrollment_uri() {
    local cc_url="$1"
    local pubkey="$2"
    local device_id="${3:-}"
    cc_url="${cc_url/http:\/\/0.0.0.0:/http://127.0.0.1:}"
    cc_url="${cc_url/http:\/\/\[::\]:/http://127.0.0.1:}"
    cc_url="${cc_url/http:\/\/:::/http://127.0.0.1:}"
    cc_url="${cc_url%/}"
    python3 - "${cc_url}" "${pubkey}" "${device_id}" <<'PY'
import sys
import urllib.parse

url, key, dev = sys.argv[1], sys.argv[2], sys.argv[3]
params = [("url", url), ("key", key)]
if dev:
    params.append(("device_id", dev))
print("agenttame://enroll?" + urllib.parse.urlencode(params))
PY
}
