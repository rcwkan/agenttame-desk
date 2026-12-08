#!/usr/bin/env bash
# Runs the AgentTame Desk daemon (tamed) locally.

set -euo pipefail
SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPTS_DIR}/common.sh"

OBSERVE_FLAG=""
CUSTOM_POLICY="${POLICY_DIR}"
SOCKET_PATH="${TAME_SOCKET}"
CONFIG_FILE=""
SETTINGS_FILE="${RUNTIME_SETTINGS}"
BACKGROUND=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --observe)
            OBSERVE_FLAG="--observe"
            shift
            ;;
        --policy)
            CUSTOM_POLICY="$2"
            shift 2
            ;;
        --socket)
            SOCKET_PATH="$2"
            shift 2
            ;;
        --config)
            CONFIG_FILE="$2"
            shift 2
            ;;
        --settings)
            SETTINGS_FILE="$2"
            shift 2
            ;;
        --background)
            BACKGROUND=1
            shift
            ;;
        --debug)
            BUILD_PROFILE="debug"
            TARGET_DIR="${AGENT_DIR}/target/${BUILD_PROFILE}"
            BIN_TAMED="${TARGET_DIR}/tamed"
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Runs the AgentTame Desk daemon (tamed) locally."
            echo ""
            echo "Options:"
            echo "  --observe          Log decisions without blocking"
            echo "  --policy DIR       Directory with *.rego and data.json (default: shared/policy)"
            echo "  --socket PATH      Unix domain socket path (default: ${TAME_SOCKET})"
            echo "  --config FILE      Agent configuration JSON file linking to AgentTame Hub"
            echo "  --settings FILE    Device governance settings: levels and extra detection (default: .dev_runtime/settings.json)"
            echo "  --background       Run daemon in background (PID saved to .dev_runtime/tamed.pid)"
            echo "  --debug            Use debug binary instead of release"
            echo "  -h, --help         Show this help message"
            echo ""
            echo "Environment variables:"
            echo "  TAME_SOCKET          Overrides default socket path"
            echo "  BUILD_PROFILE      release (default) or debug"
            exit 0
            ;;
        *)
            log_error "Unknown option: $1"
            exit 1
            ;;
    esac
done

ensure_runtime_dir
ensure_binaries

# If an old socket file exists, remove it
if [[ -S "${SOCKET_PATH}" || -f "${SOCKET_PATH}" ]]; then
    log_info "Removing existing socket file at ${SOCKET_PATH}"
    rm -f "${SOCKET_PATH}"
fi

# Build arguments for tamed
TAMED_ARGS=()
if [[ -n "${OBSERVE_FLAG}" ]]; then
    TAMED_ARGS+=("${OBSERVE_FLAG}")
fi

if [[ -n "${CONFIG_FILE}" ]]; then
    if [[ ! -f "${CONFIG_FILE}" ]]; then
        log_error "Config file not found: ${CONFIG_FILE}"
        exit 1
    fi
    TAMED_ARGS+=("--config" "${CONFIG_FILE}")
fi

TAMED_ARGS+=("--policy" "${CUSTOM_POLICY}" "--settings" "${SETTINGS_FILE}")

export TAME_SOCKET="${SOCKET_PATH}"

log_step "Starting tamed..."
log_info "Binary:  ${BIN_TAMED}"
log_info "Socket:  ${SOCKET_PATH}"
log_info "Policy:  ${CUSTOM_POLICY}"
if [[ -n "${CONFIG_FILE}" ]]; then
    log_info "Config:  ${CONFIG_FILE}"
fi
log_info "Settings: ${SETTINGS_FILE}"
log_info "Mode:    $(if [[ -n "${OBSERVE_FLAG}" ]]; then echo "Observe (non-blocking)"; else echo "Enforce (blocking)"; fi)"
echo ""

if [[ "${BACKGROUND}" -eq 1 ]]; then
    PID_FILE="${DEV_RUNTIME_DIR}/tamed.pid"
    nohup "${BIN_TAMED}" "${TAMED_ARGS[@]}" > "${RUNTIME_TAMED_LOG}" 2>&1 &
    TAMED_PID=$!
    echo "${TAMED_PID}" > "${PID_FILE}"

    if wait_for_socket "${SOCKET_PATH}" 5; then
        log_success "tamed started in background (PID: ${TAMED_PID})"
        log_info "Logs: ${RUNTIME_TAMED_LOG}"
    else
        log_error "tamed failed to create socket within 5 seconds. Check logs: ${RUNTIME_TAMED_LOG}"
        cat "${RUNTIME_TAMED_LOG}" >&2
        exit 1
    fi
else
    # Foreground mode
    cleanup() {
        echo ""
        log_info "Shutting down tamed and cleaning up socket..."
        rm -f "${SOCKET_PATH}"
    }
    trap cleanup EXIT INT TERM

    echo -e "${DIM}Press Ctrl+C to stop tamed.${RESET}"
    echo -e "${DIM}Try testing in another terminal:${RESET}"
    echo -e "  TAME_SOCKET=\"${SOCKET_PATH}\" ${SCRIPTS_DIR}/test_hooks.sh"
    echo ""

    exec "${BIN_TAMED}" "${TAMED_ARGS[@]}"
fi

