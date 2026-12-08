#!/usr/bin/env bash
# Runs the AgentTame Desk native desktop application (AgentTame Desk.app / agenttame-desk).

set -euo pipefail
SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPTS_DIR}/common.sh"

USE_APP_BUNDLE=0
if [[ "$(uname -s)" == "Darwin" ]]; then
    USE_APP_BUNDLE=1
fi
START_DAEMON=1
SOCKET_PATH="${TAME_SOCKET}"
CONFIG_FILE=""
STANDALONE=0
SMOKE=0
REBUILD=0
DAEMON_MODE=0
DAEMONIZE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --daemon-mode)
            DAEMON_MODE=1
            shift
            ;;
        --daemonize|-d|--background)
            DAEMONIZE=1
            shift
            ;;
        --app)
            USE_APP_BUNDLE=1
            shift
            ;;
        --bin)
            USE_APP_BUNDLE=0
            shift
            ;;
        --no-daemon)
            START_DAEMON=0
            shift
            ;;
        --socket)
            SOCKET_PATH="$2"
            shift 2
            ;;
        --config)
            CONFIG_FILE="$2"
            shift 2
            ;;
        --standalone)
            STANDALONE=1
            shift
            ;;
        --smoke)
            SMOKE=1
            shift
            ;;
        --no-build)
            REBUILD=0
            shift
            ;;
        --rebuild)
            REBUILD=1
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Runs the AgentTame Desk desktop app in a native OS window."
            echo ""
            echo "Options:"
            echo "  --app             Launch macOS .app bundle via 'open' (default on macOS)"
            echo "  --bin             Run agenttame-desk binary directly in foreground"
            echo "  --socket PATH     Daemon socket path (default: ${TAME_SOCKET})"
            echo "  --config FILE     AgentTame Hub link config for tamed (defaults to .dev_runtime/agent.json if present)"
            echo "  --standalone      Start tamed standalone without an AgentTame Hub link config"
            echo "  --no-daemon       Do not automatically start tamed daemon if not running"
            echo "  --daemon-mode     Keep governance daemon running and AI agents hooked after window closes"
            echo "  --daemonize, -d   Launch in background and return to shell immediately"
            echo "  --rebuild         Rebuild binaries / macOS .app bundle before starting"
            echo "  --no-build        Build only if missing (default)"
            echo "  --smoke           Run headless smoke test (renders window, prints text, and exits)"
            echo "  -h, --help        Show this help message"
            exit 0
            ;;
        *)
            log_error "Unknown option: $1"
            exit 1
            ;;
    esac
done

ensure_runtime_dir
has_desk || { log_error "desk/ not found in this repository"; exit 1; }

if [[ "${REBUILD}" -eq 1 ]]; then
    log_step "Rebuilding AgentTame Desk desktop app..."
    if [[ "${USE_APP_BUNDLE}" -eq 1 && "$(uname -s)" == "Darwin" ]]; then
        "${SCRIPTS_DIR}/package_desk.sh"
    else
        check_cargo
        local_profile_args=()
        [[ "${BUILD_PROFILE}" == "release" ]] && local_profile_args=(--release)
        (cd "${AGENT_DIR}" && cargo build "${local_profile_args[@]}" -p tame -p tame-desktop --bin tame --bin tamed --bin agenttame-desk)
    fi
else
    if [[ "${USE_APP_BUNDLE}" -eq 1 && "$(uname -s)" == "Darwin" && "${SMOKE}" -eq 0 ]]; then
        ensure_desktop_apps
    else
        ensure_desktop_binaries
    fi
fi

export TAME_SOCKET="${SOCKET_PATH}"
if [[ "${DAEMON_MODE}" -eq 1 ]]; then
    export TAME_DAEMON_MODE=1
fi

# Check if daemon is running, start if requested
STARTED_DAEMON_HERE=0
if [[ ! -S "${SOCKET_PATH}" ]]; then
    if [[ "${START_DAEMON}" -eq 1 ]]; then
        DAEMON_ARGS=(--background --socket "${SOCKET_PATH}")
        if [[ "${STANDALONE}" -eq 0 ]]; then
            if [[ -n "${CONFIG_FILE}" ]]; then
                DAEMON_ARGS+=(--config "${CONFIG_FILE}")
            elif [[ -f "${RUNTIME_AGENT_CONFIG}" ]]; then
                DAEMON_ARGS+=(--config "${RUNTIME_AGENT_CONFIG}")
            fi
        fi
        log_info "Starting governance daemon (tamed) in background on ${SOCKET_PATH}..."
        "${SCRIPTS_DIR}/run_daemon.sh" "${DAEMON_ARGS[@]}"
        STARTED_DAEMON_HERE=1
    else
        log_warn "tamed socket not found at: ${SOCKET_PATH}"
        log_info "The desktop app will show 'Not reachable' until tamed is started."
    fi
fi

if [[ "${SMOKE}" -eq 1 ]]; then
    log_step "Running smoke test on AgentTame Desk desktop app..."
    SMOKE_STATUS=0
    env TAME_APP_SMOKE=1 TAME_SOCKET="${SOCKET_PATH}" "${BIN_TAME_APP}" --socket "${SOCKET_PATH}" || SMOKE_STATUS=$?
    if [[ "${STARTED_DAEMON_HERE}" -eq 1 ]]; then
        kill_process_by_pid_file "${DEV_RUNTIME_DIR}/tamed.pid" "tamed" 2>/dev/null || true
        rm -f "${SOCKET_PATH}"
    fi
    exit "${SMOKE_STATUS}"
fi

# Hook installed AI agents when starting the workstation app
log_step "Hooking installed AI agents for AgentTame Desk..."
if [[ -x "${BIN_TAME}" ]]; then
    "${BIN_TAME}" setup || true
elif command -v tame >/dev/null 2>&1; then
    tame setup || true
fi

# Terminate any previously running AgentTame Desk window so it starts cleanly
pkill -x "AgentTame Desk" 2>/dev/null || true
kill_process_by_pid_file "${RUNTIME_TAME_APP_PID}" "agenttame-desk"
pkill -x "agenttame-desk" 2>/dev/null || true

APP_ARGS=("--socket" "${SOCKET_PATH}")
if [[ "${DAEMON_MODE}" -eq 1 || "${DAEMONIZE}" -eq 1 ]]; then
    APP_ARGS+=("--daemon-mode")
fi

if [[ "${DAEMONIZE}" -eq 1 ]]; then
    if [[ "${USE_APP_BUNDLE}" -eq 1 && "$(uname -s)" == "Darwin" ]]; then
        log_step "Launching AgentTame Desk.app in background..."
        open "${APP_WORKSTATION}" --args "${APP_ARGS[@]}"
    else
        log_step "Launching AgentTame Desk desktop app in background..."
        nohup env TAME_SOCKET="${SOCKET_PATH}" "${BIN_TAME_APP}" "${APP_ARGS[@]}" > "${RUNTIME_TAME_APP_LOG}" 2>&1 &
        echo "$!" > "${RUNTIME_TAME_APP_PID}"
    fi
    log_success "AgentTame Desk desktop app launched (socket: ${SOCKET_PATH})."
    log_info "To stop background services, run: ${SCRIPTS_DIR}/clean.sh"
    exit 0
fi

APP_WAIT_PID=""
cleanup() {
    kill "${APP_WAIT_PID}" 2>/dev/null || true
    pkill -x "AgentTame Desk" 2>/dev/null || true
    kill_process_by_pid_file "${RUNTIME_TAME_APP_PID}" "agenttame-desk"
    pkill -x "agenttame-desk" 2>/dev/null || true
    echo ""
    if [[ "${DAEMON_MODE}" -ne 1 ]]; then
        if [[ "${STARTED_DAEMON_HERE}" -eq 1 ]]; then
            log_step "Unhooking AI agents and stopping local tamed (daemon mode is off)..."
            if [[ -x "${BIN_TAME}" ]]; then
                "${BIN_TAME}" setup --remove 2>/dev/null || true
            elif command -v tame >/dev/null 2>&1; then
                tame setup --remove 2>/dev/null || true
            fi
            kill_process_by_pid_file "${DEV_RUNTIME_DIR}/tamed.pid" "tamed" 2>/dev/null || true
            rm -f "${SOCKET_PATH}"
        else
            log_info "Leaving existing governance daemon on ${SOCKET_PATH} running."
        fi
    else
        log_info "Daemon mode is on: keeping tamed daemon and AI agent hooks active in background."
    fi
    log_success "AgentTame Desk desktop app closed."
}
trap cleanup EXIT
trap 'exit 0' INT TERM

if [[ "${USE_APP_BUNDLE}" -eq 1 && "$(uname -s)" == "Darwin" ]]; then
    log_step "Running AgentTame Desk.app..."
    log_info "App:    ${APP_WORKSTATION}"
    log_info "Socket: ${SOCKET_PATH}"
    echo -e "${DIM}Close the application window or press Ctrl+C to exit.${RESET}"
    echo ""
    open -W "${APP_WORKSTATION}" --args "${APP_ARGS[@]}" &
    APP_WAIT_PID=$!
    wait "${APP_WAIT_PID}" || true
else
    log_step "Running AgentTame Desk desktop app (native window)..."
    log_info "Binary: ${BIN_TAME_APP}"
    log_info "Socket: ${SOCKET_PATH}"
    echo -e "${DIM}Close the application window or press Ctrl+C to exit.${RESET}"
    echo ""
    "${BIN_TAME_APP}" "${APP_ARGS[@]}" &
    APP_WAIT_PID=$!
    echo "${APP_WAIT_PID}" > "${RUNTIME_TAME_APP_PID}"
    wait "${APP_WAIT_PID}" || true
fi
