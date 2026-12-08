#!/usr/bin/env bash
# Cleanup script for AgentTame Desk local processes and runtime files.

set -euo pipefail
SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPTS_DIR}/common.sh"

CLEAN_ALL=0
CLEAN_STATE=0
CLEAN_BUILD=0
DAEMON_MODE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --daemon-mode)
            DAEMON_MODE=1
            shift
            ;;
        --all)
            CLEAN_ALL=1
            CLEAN_STATE=1
            CLEAN_BUILD=1
            shift
            ;;
        --state)
            CLEAN_STATE=1
            shift
            ;;
        --build)
            CLEAN_BUILD=1
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Stops running Workstation desktop app, daemon, and AgentTame Hub server processes,"
            echo "and cleans up temporary runtime files."
            echo ""
            echo "Options:"
            echo "  --daemon-mode Keep AI agent hooks in place (do not unhook)"
            echo "  --state       Also remove agent state and logs (settings and the AgentTame Hub's data stay)"
            echo "  --build       Also run cargo clean"
            echo "  --all         Stop processes, remove all dev_runtime files (the AgentTame Hub's signing key and evidence too) and build artifacts"
            echo "  -h, --help    Show this help message"
            exit 0
            ;;
        *)
            log_error "Unknown option: $1"
            exit 1
            ;;
    esac
done

log_step "Stopping local services and Workstation desktop app..."
kill_process_by_pid_file "${RUNTIME_TAME_APP_PID}" "agenttame-desk"
pkill -x "AgentTame Desk" 2>/dev/null || true
pkill -x "Workstation Governance" 2>/dev/null || true
pkill -x "agenttame-desk" 2>/dev/null || true
kill_process_by_pid_file "${DEV_RUNTIME_DIR}/tamed.pid" "tamed"
if has_hub; then
    [[ -d "${HUB_RUN_DIR}" ]] && stop_hub
else
    log_info "skipping hub (not in this repository)"
fi

# Left over from older versions of these scripts
kill_process_by_pid_file "${DEV_RUNTIME_DIR}/tamehub.pid" "tamehub"
kill_process_by_pid_file "${DEV_RUNTIME_DIR}/wgui.pid" "tame ui"
kill_process_by_pid_file "${DEV_RUNTIME_DIR}/agenttame-hub-app.pid" "agenttame-hub-app"
pkill -x "AgentTame Hub" 2>/dev/null || true
pkill -x "agenttame-hub-app" 2>/dev/null || true
kill_process_by_pid_file "${DEV_RUNTIME_DIR}/traffic.pid" "traffic generator"
kill_process_by_pid_file "${DEV_RUNTIME_DIR}/seed.pid" "demo seed"

# Unhook all AI agents unless daemon mode is explicitly kept on
if [[ "${DAEMON_MODE}" -ne 1 ]]; then
    log_step "Unhooking all AI agents..."
    if [[ -x "${BIN_TAME}" ]]; then
        "${BIN_TAME}" setup --remove 2>/dev/null || true
    elif command -v tame >/dev/null 2>&1; then
        tame setup --remove 2>/dev/null || true
    fi
fi

# Remove sockets and temp files
for s in "${TAME_SOCKET}" "/tmp/tamed.sock"; do
    if [[ -S "${s}" || -f "${s}" ]]; then
        log_info "Removing socket: ${s}"
        rm -f "${s}"
    fi
done
rm -f "${DEV_RUNTIME_DIR}/wgui.url" "${DEV_RUNTIME_DIR}/tamehub.url"

# Clean state if requested
if [[ "${CLEAN_STATE}" -eq 1 ]]; then
    log_info "Removing agent state, outbox, and logs (the AgentTame Hub keeps its evidence)..."
    rm -rf "${RUNTIME_STATE_DIR}" "${RUNTIME_TAMED_LOG}" "${RUNTIME_TAME_APP_LOG}" \
        "${DEV_RUNTIME_DIR}/tamehub.log" "${DEV_RUNTIME_DIR}/wgui.log" "${DEV_RUNTIME_DIR}/agenttame-hub-app.log" \
        "${DEV_RUNTIME_DIR}/traffic.log" "${DEV_RUNTIME_DIR}/seed.log"
fi

# Clean all runtime directory
if [[ "${CLEAN_ALL}" -eq 1 ]]; then
    log_info "Removing entire .dev_runtime directory: ${DEV_RUNTIME_DIR}"
    rm -rf "${DEV_RUNTIME_DIR}"
fi

# Clean cargo if requested
if [[ "${CLEAN_BUILD}" -eq 1 ]]; then
    check_cargo
    if has_desk; then
        log_info "Running cargo clean in ${AGENT_DIR}..."
        (cd "${AGENT_DIR}" && cargo clean)
    else
        log_info "skipping desk (not in this repository)"
    fi
    if has_go; then
        log_info "Running cargo clean in ${MOBILE_AGENT_DIR}..."
        (cd "${MOBILE_AGENT_DIR}" && cargo clean)
    else
        log_info "skipping go (not in this repository)"
    fi
fi

log_success "Cleanup complete."
