#!/usr/bin/env bash
# Builds the workstation agent (tame, tamed, tamehub, and the AgentTame Desk desktop app)
# and the AgentTame Hub server + Angular Web UI.

set -euo pipefail
SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPTS_DIR}/common.sh"

PROFILE="release"
RUN_TESTS=0
DO_CLEAN=0
AGENT_ONLY=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --release)
            PROFILE="release"
            shift
            ;;
        --debug)
            PROFILE="debug"
            shift
            ;;
        --test)
            RUN_TESTS=1
            shift
            ;;
        --clean)
            DO_CLEAN=1
            shift
            ;;
        --agent-only)
            AGENT_ONLY=1
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --release    Build with optimizations (default)"
            echo "  --debug      Build in debug mode (faster compilation)"
            echo "  --test       Run the tests after the build"
            echo "  --clean      Run cargo clean before building"
            echo "  --agent-only Leave the AgentTame Hub server/UI out (it needs JDK 25, Maven and Node)"
            echo "  -h, --help   Show this help message"
            exit 0
            ;;
        *)
            log_error "Unknown option: $1"
            exit 1
            ;;
    esac
done

check_cargo

if has_desk; then
    cd "${AGENT_DIR}"

    if [[ "${DO_CLEAN}" -eq 1 ]]; then
        log_step "Cleaning desk build artifacts..."
        cargo clean
    fi

    log_step "Building desk and AgentTame Desk desktop app (${PROFILE} profile)..."
    if [[ "${PROFILE}" == "release" ]]; then
        cargo build --release -p tame -p tame-desktop --bin tame --bin tamed --bin tamehub --bin agenttame-desk
    else
        cargo build -p tame -p tame-desktop --bin tame --bin tamed --bin tamehub --bin agenttame-desk
    fi

    TARGET_DIR="${AGENT_DIR}/target/${PROFILE}"

    log_success "Desk build complete! Artifacts located in: ${TARGET_DIR}"
    echo ""
    printf "  %-10s %-12s %s\n" "Binary" "Size" "Path"
    printf "  %-10s %-12s %s\n" "------" "----" "----"
    for bin in tame tamed tamehub agenttame-desk; do
        bin_path="${TARGET_DIR}/${bin}"
        if [[ -f "${bin_path}" ]]; then
            size=$(ls -lh "${bin_path}" | awk '{print $5}')
            printf "  %-10s %-12s %s\n" "${bin}" "${size}" "${bin_path}"
        fi
    done
    echo ""
else
    log_info "skipping desk (not in this repository)"
fi

if has_go; then
    if [[ "${DO_CLEAN}" -eq 1 ]]; then
        log_step "Cleaning go build artifacts..."
        (cd "${MOBILE_AGENT_DIR}" && cargo clean)
    fi
    log_step "Building AgentTame Go Rust crates (${PROFILE} profile)..."
    if [[ "${PROFILE}" == "release" ]]; then
        (cd "${MOBILE_AGENT_DIR}" && cargo build --release)
    else
        (cd "${MOBILE_AGENT_DIR}" && cargo build)
    fi
else
    log_info "skipping go (not in this repository)"
fi

if [[ "${AGENT_ONLY}" -eq 0 ]]; then
    if has_hub; then
        log_step "Building the AgentTame Hub server and Web UI..."
        "${CONTROL_CENTER_DIR}/run.sh" build
    else
        log_info "skipping hub (not in this repository)"
    fi
fi

if [[ "${RUN_TESTS}" -eq 1 ]]; then
    log_step "Running tests..."
    if has_desk; then
        (cd "${AGENT_DIR}" && NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost cargo test)
    else
        log_info "skipping desk tests (not in this repository)"
    fi
    if has_go; then
        (cd "${MOBILE_AGENT_DIR}" && NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost cargo test)
    else
        log_info "skipping go tests (not in this repository)"
    fi
    if [[ "${AGENT_ONLY}" -eq 0 ]]; then
        if has_hub; then
            JAVA_HOME="$("${CONTROL_CENTER_DIR}/run.sh" java-home)" mvn -q -f "${CONTROL_CENTER_DIR}/pom.xml" verify
            npm --prefix "${CONTROL_CENTER_DIR}/admin-ui" test
        else
            log_info "skipping hub tests (not in this repository)"
        fi
    fi
    log_success "All tests passed!"
fi
