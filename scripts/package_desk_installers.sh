#!/usr/bin/env bash
# Builds and packages native easy-installers for AgentTame Desk:
#   macOS: AgentTame-Desk-<version>-macos-<arch>.pkg, .dmg, portable .tar.gz, SHA256SUMS-macos-<arch>.txt
#   Linux: agenttame-desk_<version>_<deb_arch>.deb (when dpkg-deb exists), universal .tar.gz, SHA256SUMS-linux-<arch>.txt
# Usage: ./scripts/package_desk_installers.sh [VERSION] [--skip-build] [--out-dir DIR]

set -euo pipefail
SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPTS_DIR}/common.sh"

has_desk || { log_info "skipping desk installers (desk/ not in this repository)"; exit 0; }

VERSION=""
SKIP_BUILD=0
OUT_DIR=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        --out-dir)
            OUT_DIR="${2:-}"
            shift 2
            ;;
        -h|--help)
            cat <<'EOF'
Usage: package_desk_installers.sh [VERSION] [--skip-build] [--out-dir DIR]
EOF
            exit 0
            ;;
        -*)
            log_error "Unknown option: $1"
            exit 1
            ;;
        *)
            if [[ -z "${VERSION}" ]]; then
                VERSION="$1"
            else
                log_error "Unexpected argument: $1"
                exit 1
            fi
            shift
            ;;
    esac
done

if [[ -z "${VERSION}" ]]; then
    VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "${AGENT_DIR}/Cargo.toml" | head -1)"
fi
VERSION="${VERSION#v}"
[[ -n "${VERSION}" ]] || { log_error "Could not determine version"; exit 1; }

UNAME_S="$(uname -s)"
case "${UNAME_S}" in
    Darwin) OS_NAME="macos" ;;
    Linux)  OS_NAME="linux" ;;
    *)      log_error "Unsupported OS: ${UNAME_S}"; exit 1 ;;
esac

UNAME_M="$(uname -m)"
case "${UNAME_M}" in
    arm64|aarch64) ARCH_NAME="arm64"; DEB_ARCH="arm64" ;;
    x86_64|amd64)  ARCH_NAME="x86_64"; DEB_ARCH="amd64" ;;
    *)             ARCH_NAME="${UNAME_M}"; DEB_ARCH="${UNAME_M}" ;;
esac

PLATFORM="${OS_NAME}-${ARCH_NAME}"
OUT_DIR="${OUT_DIR:-${PROJECT_ROOT}/dist/installers/v${VERSION}}"
mkdir -p "${OUT_DIR}"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/atd-installers.XXXXXX")"
trap 'rm -rf "${WORK}"' EXIT

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    check_cargo
    log_step "Building AgentTame Desk (${VERSION}, ${PLATFORM})..."
    (
        cd "${AGENT_DIR}"
        cargo build --release -p tame -p tame-desktop \
            --bin tame --bin tamed --bin tamehub --bin agenttame-desk
    )
fi

for bin in tame tamed tamehub agenttame-desk; do
    [[ -x "${AGENT_DIR}/target/release/${bin}" ]] || {
        log_error "Missing release binary: ${AGENT_DIR}/target/release/${bin}"
        exit 1
    }
done

LICENSE_FILE="${AGENT_DIR}/LICENSE"
[[ -f "${LICENSE_FILE}" ]] || LICENSE_FILE="${PROJECT_ROOT}/LICENSE"
README_FILE="${PROJECT_ROOT}/publish/desk/overlay/README.md"
[[ -f "${README_FILE}" ]] || README_FILE="${PROJECT_ROOT}/README.md"

write_uninstall_wrapper() {
    local dest="$1"
    if [[ -f "${SCRIPTS_DIR}/uninstall_desk.sh" ]]; then
        cp "${SCRIPTS_DIR}/uninstall_desk.sh" "${dest}"
    else
        cat > "${dest}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/install.sh" --uninstall --purge "$@"
EOF
    fi
    chmod 755 "${dest}"
}

if [[ "${OS_NAME}" == "macos" ]]; then
    if [[ "${SKIP_BUILD}" -eq 0 || ! -d "${APP_DESK}" ]]; then
        log_step "Packaging AgentTame Desk.app bundle..."
        "${SCRIPTS_DIR}/package_desk.sh"
    fi
    [[ -d "${APP_DESK}" ]] || { log_error "Missing ${APP_DESK}"; exit 1; }

    # 1. Portable tar.gz with install.sh & uninstall.sh
    TAR_PKG="agenttame-desk-${VERSION}-${PLATFORM}"
    TAR_STAGE="${WORK}/tar/${TAR_PKG}"
    mkdir -p "${TAR_STAGE}/bin"
    for bin in tame tamed tamehub agenttame-desk; do
        cp "${AGENT_DIR}/target/release/${bin}" "${TAR_STAGE}/bin/${bin}"
        chmod 755 "${TAR_STAGE}/bin/${bin}"
    done
    cp -R "${APP_DESK}" "${TAR_STAGE}/AgentTame Desk.app"
    cp "${SCRIPTS_DIR}/install_desk.sh" "${TAR_STAGE}/install.sh"
    chmod 755 "${TAR_STAGE}/install.sh"
    write_uninstall_wrapper "${TAR_STAGE}/uninstall.sh"
    cp "${LICENSE_FILE}" "${TAR_STAGE}/LICENSE"
    cp "${README_FILE}" "${TAR_STAGE}/README.md"
    tar -C "${WORK}/tar" -czf "${OUT_DIR}/${TAR_PKG}.tar.gz" "${TAR_PKG}"
    log_success "Created ${OUT_DIR}/${TAR_PKG}.tar.gz"

    # 2. Drag-and-drop .dmg
    DMG_NAME="AgentTame-Desk-${VERSION}-${PLATFORM}.dmg"
    DMG_STAGE="${WORK}/dmg"
    mkdir -p "${DMG_STAGE}"
    cp -R "${APP_DESK}" "${DMG_STAGE}/AgentTame Desk.app"
    ln -s /Applications "${DMG_STAGE}/Applications"
    cat > "${DMG_STAGE}/README.txt" <<EOF
AgentTame Desk ${VERSION} (macOS)

Quick Install:
1. Drag "AgentTame Desk.app" onto the "Applications" shortcut.
2. Open AgentTame Desk from Applications (on first open, if Gatekeeper prompts for
   an ad-hoc signed app, Right-click -> Open or run:
   xattr -dr com.apple.quarantine "/Applications/AgentTame Desk.app").
3. Optional CLI symlinks (tame, tamed, agenttame-desk):
   For automatic CLI installation too, use the .pkg installer or run:
   sudo ln -sf "/Applications/AgentTame Desk.app/Contents/MacOS/tame" /usr/local/bin/tame

Apache License 2.0
EOF
    hdiutil create -volname "AgentTame Desk ${VERSION}" -srcfolder "${DMG_STAGE}" \
        -ov -format UDZO "${OUT_DIR}/${DMG_NAME}" >/dev/null
    log_success "Created ${OUT_DIR}/${DMG_NAME}"

    # 3. Native .pkg installer
    PKG_NAME="AgentTame-Desk-${VERSION}-${PLATFORM}.pkg"
    PKG_ROOT="${WORK}/pkg_root"
    PKG_SCRIPTS="${WORK}/pkg_scripts"
    PKG_RES="${WORK}/pkg_res"
    mkdir -p "${PKG_ROOT}/Applications" "${PKG_ROOT}/usr/local/bin" "${PKG_SCRIPTS}" "${PKG_RES}" "${WORK}/pkg"

    cp -R "${APP_DESK}" "${PKG_ROOT}/Applications/AgentTame Desk.app"
    cp "${AGENT_DIR}/target/release/tamehub" "${PKG_ROOT}/usr/local/bin/tamehub"
    chmod 755 "${PKG_ROOT}/usr/local/bin/tamehub"

    cat > "${PKG_SCRIPTS}/postinstall" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
mkdir -p /usr/local/bin
for bin in tame tamed agenttame-desk; do
    ln -sf "/Applications/AgentTame Desk.app/Contents/MacOS/${bin}" "/usr/local/bin/${bin}"
done
xattr -dr com.apple.quarantine "/Applications/AgentTame Desk.app" 2>/dev/null || true
exit 0
EOF
    chmod 755 "${PKG_SCRIPTS}/postinstall"

    COMP_PLIST="${WORK}/pkg/components.plist"
    pkgbuild --analyze --root "${PKG_ROOT}" "${COMP_PLIST}" >/dev/null
    python3 - "${COMP_PLIST}" <<'PY'
import plistlib, sys
p = sys.argv[1]
with open(p, "rb") as f:
    data = plistlib.load(f)
for item in data:
    if isinstance(item, dict) and "BundleIsRelocatable" in item:
        item["BundleIsRelocatable"] = False
with open(p, "wb") as f:
    plistlib.dump(data, f)
PY

    pkgbuild \
        --root "${PKG_ROOT}" \
        --component-plist "${COMP_PLIST}" \
        --scripts "${PKG_SCRIPTS}" \
        --identifier "com.agenttame.desk" \
        --version "${VERSION}" \
        --install-location "/" \
        "${WORK}/pkg/AgentTameDeskComponent.pkg" >/dev/null

    cp "${LICENSE_FILE}" "${PKG_RES}/LICENSE.txt"
    DIST_XML="${WORK}/pkg/Distribution.xml"
    cat > "${DIST_XML}" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>AgentTame Desk ${VERSION}</title>
    <options customize="never" require-scripts="false" hostArchitectures="arm64,x86_64"/>
    <license file="LICENSE.txt"/>
    <domains enable_localSystem="true" enable_anywhere="false" enable_currentUserHome="false"/>
    <choices-outline>
        <line choice="default">
            <line choice="com.agenttame.desk"/>
        </line>
    </choices-outline>
    <choice id="default"/>
    <choice id="com.agenttame.desk" visible="false">
        <pkg-ref id="com.agenttame.desk"/>
    </choice>
    <pkg-ref id="com.agenttame.desk" version="${VERSION}" onConclusion="none">AgentTameDeskComponent.pkg</pkg-ref>
</installer-gui-script>
EOF
    productbuild \
        --distribution "${DIST_XML}" \
        --package-path "${WORK}/pkg" \
        --resources "${PKG_RES}" \
        "${OUT_DIR}/${PKG_NAME}" >/dev/null
    log_success "Created ${OUT_DIR}/${PKG_NAME}"

    (cd "${OUT_DIR}" && shasum -a 256 "${PKG_NAME}" "${DMG_NAME}" "${TAR_PKG}.tar.gz" > "SHA256SUMS-${PLATFORM}.txt")
else
    # Linux packaging
    TAR_PKG="agenttame-desk-${VERSION}-${PLATFORM}"
    TAR_STAGE="${WORK}/tar/${TAR_PKG}"
    mkdir -p "${TAR_STAGE}/bin" "${TAR_STAGE}/share/icons"
    for bin in tame tamed tamehub agenttame-desk; do
        cp "${AGENT_DIR}/target/release/${bin}" "${TAR_STAGE}/bin/${bin}"
        chmod 755 "${TAR_STAGE}/bin/${bin}"
    done

    cat > "${TAR_STAGE}/share/agenttame-desk.desktop" <<'EOF'
[Desktop Entry]
Name=AgentTame Desk
Comment=Workstation runtime AI governance
Exec=agenttame-desk
Icon=agenttame-desk
Terminal=false
Type=Application
Categories=Utility;Security;System;
StartupWMClass=agenttame-desk
EOF
    cp "${AGENT_DIR}/crates/tame-desktop/icons/desk.png" "${TAR_STAGE}/share/icons/desk.png"
    cp "${AGENT_DIR}/crates/tame-desktop/icons/desk.svg" "${TAR_STAGE}/share/icons/desk.svg"
    cp "${SCRIPTS_DIR}/install_desk.sh" "${TAR_STAGE}/install.sh"
    chmod 755 "${TAR_STAGE}/install.sh"
    write_uninstall_wrapper "${TAR_STAGE}/uninstall.sh"
    cp "${LICENSE_FILE}" "${TAR_STAGE}/LICENSE"
    cp "${README_FILE}" "${TAR_STAGE}/README.md"

    tar -C "${WORK}/tar" -czf "${OUT_DIR}/${TAR_PKG}.tar.gz" "${TAR_PKG}"
    log_success "Created ${OUT_DIR}/${TAR_PKG}.tar.gz"

    ARTIFACTS=("${TAR_PKG}.tar.gz")

    if command -v dpkg-deb >/dev/null 2>&1; then
        DEB_NAME="agenttame-desk_${VERSION}_${DEB_ARCH}.deb"
        DEB_ROOT="${WORK}/deb"
        mkdir -p "${DEB_ROOT}/DEBIAN" \
                 "${DEB_ROOT}/usr/bin" \
                 "${DEB_ROOT}/usr/share/applications" \
                 "${DEB_ROOT}/usr/share/icons/hicolor/256x256/apps" \
                 "${DEB_ROOT}/usr/share/icons/hicolor/scalable/apps" \
                 "${DEB_ROOT}/usr/share/doc/agenttame-desk"

        for bin in tame tamed tamehub agenttame-desk; do
            cp "${AGENT_DIR}/target/release/${bin}" "${DEB_ROOT}/usr/bin/${bin}"
            chmod 755 "${DEB_ROOT}/usr/bin/${bin}"
        done
        cp "${TAR_STAGE}/share/agenttame-desk.desktop" "${DEB_ROOT}/usr/share/applications/agenttame-desk.desktop"
        chmod 644 "${DEB_ROOT}/usr/share/applications/agenttame-desk.desktop"
        cp "${AGENT_DIR}/crates/tame-desktop/icons/desk.png" "${DEB_ROOT}/usr/share/icons/hicolor/256x256/apps/agenttame-desk.png"
        chmod 644 "${DEB_ROOT}/usr/share/icons/hicolor/256x256/apps/agenttame-desk.png"
        cp "${AGENT_DIR}/crates/tame-desktop/icons/desk.svg" "${DEB_ROOT}/usr/share/icons/hicolor/scalable/apps/agenttame-desk.svg"
        chmod 644 "${DEB_ROOT}/usr/share/icons/hicolor/scalable/apps/agenttame-desk.svg"
        cp "${LICENSE_FILE}" "${DEB_ROOT}/usr/share/doc/agenttame-desk/LICENSE"
        cp "${README_FILE}" "${DEB_ROOT}/usr/share/doc/agenttame-desk/README.md"
        chmod 644 "${DEB_ROOT}/usr/share/doc/agenttame-desk/LICENSE" "${DEB_ROOT}/usr/share/doc/agenttame-desk/README.md"

        cat > "${DEB_ROOT}/DEBIAN/control" <<EOF
Package: agenttame-desk
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: AgentTame <opensource@agenttame.dev>
Depends: libc6, libgtk-3-0 | libgtk-3-0t64, libwebkit2gtk-4.1-0
Description: AgentTame Desk workstation AI governance suite
 Native desktop app (agenttame-desk), privileged governance daemon (tamed),
 hook shim (tame), and local policy engine (tamehub).
EOF
        for maintainer_script in postinst postrm; do
            cat > "${DEB_ROOT}/DEBIAN/${maintainer_script}" <<'EOF'
#!/usr/bin/env bash
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
EOF
            chmod 755 "${DEB_ROOT}/DEBIAN/${maintainer_script}"
        done

        dpkg-deb --build --root-owner-group "${DEB_ROOT}" "${OUT_DIR}/${DEB_NAME}" >/dev/null
        log_success "Created ${OUT_DIR}/${DEB_NAME}"
        ARTIFACTS+=("${DEB_NAME}")
    else
        log_warn "dpkg-deb not found; skipping .deb package"
    fi

    (cd "${OUT_DIR}" && sha256sum "${ARTIFACTS[@]}" > "SHA256SUMS-${PLATFORM}.txt")
fi

log_success "Easy-install packages ready in ${OUT_DIR}"
ls -lh "${OUT_DIR}"
