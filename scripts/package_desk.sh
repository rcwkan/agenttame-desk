#!/usr/bin/env bash
# Packages the AgentTame Desk desktop app as a macOS app bundle in target/desktop/:
#   AgentTame Desk.app (agenttame-desk, bundling tame and tamed).

set -euo pipefail
SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPTS_DIR}/common.sh"

[ "$(uname -s)" = Darwin ] || { echo "macOS only. On Linux and Windows: cargo build --release -p tame-desktop --bin agenttame-desk"; exit 1; }
has_desk || { log_info "skipping desk (not in this repository)"; exit 0; }

PREFIX="${TAME_BUNDLE_ID_PREFIX:-com.agenttame}"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$AGENT_DIR/Cargo.toml" | head -1)"
OUT="$AGENT_DIR/target/desktop"

check_cargo

log_step "Building AgentTame Desk binaries for desktop packaging..."
(cd "$AGENT_DIR" && cargo build --release -p tame -p tame-desktop --bin tame --bin tamed --bin agenttame-desk)
mkdir -p "$OUT"

# Remove legacy desktop app bundles if left over from earlier builds
rm -rf "$OUT/AgentTame Hub.app" "$OUT/AI Control Center.app" "$OUT/Workstation Governance.app"

icns() { # <svg> <out.icns>: rasterizes SVG and masks transparent corners via Pillow and iconutil
  local tmp; tmp="$(mktemp -d)"
  local svg="$1"
  local icns_out="$2"

  python3 - <<EOF
import os, subprocess
from PIL import Image, ImageDraw

svg_path = "$svg"
tmp_dir = "$tmp"

subprocess.run(["qlmanage", "-t", "-s", "1024", "-o", tmp_dir, svg_path], capture_output=True, check=True)
raw_png = os.path.join(tmp_dir, os.path.basename(svg_path) + ".png")

img = Image.open(raw_png).convert("RGBA")

# 4x super-sampled anti-aliased squircle mask for smooth transparent corners
size = 1024
scale = 4
hires = Image.new("L", (size * scale, size * scale), 0)
draw = ImageDraw.Draw(hires)
draw.rounded_rectangle([100 * scale, 100 * scale, 924 * scale, 924 * scale], radius=185 * scale, fill=255)
mask = hires.resize((size, size), Image.Resampling.LANCZOS)
img.putalpha(mask)

iconset = os.path.join(tmp_dir, "app.iconset")
os.makedirs(iconset, exist_ok=True)

for s in [16, 32, 128, 256, 512]:
    r = img.resize((s, s), Image.Resampling.LANCZOS)
    r.save(f"{iconset}/icon_{s}x{s}.png")
    r2 = img.resize((s * 2, s * 2), Image.Resampling.LANCZOS)
    r2.save(f"{iconset}/icon_{s}x{s}@2x.png")
EOF

  iconutil -c icns "$tmp/app.iconset" -o "$icns_out"
  rm -rf "$tmp"
}

bundle() { # <app name> <executable> <bundle id suffix> <icon svg> [more executables...]
  local app="$OUT/$1.app"
  rm -rf "$app"
  mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
  for exe in "$2" "${@:5}"; do cp "$AGENT_DIR/target/release/$exe" "$app/Contents/MacOS/$exe"; done
  icns "$AGENT_DIR/crates/tame-desktop/icons/$4" "$app/Contents/Resources/AppIcon.icns"
  cat > "$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>$1</string>
  <key>CFBundleDisplayName</key><string>$1</string>
  <key>CFBundleIdentifier</key><string>$PREFIX.$3</string>
  <key>CFBundleExecutable</key><string>$2</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF
  plutil -lint "$app/Contents/Info.plist" > /dev/null
  codesign --force --sign - "$app"
  touch "$app"
  /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$app" 2>/dev/null || true
  log_success "Created and ad-hoc signed: $app"
}

# The workstation app carries the tame shim (its Connect buttons point agent hooks at it) and tamed (its own governance
# service on a desktop with no device-wide daemon; Settings -> Governance service).
bundle "AgentTame Desk" agenttame-desk desk desk.svg tame tamed

# Invalidate macOS Dock icon cache so updated icons appear immediately
killall Dock 2>/dev/null || true
