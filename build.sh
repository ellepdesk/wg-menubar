#!/usr/bin/env bash
# build.sh — compile WireGuardMenu.swift into a WireGuardMenu.app bundle.
# No third-party dependencies; uses the system Swift toolchain.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$HERE/WireGuardMenu.swift"
APP="$HERE/WireGuardMenu.app"
BIN_NAME="WireGuardMenu"
BUNDLE_ID="nl.ellepdesk.wireguardmenu"

command -v swiftc >/dev/null || { echo "swiftc not found (install Xcode command line tools: xcode-select --install)"; exit 1; }
[[ -f "$SRC" ]] || { echo "missing $SRC"; exit 1; }

echo "[+] Compiling $SRC"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

swiftc -O "$SRC" -o "$APP/Contents/MacOS/$BIN_NAME"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>WireGuardMenu</string>
  <key>CFBundleDisplayName</key><string>WireGuard (wg-quick)</string>
  <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
  <key>CFBundleVersion</key><string>1.0</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleExecutable</key><string>$BIN_NAME</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHumanReadableCopyright</key><string>Thin GUI wrapper around wg-quick.</string>
</dict>
</plist>
PLIST

# Ad-hoc code signature so Gatekeeper/TCC treat it as a stable identity across
# rebuilds (needed for a persistent login item and for the menu-bar item to
# behave). Harmless if codesign is unavailable.
if command -v codesign >/dev/null; then
  codesign --force --deep --sign - "$APP" >/dev/null 2>&1 || echo "[!] ad-hoc codesign skipped"
fi

echo "[+] Built $APP"
echo "    Run it:   open \"$APP\""
