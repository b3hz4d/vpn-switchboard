#!/bin/sh
# Builds "VPN Switchboard.app" (menu bar app + bundled helper) into macos/build/.
#
#   ./scripts/build-app.sh                 release build, ad-hoc signed
#   CONFIG=debug ./scripts/build-app.sh    debug build (includes --snapshot / --selftest)
#   SIGN_IDENTITY="Developer ID Application: …" ./scripts/build-app.sh
#
# Needs: Go, Swift (Command Line Tools or Xcode), and `brew install openconnect`.
# Optional: `brew install openvpn` (for OpenVPN connections; bundled when present).
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONFIG="${CONFIG:-release}"
OUT="$ROOT/build"
APP="$OUT/VPN Switchboard.app"
# Versions come from the app's source: the app's own, and the helper's it installs.
SWIFT_MODEL="$ROOT/app/Sources/VPNSwitchboard/AppModel.swift"
VERSION="$(sed -n 's/.*static let appVersion = "\([^"]*\)".*/\1/p' "$SWIFT_MODEL")"
HELPER_VERSION="$(sed -n 's/.*static let helperVersion = "\([^"]*\)".*/\1/p' "$SWIFT_MODEL")"
BUILD="$(date +%Y%m%d.%H%M)"
[ -n "$VERSION" ] && [ -n "$HELPER_VERSION" ] || { echo "can't read the versions from $SWIFT_MODEL" >&2; exit 1; }

command -v pkg-config >/dev/null && pkg-config --exists openconnect ||
	{ echo "libopenconnect not found: brew install openconnect" >&2; exit 1; }

echo "==> Building helper (Go)"
mkdir -p "$OUT"
(cd "$ROOT/daemon" && CGO_ENABLED=1 go build -trimpath -ldflags "-s -w" -o "$OUT/vpn-switchboard-helper" ./cmd/vpn-switchboard-helper)
BUILT_HELPER="$("$OUT/vpn-switchboard-helper" -version)"
[ "$BUILT_HELPER" = "$HELPER_VERSION" ] || {
	echo "the helper is $BUILT_HELPER but the app expects $HELPER_VERSION: update helperVersion in AppModel.swift (or the helper's version)" >&2
	exit 1
}

echo "==> Building app (Swift, $CONFIG)"
swift build -c "$CONFIG" --package-path "$ROOT/app"
BIN_DIR="$(swift build -c "$CONFIG" --package-path "$ROOT/app" --show-bin-path)"

echo "==> Assembling $APP"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN_DIR/VPNSwitchboard" "$APP/Contents/MacOS/VPNSwitchboard"
cp "$OUT/vpn-switchboard-helper" "$ROOT/scripts/install-helper.sh" "$ROOT/scripts/uninstall-helper.sh" "$APP/Contents/Resources/"

# The helper runs as root, so it mustn't load libraries (or start programs) from Homebrew,
# which any program running as the user can change: bundle copies, which the installer
# puts beside the helper, owned by root.
echo "==> Bundling the helper's libraries"
OPENVPN=""
for p in /opt/homebrew/opt/openvpn/sbin/openvpn /usr/local/opt/openvpn/sbin/openvpn; do
	[ -x "$p" ] && OPENVPN="$p" && break
done
if [ -n "$OPENVPN" ]; then
	/usr/bin/python3 -I "$ROOT/scripts/bundle-libs.py" "$APP/Contents/Resources/io.github.b3hz4d.vpnswitchboard.helper.lib" "$APP/Contents/Resources/vpn-switchboard-helper" --add "$OPENVPN"
else
	echo "    (openvpn not installed: OpenVPN connections won't be available; brew install openvpn)"
	/usr/bin/python3 -I "$ROOT/scripts/bundle-libs.py" "$APP/Contents/Resources/io.github.b3hz4d.vpnswitchboard.helper.lib" "$APP/Contents/Resources/vpn-switchboard-helper"
fi
cp "$ROOT/app/Resources/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns" # regenerate with scripts/make-icon.sh

# The oldest macOS everything inside runs on: Homebrew's libraries are built for this Mac's
# macOS, so that's what the app needs, whatever the Swift code alone would allow.
MIN_OS="14.0"
for f in "$APP/Contents/MacOS/VPNSwitchboard" "$APP/Contents/Resources/vpn-switchboard-helper" "$APP/Contents/Resources/io.github.b3hz4d.vpnswitchboard.helper.lib"/*; do
	[ -f "$f" ] || continue
	v=$(otool -l "$f" 2>/dev/null | awk '/LC_BUILD_VERSION/{f=1} f && /minos/{print $2; exit}')
	[ -n "$v" ] && MIN_OS=$(printf '%s\n%s\n' "$MIN_OS" "$v" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)
done
echo "==> Runs on macOS $MIN_OS or later ($(lipo -archs "$APP/Contents/MacOS/VPNSwitchboard"))"

cat >"$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>NSHumanReadableCopyright</key>
	<string>Copyright © 2026 Behzad Fattahi, F.behzad75@gmail.com. MIT License.</string>
	<key>CFBundleExecutable</key>
	<string>VPNSwitchboard</string>
	<key>CFBundleIdentifier</key>
	<string>io.github.b3hz4d.vpnswitchboard</string>
	<key>CFBundleName</key>
	<string>VPN Switchboard</string>
	<key>CFBundleDisplayName</key>
	<string>VPN Switchboard</string>
	<key>CFBundleIconFile</key>
	<string>AppIcon</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>$VERSION</string>
	<key>CFBundleVersion</key>
	<string>$BUILD</string>
	<key>LSMinimumSystemVersion</key>
	<string>$MIN_OS</string>
	<key>LSUIElement</key>
	<false/>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>NSAppleEventsUsageDescription</key>
	<string>VPN Switchboard asks for your administrator password once to install its network helper.</string>
</dict>
</plist>
EOF
plutil -lint "$APP/Contents/Info.plist" >/dev/null

echo "==> Signing (${SIGN_IDENTITY:-ad hoc})"
# Hardened runtime: other programs can't inject code into the app (it holds your VPN
# passwords in the Keychain).
if [ -n "${SIGN_IDENTITY:-}" ] && [ "$SIGN_IDENTITY" != "-" ]; then
	codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$APP" # notarization needs both
else
	codesign --force --options runtime --sign - "$APP"
fi
codesign --verify --strict "$APP"

# The bundle was just deleted and rebuilt: tell Finder and LaunchServices, or they keep
# showing a stale (blank) icon for it.
touch "$APP" "$APP/Contents" "$APP/Contents/Info.plist"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APP" 2>/dev/null || true

echo "Built $APP (VPN Switchboard $VERSION, build $BUILD, helper $HELPER_VERSION)"
echo "Install: drag it to /Applications, open it, and click Install Helper in the menu bar."
echo "(If Finder shows a blank icon after replacing the copy in /Applications, run: touch \"/Applications/VPN Switchboard.app\")"
