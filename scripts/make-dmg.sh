#!/bin/sh
# Packages VPN Switchboard into a disk image: open it, drag the app onto Applications.
#
#   ./scripts/make-dmg.sh                build the app, then the disk image
#   NO_BUILD=1 ./scripts/make-dmg.sh     use the app already in build/
#
# For Macs other than your own, sign with a Developer ID and notarize, or Gatekeeper
# blocks the app ("Apple can't check it for malicious software"):
#
#   SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
#   NOTARY_PROFILE=vpn-switchboard ./scripts/make-dmg.sh
#
# (create the profile once: xcrun notarytool store-credentials vpn-switchboard --apple-id … --team-id …)
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/build"
APP="$OUT/VPN Switchboard.app"

if [ "${NO_BUILD:-}" != 1 ]; then
	"$ROOT/scripts/build-app.sh"
fi
[ -d "$APP" ] || { echo "No app at $APP: run scripts/build-app.sh first." >&2; exit 1; }
codesign --verify --strict --deep "$APP" || { echo "The app's signature is broken; rebuild it." >&2; exit 1; }

VERSION="$(plutil -extract CFBundleShortVersionString raw -o - "$APP/Contents/Info.plist")"
MIN_OS="$(plutil -extract LSMinimumSystemVersion raw -o - "$APP/Contents/Info.plist")"
DMG="$OUT/VPN Switchboard $VERSION.dmg"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/vpn-switchboard-dmg.XXXXXX")"
MNT="$WORK/mnt"
cleanup() {
	hdiutil detach -quiet "$MNT" 2>/dev/null || true
	rm -rf "$WORK"
}
trap cleanup EXIT

echo "==> Staging"
STAGE="$WORK/VPN Switchboard"
mkdir -p "$STAGE"
ditto "$APP" "$STAGE/VPN Switchboard.app" # keeps the signature and attributes
ln -s /Applications "$STAGE/Applications"
cp "$ROOT/app/Resources/AppIcon.icns" "$STAGE/.VolumeIcon.icns"

echo "==> Creating the disk image"
hdiutil create -quiet -volname "VPN Switchboard" -srcfolder "$STAGE" -fs HFS+ -format UDRW -ov "$WORK/rw.dmg"
# Mount it once to give the volume the app's icon, then compress it.
mkdir -p "$MNT"
hdiutil attach -quiet -nobrowse -noautoopen -mountpoint "$MNT" "$WORK/rw.dmg"
SetFile -a C "$MNT" 2>/dev/null || true
SetFile -a V "$MNT/.VolumeIcon.icns" 2>/dev/null || true
hdiutil detach -quiet "$MNT"
rm -f "$DMG"
hdiutil convert -quiet "$WORK/rw.dmg" -format ULFO -o "$DMG" # LZFSE: small, opens on any recent macOS

if [ -n "${SIGN_IDENTITY:-}" ] && [ "$SIGN_IDENTITY" != "-" ]; then
	echo "==> Signing the disk image"
	codesign --force --timestamp --sign "$SIGN_IDENTITY" "$DMG"
fi
if [ -n "${NOTARY_PROFILE:-}" ]; then
	echo "==> Notarizing (this takes a few minutes)"
	xcrun notarytool submit "$DMG" --keychain-profile "$NOTARY_PROFILE" --wait
	xcrun stapler staple "$DMG"
fi

hdiutil verify -quiet "$DMG"
echo "Built $DMG ($(du -h "$DMG" | cut -f1)), for Apple silicon Macs with macOS $MIN_OS or later"
shasum -a 256 "$DMG" | cut -d' ' -f1 | sed 's/^/SHA-256: /'
if [ -z "${NOTARY_PROFILE:-}" ]; then
	echo "Not notarized: fine on your own Macs. On others, the first open needs System Settings → Privacy & Security → Open Anyway."
fi
