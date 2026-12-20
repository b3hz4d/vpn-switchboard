#!/bin/sh
# Regenerates the app icon (app/Resources/AppIcon.icns) and docs/logo.png from the
# vector logo in app/Sources/VPNSwitchboard/Logo.swift.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

swift build --package-path "$ROOT/app"
"$(swift build --package-path "$ROOT/app" --show-bin-path)/VPNSwitchboard" --icon "$TMP"

mkdir -p "$ROOT/app/Resources" "$ROOT/docs"
iconutil -c icns "$TMP/AppIcon.iconset" -o "$ROOT/app/Resources/AppIcon.icns"
cp "$TMP/logo.png" "$ROOT/docs/logo.png"
cp "$TMP/preview.png" "$ROOT/docs/icon-preview.png"
echo "Wrote app/Resources/AppIcon.icns, docs/logo.png and docs/icon-preview.png"
