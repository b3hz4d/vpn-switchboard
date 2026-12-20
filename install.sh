#!/usr/bin/env bash
# VPN Switchboard installer for macOS. No Apple Developer certificate, no Gatekeeper warning.
#
#   curl -fsSL https://raw.githubusercontent.com/b3hz4d/vpn-switchboard/main/install.sh | bash
#
# Options (pass after "bash -s --"):
#   --version=1.4.0  install that version instead of the latest one
#   --source         build from source on this Mac instead of downloading the release
#   --uninstall      remove VPN Switchboard, its helper and its settings
#   --dir=PATH       install somewhere other than /Applications
#
# Why there's no warning: Gatekeeper only checks files that a browser marked as "downloaded from the
# internet". Files fetched by curl, or built locally, don't carry that mark. This script is short;
# read it before running it.
set -euo pipefail

REPO="b3hz4d/vpn-switchboard"
APP_NAME="VPN Switchboard"
BUNDLE_ID="io.github.b3hz4d.vpnswitchboard"
ZIP="VPNSwitchboard-macOS.zip"
BASE_URL="${VPN_SWITCHBOARD_BASE_URL:-https://github.com/$REPO/releases/latest/download}"
SOURCE_URL="${VPN_SWITCHBOARD_SOURCE_URL:-https://github.com/$REPO/archive/refs/heads/main.tar.gz}"
MODE=download
DEST=""
VERSION=""

say() { printf '\033[1m==>\033[0m %s\n' "$*"; }
die() { printf '\033[31mError:\033[0m %s\n' "$*" >&2; exit 1; }

for arg in "$@"; do
  case "$arg" in
    --source) MODE=source ;;
    --uninstall) MODE=uninstall ;;
    --dir=*) DEST="${arg#--dir=}" ;;
    --version=*) VERSION="${arg#--version=}"; VERSION="${VERSION#v}" ;;
    -h|--help) sed -n '2,14p' "$0" 2>/dev/null || true; exit 0 ;;
    *) die "Unknown option: $arg" ;;
  esac
done

if [[ -n "$VERSION" ]]; then
  [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Version should look like 1.4.0 (got \"$VERSION\")."
  BASE_URL="${VPN_SWITCHBOARD_BASE_URL:-https://github.com/$REPO/releases/download/v$VERSION}"
  SOURCE_URL="${VPN_SWITCHBOARD_SOURCE_URL:-https://github.com/$REPO/archive/refs/tags/v$VERSION.tar.gz}"
fi

[[ "$(uname -s)" == "Darwin" ]] || die "VPN Switchboard is a macOS app."
[[ "$(uname -m)" == "arm64" ]] || die "VPN Switchboard needs a Mac with Apple silicon."

if [[ -z "$DEST" ]]; then
  if [[ -w /Applications ]]; then DEST="/Applications"; else DEST="$HOME/Applications"; fi
fi
TARGET="$DEST/$APP_NAME.app"

quit_running() {
  # Only quit the copy we're about to replace.
  pkill -f "$TARGET/Contents/MacOS/VPNSwitchboard" 2>/dev/null && sleep 1 || true
}

if [[ "$MODE" == "uninstall" ]]; then
  quit_running
  # The helper runs as root, so removing it asks for your password.
  HELPER_UNINSTALL="$TARGET/Contents/Resources/uninstall-helper.sh"
  if [[ -e "/Library/LaunchDaemons/$BUNDLE_ID.helper.plist" ]]; then
    if [[ -x "$HELPER_UNINSTALL" ]]; then
      say "Removing the helper (it puts your routes and DNS back; your password is needed)…"
      sudo "$HELPER_UNINSTALL" --purge
    else
      die "The helper is installed but $HELPER_UNINSTALL is missing. Reinstall VPN Switchboard, then uninstall."
    fi
  fi
  rm -rf "$TARGET"
  defaults delete "$BUNDLE_ID" 2>/dev/null || true
  while security delete-generic-password -s "$BUNDLE_ID" >/dev/null 2>&1; do :; done
  say "VPN Switchboard has been removed."
  exit 0
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [[ "$MODE" == "download" ]]; then
  say "Downloading VPN Switchboard ${VERSION:-(latest release)}…"
  curl -fsSL "$BASE_URL/$ZIP" -o "$WORK/$ZIP" \
    || die "Download failed.${VERSION:+ Is v$VERSION a published release? See https://github.com/$REPO/releases}"
  curl -fsSL "$BASE_URL/SHA256SUMS.txt" -o "$WORK/SHA256SUMS.txt" || die "Couldn't download the checksum file."

  expected="$(awk -v f="$ZIP" '$2 == f || $2 == "*" f { print $1 }' "$WORK/SHA256SUMS.txt")"
  actual="$(shasum -a 256 "$WORK/$ZIP" | awk '{ print $1 }')"
  [[ -n "$expected" && "$expected" == "$actual" ]] || die "Checksum mismatch; the download may be corrupted. Nothing was installed."
  say "Checksum verified ($actual)"

  ditto -x -k "$WORK/$ZIP" "$WORK/unzipped"
  APP_SRC="$WORK/unzipped/$APP_NAME.app"
else
  if ! xcode-select -p >/dev/null 2>&1; then
    xcode-select --install 2>/dev/null || true
    die "Building needs Apple's Command Line Tools. Finish the install dialog that just opened, then run this again."
  fi
  missing=""
  for tool in go pkg-config; do command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"; done
  pkg-config --exists openconnect 2>/dev/null || missing="$missing openconnect"
  [[ -x /opt/homebrew/opt/openvpn/sbin/openvpn ]] || missing="$missing openvpn"
  [[ -z "$missing" ]] || die "Building needs Homebrew's go, pkg-config, openconnect and openvpn. Missing:$missing. Install them with: brew install go pkg-config openconnect openvpn"
  say "Downloading the source…"
  mkdir -p "$WORK/src"
  curl -fsSL "$SOURCE_URL" | tar -xz -C "$WORK/src" --strip-components 1
  say "Building (takes a few minutes)…"
  "$WORK/src/scripts/build-app.sh" >"$WORK/build.log" 2>&1 || { tail -n 30 "$WORK/build.log" >&2; die "The build failed. Please open an issue at https://github.com/$REPO/issues"; }
  APP_SRC="$WORK/src/build/$APP_NAME.app"
fi

[[ -d "$APP_SRC" ]] || die "Something went wrong: the app wasn't found after download/build."
codesign --verify --deep --strict "$APP_SRC" || die "The app's code signature is invalid. Nothing was installed."
[[ "$(defaults read "$APP_SRC/Contents/Info" CFBundleIdentifier 2>/dev/null)" == "$BUNDLE_ID" ]] || die "The download isn't VPN Switchboard. Nothing was installed."

# Its bundled libraries set the oldest macOS it runs on.
need="$(defaults read "$APP_SRC/Contents/Info" LSMinimumSystemVersion 2>/dev/null || echo 0)"
have="$(sw_vers -productVersion)"
if [[ "$(printf '%s\n%s\n' "$need" "$have" | sort -V | head -n 1)" != "$need" ]]; then
  die "This version of VPN Switchboard needs macOS $need or later (this Mac has $have)."
fi

quit_running
mkdir -p "$DEST"
rm -rf "$TARGET"
ditto "$APP_SRC" "$TARGET"
say "Installed $TARGET"

if [[ -z "${VPN_SWITCHBOARD_NO_OPEN:-}" ]]; then
  open "$TARGET"
  say "VPN Switchboard is starting. Click “Install Helper” in it; macOS asks for your password once."
fi
