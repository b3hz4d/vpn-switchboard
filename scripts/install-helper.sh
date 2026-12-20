#!/bin/sh
# Installs (or updates) the VPN Switchboard helper as a launchd daemon running as root.
#
#   sudo ./install-helper.sh <path/to/vpn-switchboard-helper> <uid-allowed-to-control-it>
#
# The app runs this for you through the macOS administrator prompt.
set -eu
# Runs as root: only system tools, whatever PATH the caller had.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

LABEL="io.github.b3hz4d.vpnswitchboard.helper"
DEST_DIR="/Library/PrivilegedHelperTools"
DEST="$DEST_DIR/$LABEL"
# Libraries the helper loads and programs it starts (openvpn), owned by root: copies from
# Homebrew could be changed by any program running as the user.
LIBS="$DEST_DIR/$LABEL.lib"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
LOG_DIR="/Library/Logs/VPNSwitchboard"
SOCK="/var/run/vpn-switchboard.sock"

SRC="${1:-}"
ALLOW_UID="${2:-}"

[ "$(id -u)" = 0 ] || { echo "Run with sudo (or from the app)." >&2; exit 1; }
[ -f "$SRC" ] || { echo "Usage: $0 <path/to/vpn-switchboard-helper> <uid>" >&2; exit 2; }
case "$ALLOW_UID" in '' | *[!0-9]*) echo "The uid must be a number (id -u)." >&2; exit 2 ;; esac

loaded() { launchctl print "system/$LABEL" >/dev/null 2>&1; }

# Stop the running copy first; it restores DNS and routes as it exits. launchd only lets
# a new copy start once the old one is completely gone, so wait for that (up to 30 s).
if loaded; then
	launchctl bootout "system/$LABEL" 2>/dev/null || true
	i=0
	while loaded && [ $i -lt 150 ]; do
		sleep 0.2
		i=$((i + 1))
	done
fi
# A copy that was killed leaves its socket behind; don't mistake it for the new one.
rm -f "$SOCK"

mkdir -p "$DEST_DIR" "$LOG_DIR"
SRC_LIBS="$(dirname "$SRC")/$LABEL.lib"
[ -L "$SRC" ] && { echo "Refusing to install: the helper is a symbolic link." >&2; exit 1; }
rm -rf "$LIBS.new"
if [ -L "$SRC_LIBS" ]; then
	echo "Refusing to install: $SRC_LIBS is a symbolic link." >&2
	exit 1
fi
if [ -d "$SRC_LIBS" ]; then
	cp -R "$SRC_LIBS" "$LIBS.new"
	# The copy must be plain files: a link could point back somewhere the user can change.
	if [ -n "$(find "$LIBS.new" \( -type l -o -perm -4000 -o -perm -2000 \) -print -quit)" ] ||
		[ -n "$(find "$LIBS.new" -mindepth 1 ! -type f -print -quit)" ]; then
		rm -rf "$LIBS.new"
		echo "Refusing to install: the helper's library folder contains links, folders or setuid files." >&2
		exit 1
	fi
	chown -R root:wheel "$LIBS.new"
	chmod -R go-w "$LIBS.new"
	chmod 755 "$LIBS.new"
fi
cp "$SRC" "$DEST.new"
chown root:wheel "$DEST.new"
chmod 755 "$DEST.new"
rm -rf "$LIBS"
[ -d "$LIBS.new" ] && mv "$LIBS.new" "$LIBS"
mv -f "$DEST.new" "$DEST"

cat >"$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>$LABEL</string>
	<key>ProgramArguments</key>
	<array>
		<string>$DEST</string>
		<string>--allow-uid</string>
		<string>$ALLOW_UID</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>ExitTimeOut</key>
	<integer>20</integer>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/usr/bin:/bin:/usr/sbin:/sbin</string>
		<!-- GnuTLS (Cisco) would read its settings from Homebrew's folder, which the user can change. -->
		<key>GNUTLS_SYSTEM_PRIORITY_FILE</key>
		<string>/dev/null</string>
	</dict>
	<key>StandardOutPath</key>
	<string>$LOG_DIR/helper.log</string>
	<key>StandardErrorPath</key>
	<string>$LOG_DIR/helper.log</string>
</dict>
</plist>
EOF
chown root:wheel "$PLIST"
chmod 644 "$PLIST"
# The log names the sites and servers you use: administrators only.
touch "$LOG_DIR/helper.log"
chown root:admin "$LOG_DIR" "$LOG_DIR/helper.log"
chmod 750 "$LOG_DIR"
chmod 640 "$LOG_DIR/helper.log"
plutil -lint "$PLIST" >/dev/null

# A disabled service can't be loaded, so enable it first. launchd can still be finishing
# with the old copy for a moment ("Bootstrap failed: 5"), so retry briefly.
launchctl enable "system/$LABEL" 2>/dev/null || true
i=0
until out=$(launchctl bootstrap system "$PLIST" 2>&1); do
	i=$((i + 1))
	if [ $i -ge 10 ]; then
		echo "launchd wouldn't start the helper: $out" >&2
		exit 1
	fi
	sleep 1
	loaded && break # it got loaded after all
done

i=0
while [ ! -S "$SOCK" ] && [ $i -lt 75 ]; do
	sleep 0.2
	i=$((i + 1))
done
if [ -S "$SOCK" ]; then
	echo "VPN Switchboard helper installed and running."
else
	echo "The helper was installed but hasn't started. See $LOG_DIR/helper.log" >&2
	tail -n 20 "$LOG_DIR/helper.log" >&2 2>/dev/null || true
	exit 1
fi
