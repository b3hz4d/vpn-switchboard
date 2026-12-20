#!/bin/sh
# Stops and removes the VPN Switchboard helper. Stopping it disconnects both tunnels and
# restores your DNS settings and routes.
#
#   sudo ./uninstall-helper.sh            keep settings (Cisco profile, rules, WireGuard config)
#   sudo ./uninstall-helper.sh --purge    also delete them
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

LABEL="io.github.b3hz4d.vpnswitchboard.helper"
[ "$(id -u)" = 0 ] || { echo "Run with sudo." >&2; exit 1; }

launchctl bootout "system/$LABEL" 2>/dev/null || true
# Let it finish restoring DNS and routes before its files go (up to 30 s).
i=0
while launchctl print "system/$LABEL" >/dev/null 2>&1 && [ $i -lt 150 ]; do
	sleep 0.2
	i=$((i + 1))
done
# Safety net in case the helper was killed before it could restore DNS and routes.
if [ -x "/Library/PrivilegedHelperTools/$LABEL" ]; then
	"/Library/PrivilegedHelperTools/$LABEL" --cleanup 2>/dev/null || true
fi
rm -f "/Library/LaunchDaemons/$LABEL.plist" "/Library/PrivilegedHelperTools/$LABEL"
rm -rf "/Library/PrivilegedHelperTools/$LABEL.lib"
rm -f /var/run/vpn-switchboard.sock /var/run/vpn-switchboard-vpnc-script

if [ "${1:-}" = "--purge" ]; then
	rm -rf "/Library/Application Support/VPNSwitchboard" /Library/Logs/VPNSwitchboard
	echo "Helper and settings removed."
else
	echo "Helper removed. Settings kept in /Library/Application Support/VPNSwitchboard (use --purge to delete)."
fi
