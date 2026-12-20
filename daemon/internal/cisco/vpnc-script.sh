#!/bin/sh
# Called by libopenconnect in place of the usual vpnc-script.
#
# It only gives the tunnel interface its address. The Cisco gateway pushes a full-tunnel
# configuration (all traffic, its DNS); VPN Switchboard deliberately ignores that and the
# daemon installs routes and DNS from your own rules instead.
case "$reason" in
connect)
	if [ -n "$INTERNAL_IP4_ADDRESS" ]; then
		/sbin/ifconfig "$TUNDEV" inet "$INTERNAL_IP4_ADDRESS" "$INTERNAL_IP4_ADDRESS" \
			netmask 255.255.255.255 mtu "${INTERNAL_IP4_MTU:-1300}" up || exit 1
	fi
	if [ -n "$INTERNAL_IP6_NETMASK" ]; then
		/sbin/ifconfig "$TUNDEV" inet6 "$INTERNAL_IP6_NETMASK" alias || true
	elif [ -n "$INTERNAL_IP6_ADDRESS" ]; then
		/sbin/ifconfig "$TUNDEV" inet6 "$INTERNAL_IP6_ADDRESS/128" alias || true
	fi
	;;
esac
exit 0
