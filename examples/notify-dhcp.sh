#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Example tinyvrrpd state-change hook for OpenWrt. This is operator policy,
# not part of the tinyvrrpd daemon.
#
# Before enabling it, configure the backup router's DHCP pool so that:
#   - gateway and DNS options point at the VRRP VIP;
#   - the pool is disjoint from the primary router's pool;
#   - dnsmasq starts with option ignore '1' for the LAN DHCP section.
# Adapt the UCI section ('lan') and service name to your configuration.

state="$1"

case "$state" in
MASTER)
	uci -q set dhcp.lan.ignore='0' || exit 1
	uci commit dhcp || exit 1
	/etc/init.d/dnsmasq reload || exit 1
	;;
BACKUP)
	uci -q set dhcp.lan.ignore='1' || exit 1
	uci commit dhcp || exit 1
	/etc/init.d/dnsmasq reload || exit 1
	;;
*)
	exit 1
	;;
esac

exit 0
