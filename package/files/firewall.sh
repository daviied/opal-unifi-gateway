#!/bin/sh
# The OpenWrt firewall runs this file at each start and reload.
[ -x /usr/bin/opal-unifi ] && /usr/bin/opal-unifi firewall 2>&1 | logger -t opal-unifi
exit 0
