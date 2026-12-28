#!/usr/bin/env bash
#
# has-ip.sh - IP-Weiche für vit-acme.sh (role: cluster), liegt in scripts/ neben vit-acme.sh
#
# Aufruf: has-ip.sh <ip>
# Exitcode 1 = die IP ist auf diesem Knoten konfiguriert (Master), 0 = nicht (Slave)

[ $# -eq 1 ] || exit 2
if ip -o addr show | awk '{ split($4, a, "/"); print a[1] }' | grep -Fxq -- "$1"; then
    exit 1
fi
exit 0
