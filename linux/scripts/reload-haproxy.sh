#!/usr/bin/env bash
#
# reload-haproxy.sh - HAProxy-Konfiguration prüfen und neu laden (Processing-Skript für vit-acme.sh)
#
# Aufruf: reload-haproxy.sh [<konfigurationsdatei>]   (Standard: /etc/haproxy/haproxy.cfg)

cfg=${1:-/etc/haproxy/haproxy.cfg}
haproxy -c -q -f "$cfg" || exit 1
systemctl reload haproxy
