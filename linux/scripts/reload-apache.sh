#!/usr/bin/env bash
#
# reload-apache.sh - Apache-Konfiguration prüfen und neu laden (Processing-Skript für vit-acme.sh)
#
# Aufruf: reload-apache.sh

if systemctl cat apache2.service >/dev/null 2>&1; then unit=apache2; else unit=httpd; fi
apachectl configtest || exit 1
systemctl reload "$unit"
