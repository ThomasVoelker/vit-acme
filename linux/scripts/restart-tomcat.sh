#!/usr/bin/env bash
#
# restart-tomcat.sh - Tomcat neu starten (Processing-Skript für vit-acme.sh)
#
# Aufruf: restart-tomcat.sh [<systemd-unit>]   (Standard: tomcat)
# Die Zertifikatsdateien legt vit-acme vorher über filelocations ab (pfx, jks oder PEM).

systemctl restart "${1:-tomcat}"
