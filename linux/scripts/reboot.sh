#!/usr/bin/env bash
#
# reboot.sh - Rechnerneustart (Processing-Skript für vit-acme.sh)
#
# Aufruf: reboot.sh [<minuten>]   (Standard: 5)
# Der Neustart wird verzögert eingeplant, damit vit-acme die Installation noch abschließt
# (Metadatei schreiben). Ein sofortiger Neustart würde die Installation bei jedem Lauf wiederholen.

shutdown -r "+${1:-5}" "vit-acme: Neustart nach Zertifikatswechsel"
