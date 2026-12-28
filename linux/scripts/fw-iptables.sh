#!/usr/bin/env bash
#
# fw-iptables.sh - Freigabe für die HTTP-01-Validierung mit iptables/ip6tables ein- bzw. ausschalten
#                  (Hook-Skript für vit-acme.sh, master.preRequest / master.postRequest)
#
# Aufruf: fw-iptables.sh enable|disable [-p <port>] [-c <kette>] [-i <interface>] [-4|-6]
#   -p <port>       TCP-Port, Standard 80
#   -c <kette>      Kette der Tabelle filter, in die an Position 1 gesprungen wird, Standard INPUT
#                   (FORWARD, wenn dieser Rechner per DNAT an einen anderen Rechner weiterleitet)
#   -i <interface>  nur Pakete von diesem Interface freigeben
#   -4 / -6         nur IPv4 (iptables) bzw. nur IPv6 (ip6tables). Standard: beide; IPv6 wird übersprungen,
#                   wenn ip6tables fehlt oder nicht nutzbar ist (IPv6 im Kernel abgeschaltet)
#
# enable legt die Kette VIT-ACME mit einer ACCEPT-Regel für den Port an und springt an Position 1 der Kette
# hinein, also vor jede vorhandene DROP- oder REJECT-Regel. disable entfernt alle Sprünge nach VIT-ACME (aus
# jeder Kette, auch wenn -c inzwischen anders lautet) und die Kette selbst. Beide Aufrufe sind wiederholbar.
#
# Funktioniert auch unter ufw (ufw verwendet iptables) und mit dem nft-Backend (iptables-nft). Für eine reine
# nftables-Konfiguration fw-nftables.sh verwenden, für firewalld fw-firewalld.sh.
# Die Regeln sind nicht persistent: Nach einem Neustart ist die Freigabe weg.
#
# Exitcode: 0 = in Ordnung, 1 = Fehler, 2 = Aufruffehler

NAME=VIT-ACME
port=80 chain=INPUT iface="" fams="4 6" explicit=0

usage() { echo "Aufruf: fw-iptables.sh enable|disable [-p <port>] [-c <kette>] [-i <interface>] [-4|-6]" >&2; exit 2; }

action=${1:-}
case "$action" in enable|disable) shift ;; *) usage ;; esac
while getopts 'p:c:i:46' o; do
    case "$o" in
        p) port=$OPTARG ;;
        c) chain=$OPTARG ;;
        i) iface=$OPTARG ;;
        4) fams=4; explicit=1 ;;
        6) fams=6; explicit=1 ;;
        *) usage ;;
    esac
done
[ "$OPTIND" -gt $# ] || usage
[[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || { echo "Ungültiger Port: $port" >&2; exit 2; }

do_enable() {   # do_enable <iptables|ip6tables>
    local ipt=$1
    local -a match=(-p tcp --dport "$port")
    [ -z "$iface" ] || match+=(-i "$iface")
    if ! "$ipt" -w -S "$chain" >/dev/null 2>&1; then echo "$ipt: Kette $chain nicht gefunden" >&2; return 1; fi
    "$ipt" -w -S "$NAME" >/dev/null 2>&1 || "$ipt" -w -N "$NAME" || return 1
    "$ipt" -w -F "$NAME" || return 1
    "$ipt" -w -A "$NAME" "${match[@]}" -j ACCEPT || return 1
    # vorhandene Sprünge entfernen, damit der Sprung sicher an Position 1 steht und nur einmal vorkommt
    while "$ipt" -w -D "$chain" -j "$NAME" 2>/dev/null; do :; done
    "$ipt" -w -I "$chain" 1 -j "$NAME" || return 1
    echo "$ipt: TCP $port freigegeben${iface:+ (Interface $iface)}, Sprung nach $NAME an Position 1 von $chain"
}

do_disable() {   # do_disable <iptables|ip6tables>
    local ipt=$1 r found=0
    local -a jumps w
    # erst vollständig einlesen, dann ändern (iptables -S hält sonst evtl. die xtables-Sperre)
    mapfile -t jumps < <("$ipt" -w -S 2>/dev/null | grep -E -- "^-A [^ ]+ -j $NAME\$")
    for r in "${jumps[@]}"; do
        read -ra w <<<"$r"
        w[0]=-D
        "$ipt" -w "${w[@]}" || return 1
        found=1
    done
    if "$ipt" -w -S "$NAME" >/dev/null 2>&1; then
        "$ipt" -w -F "$NAME" || return 1
        "$ipt" -w -X "$NAME" || return 1
        found=1
    fi
    if [ "$found" = 1 ]; then echo "$ipt: Freigabe entfernt (Kette $NAME)"; else echo "$ipt: keine Freigabe vorhanden, nichts zu tun"; fi
}

rc=0
for f in $fams; do
    if [ "$f" = 4 ]; then ipt=iptables; else ipt=ip6tables; fi
    if ! command -v "$ipt" >/dev/null || ! "$ipt" -w -S >/dev/null 2>&1; then
        if [ "$f" = 6 ] && [ "$explicit" = 0 ]; then echo "$ipt nicht nutzbar, IPv6 übersprungen"; continue; fi
        echo "$ipt nicht gefunden oder nicht nutzbar (root?)" >&2
        rc=1
        continue
    fi
    "do_$action" "$ipt" || rc=1
done
exit "$rc"
