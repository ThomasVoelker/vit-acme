#!/usr/bin/env bash
#
# fw-nftables.sh - Freigabe für die HTTP-01-Validierung mit nftables ein- bzw. ausschalten
#                  (Hook-Skript für vit-acme.sh, master.preRequest / master.postRequest)
#
# Aufruf: fw-nftables.sh enable|disable [-p <port>] [-t "<familie> <tabelle>"] [-c <kette>]
#   -p <port>     TCP-Port, Standard 80
#   -t <tabelle>  Tabelle mit Familie, Standard "inet filter" (Vorgabe von /etc/nftables.conf unter Debian/Ubuntu)
#   -c <kette>    Kette mit der Blockregel bzw. "policy drop", Standard input
#
# enable fügt am Anfang der Kette die Regel  tcp dport <port> accept comment "vit-acme"  ein, disable entfernt
# alle Regeln mit diesem Kommentar aus der Kette. Beide Aufrufe sind wiederholbar.
#
# Eine eigene Tabelle reicht bei nftables nicht: accept beendet nur die Basiskette, in der es steht. Ein drop in
# einer anderen Basiskette am selben Hook verwirft das Paket trotzdem. Deshalb kommt die Regel in die vorhandene
# Kette. Familie inet gilt für IPv4 und IPv6; bei getrennten Tabellen (ip, ip6) je Tabelle ein Hook-Eintrag.
# Bei firewalld fw-firewalld.sh verwenden, bei ufw oder iptables-nft fw-iptables.sh.
# Nicht persistent: nft -f /etc/nftables.conf oder ein Neustart entfernt die Freigabe.
#
# Exitcode: 0 = in Ordnung, 1 = Fehler, 2 = Aufruffehler

COMMENT=vit-acme
port=80 table="inet filter" chain=input

usage() { echo "Aufruf: fw-nftables.sh enable|disable [-p <port>] [-t \"<familie> <tabelle>\"] [-c <kette>]" >&2; exit 2; }

action=${1:-}
case "$action" in enable|disable) shift ;; *) usage ;; esac
while getopts 'p:t:c:' o; do
    case "$o" in
        p) port=$OPTARG ;;
        t) table=$OPTARG ;;
        c) chain=$OPTARG ;;
        *) usage ;;
    esac
done
[ "$OPTIND" -gt $# ] || usage
[[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || { echo "Ungültiger Port: $port" >&2; exit 2; }
read -r fam tbl extra <<<"$table"
if [ -z "$fam" ] || [ -z "$tbl" ] || [ -n "$extra" ]; then echo "Ungültige Tabelle: $table (Form: \"<familie> <tabelle>\")" >&2; exit 2; fi

command -v nft >/dev/null || { echo "nft nicht gefunden" >&2; exit 1; }
if ! nft list chain "$fam" "$tbl" "$chain" >/dev/null; then echo "Kette $fam $tbl $chain nicht gefunden" >&2; exit 1; fi

handles() {   # Handles der eigenen Regeln in der Kette
    nft -a list chain "$fam" "$tbl" "$chain" | sed -n "s/.* comment \"$COMMENT\" .*# handle \([0-9][0-9]*\)\$/\1/p"
}

mapfile -t hs < <(handles)
for h in "${hs[@]}"; do
    nft delete rule "$fam" "$tbl" "$chain" handle "$h" || exit 1
done

if [ "$action" = enable ]; then
    # insert ohne Position fügt am Anfang der Kette ein, also vor jede vorhandene Regel
    nft insert rule "$fam" "$tbl" "$chain" tcp dport "$port" accept comment "\"$COMMENT\"" || exit 1
    echo "nftables: TCP $port freigegeben (erste Regel in $fam $tbl $chain)"
elif [ ${#hs[@]} -gt 0 ]; then
    echo "nftables: Freigabe entfernt ($fam $tbl $chain)"
else
    echo "nftables: keine Freigabe vorhanden, nichts zu tun"
fi
exit 0
