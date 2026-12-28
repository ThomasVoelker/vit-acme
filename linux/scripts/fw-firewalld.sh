#!/usr/bin/env bash
#
# fw-firewalld.sh - Freigabe für die HTTP-01-Validierung mit firewalld ein- bzw. ausschalten
#                   (Hook-Skript für vit-acme.sh, master.preRequest / master.postRequest)
#
# Aufruf: fw-firewalld.sh enable|disable [-p <port>] [-z <zone>]
#   -p <port>  TCP-Port, Standard 80
#   -z <zone>  Zone des Interfaces, über das die Validierung hereinkommt, Standard: die Standardzone
#
# enable fügt zur Laufzeit (nicht --permanent) die Rich Rule
#   rule priority="-100" port port="80" protocol="tcp" accept
# hinzu, disable entfernt sie. Durch die negative Priorität greift sie vor den reject- und drop-Regeln der Zone.
# Ohne family gilt sie für IPv4 und IPv6. Beide Aufrufe sind wiederholbar.
# Nach firewall-cmd --reload oder einem Neustart ist die Freigabe weg. Braucht firewalld ab 0.7 (Priorität).
#
# Exitcode: 0 = in Ordnung, 1 = Fehler, 2 = Aufruffehler

port=80 zone=""

usage() { echo "Aufruf: fw-firewalld.sh enable|disable [-p <port>] [-z <zone>]" >&2; exit 2; }

action=${1:-}
case "$action" in enable|disable) shift ;; *) usage ;; esac
while getopts 'p:z:' o; do
    case "$o" in
        p) port=$OPTARG ;;
        z) zone=$OPTARG ;;
        *) usage ;;
    esac
done
[ "$OPTIND" -gt $# ] || usage
[[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || { echo "Ungültiger Port: $port" >&2; exit 2; }

command -v firewall-cmd >/dev/null || { echo "firewall-cmd nicht gefunden" >&2; exit 1; }
firewall-cmd --state >/dev/null 2>&1 || { echo "firewalld läuft nicht" >&2; exit 1; }

rule="rule priority=\"-100\" port port=\"$port\" protocol=\"tcp\" accept"
zopt=()
[ -z "$zone" ] || zopt=(--zone="$zone")
where="Zone ${zone:-$(firewall-cmd --get-default-zone)}"

if firewall-cmd "${zopt[@]}" --query-rich-rule="$rule" >/dev/null 2>&1; then active=1; else active=0; fi
if [ "$action" = enable ]; then
    if [ "$active" = 1 ]; then echo "firewalld: Freigabe für TCP $port ist bereits aktiv ($where)"; exit 0; fi
    firewall-cmd "${zopt[@]}" --add-rich-rule="$rule" >/dev/null || exit 1
    echo "firewalld: TCP $port freigegeben ($where, nur zur Laufzeit)"
else
    if [ "$active" = 0 ]; then echo "firewalld: keine Freigabe vorhanden, nichts zu tun ($where)"; exit 0; fi
    firewall-cmd "${zopt[@]}" --remove-rich-rule="$rule" >/dev/null || exit 1
    echo "firewalld: Freigabe entfernt ($where)"
fi
exit 0
