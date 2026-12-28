#!/usr/bin/env bash
#
# pem-from-pfx.sh - PEM-Dateien aus einer PFX erzeugen (Hilfsskript für vit-acme.sh)
#
# Aufruf: pem-from-pfx.sh <pfx-datei> <zielverzeichnis>
#   Kennwort der PFX in der Umgebungsvariablen VITACME_PFXPASS,
#   openssl-Pfad optional in VITACME_OPENSSL.
#
# Erzeugt im Zielverzeichnis:
#   key-pkcs1.pem  privater Schlüssel, PKCS#1 (RSA) bzw. SEC1 (EC)
#   key-pkcs8.pem  privater Schlüssel, PKCS#8
#   cert.pem       Serverzertifikat
#   chain.pem      Zwischenzertifikate, geordnet ab dem Aussteller des Serverzertifikats, ohne Root
#   fullchain.pem  cert.pem + chain.pem

set -u -o pipefail
umask 077

[ $# -eq 2 ] || { echo "Aufruf: $0 <pfx-datei> <zielverzeichnis>" >&2; exit 2; }
PFX=$1
OUT=$2
OPENSSL=${VITACME_OPENSSL:-openssl}

fail() { echo "pem-from-pfx: $1" >&2; exit 1; }

p12() {   # openssl pkcs12 lesend, bei Bedarf mit -legacy (z. B. RC2-verschlüsselte PFX)
    "$OPENSSL" pkcs12 -in "$PFX" -nomacver -passin env:VITACME_PFXPASS "$@" 2>/dev/null && return 0
    "$OPENSSL" pkcs12 -legacy -in "$PFX" -nomacver -passin env:VITACME_PFXPASS "$@" 2>/dev/null
}

dn() {   # dn <subject|issuer> <zertifikatsdatei>
    "$OPENSSL" x509 -in "$2" -noout "-$1" -nameopt RFC2253 | sed "s/^$1=//"
}

[ -d "$OUT" ] || fail "Zielverzeichnis fehlt: $OUT"
[ -n "${VITACME_PFXPASS+x}" ] || fail "VITACME_PFXPASS nicht gesetzt"

# Privater Schlüssel
p12 -nocerts -nodes -out "$OUT/key.raw" || fail "Schlüssel nicht lesbar (Kennwort?)"
"$OPENSSL" pkey -in "$OUT/key.raw" -out "$OUT/key-pkcs8.pem" || fail "PKCS#8-Konvertierung fehlgeschlagen"
"$OPENSSL" pkey -in "$OUT/key.raw" -traditional -out "$OUT/key-pkcs1.pem" || fail "PKCS#1-Konvertierung fehlgeschlagen"
rm -f -- "$OUT/key.raw"

# Serverzertifikat
p12 -clcerts -nokeys -out "$OUT/leaf.raw" || fail "Zertifikat nicht lesbar"
"$OPENSSL" x509 -in "$OUT/leaf.raw" -out "$OUT/cert.pem" || fail "Zertifikat nicht lesbar"
rm -f -- "$OUT/leaf.raw"

# CA-Zertifikate einzeln ablegen
p12 -cacerts -nokeys -out "$OUT/ca.raw" || fail "CA-Zertifikate nicht lesbar"
awk -v dir="$OUT" '
    /-----BEGIN CERTIFICATE-----/ { n++; f = sprintf("%s/ca-%02d.pem", dir, n) }
    f { print > f }
    /-----END CERTIFICATE-----/ { close(f); f = "" }
' "$OUT/ca.raw"
rm -f -- "$OUT/ca.raw"

# Kette ab dem Aussteller des Serverzertifikats ordnen, selbstsignierte Zertifikate (Root) auslassen
: >"$OUT/chain.pem"
issuer=$(dn issuer "$OUT/cert.pem")
used=" "
for _ in 1 2 3 4 5 6 7 8 9 10; do
    next=""
    for f in "$OUT"/ca-*.pem; do
        [ -e "$f" ] || continue
        case "$used" in *" $f "*) continue ;; esac
        subject=$(dn subject "$f")
        [ "$subject" = "$(dn issuer "$f")" ] && continue
        if [ "$subject" = "$issuer" ]; then next=$f; break; fi
    done
    [ -n "$next" ] || break
    "$OPENSSL" x509 -in "$next" >>"$OUT/chain.pem" || fail "Zwischenzertifikat nicht lesbar"
    used="$used$next "
    issuer=$(dn issuer "$next")
done
rm -f -- "$OUT"/ca-*.pem

cat "$OUT/cert.pem" "$OUT/chain.pem" >"$OUT/fullchain.pem"
