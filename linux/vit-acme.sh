#!/usr/bin/env bash
#
# vit-acme.sh - Let's-Encrypt-Zertifikate per certbot beantragen und verteilen
#
# Aufruf: vit-acme.sh [--config <datei>] [--force] [<knoten>]
#   --config <datei>  Konfigurationsdatei (Standard: /etc/vit-acme/config.json)
#   --force           Master beantragt sofort, unabhängig vom Erneuerungsfenster
#   <knoten>          nur diesen Zertifikatseintrag bearbeiten
#
# Exitcode: 0 = in Ordnung, 1 = mindestens ein Eintrag fehlgeschlagen,
#           2 = Konfigurations- oder Startfehler
#
# Hilfs-, Processing- und Hook-Skripte (master.preRequest, master.postRequest) sowie die IP-Weiche (has-ip.sh)
# liegen in scripts/ neben diesem Skript.
# Ablauf und Konfiguration: siehe Systembeschreibung.md

set -u -o pipefail
umask 077
shopt -u patsub_replacement 2>/dev/null || true
# cron setzt oft nur PATH=/usr/bin:/bin; shutdown, apachectl u. a. liegen in sbin
PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin

SCRIPT_DIR=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/scripts
CLUSTER_SCRIPT=has-ip.sh
CONFIG_FILE=/etc/vit-acme/config.json
FORCE=0
ONLY=""
LOG_FILE=""
ENTRY="-"

# ------------------------------------------------------------------ Hilfsfunktionen

log() {   # log <INFO|WARN|ERROR> <text>
    local line
    line="$(date '+%Y-%m-%d %H:%M:%S') [$1] [$ENTRY] $2"
    if [ -n "$LOG_FILE" ]; then printf '%s\n' "$line" >>"$LOG_FILE"; fi
    if [ -z "$LOG_FILE" ] || [ -t 2 ]; then printf '%s\n' "$line" >&2; fi
}

log_output() {   # Befehlsausgabe zeilenweise ins Log
    local l
    while IFS= read -r l || [ -n "$l" ]; do log INFO "  $l"; done
}

die() { log ERROR "$1"; exit 2; }

usage() { sed -n '3,13p' "$0" | sed 's/^# \{0,1\}//'; }

# Lesen aus der Konfiguration: ein fehlender Pfad oder ein leerer Zwischenknoten ("jks": [] statt {}) ergibt "nicht vorhanden"
ccfg() {   # ccfg <pfad>: Wert aus _common
    jq -r --arg p "$1" '._common | (try getpath($p | split(".")) catch null) | if . == null then empty else tostring end' "$CONFIG_FILE"
}

ecfg() {   # ecfg <pfad>: Wert aus dem aktuellen Eintrag, z. B. master.email
    jq -r --arg k "$ENTRY" --arg p "$1" '.[$k] | (try getpath($p | split(".")) catch null) | if . == null then empty else tostring end' "$CONFIG_FILE"
}

elist() {  # elist <pfad>: Listenelemente zeilenweise
    jq -r --arg k "$ENTRY" --arg p "$1" '.[$k] | (try getpath($p | split(".")) catch null) | if . == null then empty elif type == "array" then .[] | tostring else tostring end' "$CONFIG_FILE"
}

elen() {   # elen <pfad>: Länge einer Liste (0, wenn nicht vorhanden)
    jq -r --arg k "$ENTRY" --arg p "$1" '.[$k] | (try getpath($p | split(".")) catch null) | if type == "array" then length else 0 end' "$CONFIG_FILE"
}

eitem() {  # eitem <listenpfad> <index> <feld>
    jq -r --arg k "$ENTRY" --arg p "$1" --argjson i "$2" --arg f "$3" '.[$k] | (try getpath($p | split(".")) catch null) | (try .[$i][$f] catch null) | if . == null then empty else tostring end' "$CONFIG_FILE"
}

meta_path() { printf '%s.meta.json' "${1%.[pP][fF][xX]}"; }

meta_thumb() {   # meta_thumb <metadatei>: Thumbprint oder leer
    [ -f "$1" ] || return 0
    jq -r '.thumbprint // empty' "$1" 2>/dev/null | tr 'a-f' 'A-F'
}

script_path() {
    case "$1" in
        /*) printf '%s\n' "$1" ;;
        *)  printf '%s/%s\n' "$SCRIPT_DIR" "$1" ;;
    esac
}

run_script() {   # run_script <skript> <argumente...>
    local s
    s=$(script_path "$1"); shift
    if [ -x "$s" ]; then "$s" "$@"; else bash "$s" "$@"; fi
}

atomic_put() {   # atomic_put <quelle> <ziel>: Ziel atomar ersetzen, Besitzer/Rechte eines vorhandenen Ziels bleiben
    local src=$1 dst=$2 dir tmp
    dir=$(dirname -- "$dst")
    if [ ! -d "$dir" ]; then log ERROR "Zielverzeichnis fehlt: $dir"; return 1; fi
    tmp="$dir/.$(basename -- "$dst").vit-acme.$$"
    if ! cp -- "$src" "$tmp"; then log ERROR "Schreiben fehlgeschlagen: $tmp"; rm -f -- "$tmp"; return 1; fi
    if [ -f "$dst" ] && [ ! -L "$dst" ]; then
        chown --reference="$dst" -- "$tmp" 2>/dev/null
        chmod --reference="$dst" -- "$tmp" 2>/dev/null
    fi
    if ! mv -f -- "$tmp" "$dst"; then log ERROR "Ersetzen fehlgeschlagen: $dst"; rm -f -- "$tmp"; return 1; fi
}

# ------------------------------------------------------------------ PFX

p12() {   # p12 <pfx> <optionen...>: openssl pkcs12 lesend, bei Bedarf mit -legacy
    local pfx=$1; shift
    "$OPENSSL" pkcs12 -in "$pfx" -nomacver -passin env:VITACME_PFXPASS "$@" 2>/dev/null && return 0
    "$OPENSSL" pkcs12 -legacy -in "$pfx" -nomacver -passin env:VITACME_PFXPASS "$@" 2>/dev/null
}

cert_thumb() {   # cert_thumb <pem-datei>: SHA-1-Thumbprint des ersten Zertifikats in der Datei, leer wenn keins
    local v
    v=$("$OPENSSL" x509 -in "$1" -noout -fingerprint -sha1 2>/dev/null) || return 0
    v=${v#*=}; v=${v//:/}
    printf '%s\n' "${v^^}"
}

pfx_info() {   # pfx_info <pfx>: setzt PFX_THUMB, PFX_CN, PFX_NB_ISO, PFX_NA_ISO, PFX_NA_EPOCH
    local pfx=$1 leaf=$EWORK/info-leaf.pem key=$EWORK/info-key.pem pub1 pub2 v nb na
    PFX_THUMB=""
    p12 "$pfx" -clcerts -nokeys -out "$leaf" || return 1
    if ! p12 "$pfx" -nocerts -nodes -out "$key"; then rm -f -- "$key"; return 1; fi
    # Schlüssel vorhanden und passend zum Zertifikat?
    pub1=$("$OPENSSL" x509 -in "$leaf" -noout -pubkey 2>/dev/null)
    pub2=$("$OPENSSL" pkey -in "$key" -pubout 2>/dev/null)
    rm -f -- "$key"
    [ -n "$pub1" ] && [ "$pub1" = "$pub2" ] || return 1

    PFX_THUMB=$(cert_thumb "$leaf")
    [ -n "$PFX_THUMB" ] || return 1
    nb=$("$OPENSSL" x509 -in "$leaf" -noout -startdate); nb=${nb#*=}
    na=$("$OPENSSL" x509 -in "$leaf" -noout -enddate); na=${na#*=}
    PFX_NA_EPOCH=$(date -u -d "$na" +%s) || return 1
    PFX_NB_ISO=$(date -u -d "$nb" +%Y-%m-%dT%H:%M:%SZ) || return 1
    PFX_NA_ISO=$(date -u -d "@$PFX_NA_EPOCH" +%Y-%m-%dT%H:%M:%SZ)
    PFX_CN=$("$OPENSSL" x509 -in "$leaf" -noout -subject -nameopt RFC2253 | sed -n 's/^subject=.*CN=\([^,]*\).*$/\1/p')
}

set_local() {   # das zuletzt mit pfx_info gelesene Zertifikat wird das lokale
    LOCAL_THUMB=$PFX_THUMB
    LOCAL_CN=$PFX_CN
    LOCAL_NB_ISO=$PFX_NB_ISO
    LOCAL_NA_ISO=$PFX_NA_ISO
    LOCAL_NA_EPOCH=$PFX_NA_EPOCH
}

build_pfx() {   # build_pfx <key> <cert> <chain> <ziel>: Windows-kompatible PFX (Verfahren laut voelker-it.com)
    local err=$EWORK/build-pfx.err
    if "$OPENSSL" pkcs12 -export -inkey "$1" -in "$2" -chain -CAfile "$3" -nomac \
            -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -passout env:VITACME_PFXPASS -out "$4" 2>"$err"; then
        return 0
    fi
    log WARN "PFX mit -chain nicht erzeugbar ($(tr '\n' ' ' <"$err")), erzeuge sie mit -certfile"
    "$OPENSSL" pkcs12 -export -inkey "$1" -in "$2" -certfile "$3" -nomac \
        -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -passout env:VITACME_PFXPASS -out "$4" 2>&1 | log_output
    return "${PIPESTATUS[0]}"
}

distribute_pfx() {   # distribute_pfx <pfx>: an pfxWorkingCopy und alle pfxcombined-Orte
    local p
    for p in "${COMBINED[@]}"; do atomic_put "$1" "$p" || return 1; done
}

# ------------------------------------------------------------------ Konfiguration prüfen

validate_entry() {
    local role v p
    local -a errs=() list=()
    if ! jq -e --arg k "$ENTRY" '.[$k] | type == "object"' "$CONFIG_FILE" >/dev/null; then
        log ERROR "Konfiguration: Eintrag ist kein JSON-Objekt"
        return 1
    fi
    # filelocations darf fehlen oder leer sein ({}), sonst muss es ein Objekt sein
    v=$(jq -r --arg k "$ENTRY" '.[$k].filelocations | type' "$CONFIG_FILE")
    if [ "$v" != object ] && [ "$v" != null ]; then
        log ERROR "Konfiguration: filelocations muss ein JSON-Objekt sein (ist: $v)"
        return 1
    fi
    role=$(ecfg role)
    case "$role" in
        master|slave|cluster) ;;
        *) errs+=("role muss master, slave oder cluster sein (ist: '$role')") ;;
    esac
    [ -n "$(ecfg pfxPassword)" ] || errs+=("pfxPassword fehlt")
    v=$(ecfg pfxWorkingCopy)
    case "$v" in
        "") errs+=("pfxWorkingCopy fehlt") ;;
        *.[pP][fF][xX]) ;;
        *) errs+=("pfxWorkingCopy: Endung .pfx erwartet: $v") ;;
    esac
    mapfile -t list < <(elist filelocations.pfxcombined)
    for p in "${list[@]}"; do
        case "$p" in *.[pP][fF][xX]) ;; *) errs+=("pfxcombined: Endung .pfx erwartet: $p") ;; esac
    done
    if [ "$role" = master ] || [ "$role" = cluster ]; then
        v=$(ecfg master.production)
        [ "$v" = true ] || [ "$v" = false ] || errs+=("master.production muss true oder false sein")
        [ -n "$(ecfg master.email)" ] || errs+=("master.email fehlt")
        [ "$(elen master.requestSAN)" -gt 0 ] || errs+=("master.requestSAN braucht mindestens einen Namen")
        [[ "$(ecfg master.renewalDayOffset)" =~ ^[0-9]+$ ]] || errs+=("master.renewalDayOffset muss eine ganze Zahl sein")
        [ -n "$(ecfg master.challengeDir)" ] || errs+=("master.challengeDir fehlt")
        v=$(ecfg master.keyType)
        case "${v:-rsa}" in rsa|ec) ;; *) errs+=("master.keyType muss rsa oder ec sein") ;; esac
        for p in preRequest postRequest; do
            v=$(jq -r --arg k "$ENTRY" --arg f "$p" '(try .[$k].master[$f] catch null) | type' "$CONFIG_FILE")
            case "$v" in array|null) ;; *) errs+=("master.$p muss eine Liste sein") ;; esac
        done
        v=$(ecfg master.preRequestWait)
        [ -z "$v" ] || [[ "$v" =~ ^[0-9]+$ ]] || errs+=("master.preRequestWait muss eine ganze Zahl sein")
        command -v "$CERTBOT" >/dev/null || errs+=("certbot nicht gefunden: $CERTBOT")
    fi
    if [ "$role" = cluster ]; then
        [ -n "$(ecfg cluster.ip)" ] || errs+=("cluster.ip fehlt")
    fi
    if [ "$role" = slave ] || [ "$role" = cluster ]; then
        case "$(ecfg slave.masteruri)" in *.[pP][fF][xX]) ;; *) errs+=("slave.masteruri muss auf .pfx enden") ;; esac
        command -v curl >/dev/null || errs+=("curl nicht gefunden")
    fi
    v=$(jq -r --arg k "$ENTRY" '(try .[$k].client.reboot catch null) | type' "$CONFIG_FILE")
    case "$v" in boolean|null) ;; *) errs+=("client.reboot muss true oder false sein") ;; esac
    if [ "$(elen filelocations.jks.locations)" -gt 0 ]; then
        [ -n "$(ecfg filelocations.jks.alias)" ] || errs+=("filelocations.jks.alias fehlt")
        [ -n "$(ecfg filelocations.jks.storePassword)" ] || errs+=("filelocations.jks.storePassword fehlt")
        command -v "$KEYTOOL" >/dev/null || errs+=("keytool nicht gefunden: $KEYTOOL")
    fi
    for v in "${errs[@]}"; do log ERROR "Konfiguration: $v"; done
    [ ${#errs[@]} -eq 0 ]
}

# ------------------------------------------------------------------ Master / Slave

request_certbot() {   # request_certbot <ziel-pfx>
    local out=$1 email challenge production reuse ktype ksize live s
    local -a args sans
    email=$(ecfg master.email)
    challenge=$(ecfg master.challengeDir)
    production=$(ecfg master.production)
    reuse=$(ecfg master.reuseKey)
    ktype=$(ecfg master.keyType)
    ksize=$(ecfg master.keySize)
    mapfile -t sans < <(elist master.requestSAN)

    args=(certonly --non-interactive --agree-tos -m "$email" --webroot -w "$challenge"
          --cert-name "$ENTRY" --force-renewal)
    for s in "${sans[@]}"; do args+=(-d "$s"); done
    if [ "$production" != true ]; then args+=(--staging); fi
    if [ "$reuse" = true ]; then args+=(--reuse-key); fi
    case "${ktype:-rsa}" in
        ec)  args+=(--key-type ecdsa --elliptic-curve "secp${ksize:-256}r1") ;;
        rsa) args+=(--key-type rsa); if [ -n "$ksize" ]; then args+=(--rsa-key-size "$ksize"); fi ;;
    esac

    if [ "$production" = true ]; then s=Produktion; else s=Staging; fi
    log INFO "certbot ($s): ${sans[*]}"
    "$CERTBOT" "${args[@]}" 2>&1 | log_output
    if [ "${PIPESTATUS[0]}" -ne 0 ]; then log ERROR "certbot fehlgeschlagen"; return 1; fi

    live=/etc/letsencrypt/live/$ENTRY
    build_pfx "$live/privkey.pem" "$live/cert.pem" "$live/chain.pem" "$out"
}

hook_marker() {   # Vormerkung "postRequest ausstehend" je Eintrag; liegt in tempDir, nicht im Arbeitsverzeichnis des Laufs
    printf '%s/postRequest-%s.pending' "$TEMP_DIR" "$(printf '%s' "$ENTRY" | tr -c 'A-Za-z0-9._-' '_')"
}

post_request() {   # master.postRequest: alle Skripte, auch nach einem Fehler; Vormerkung nur bei Erfolg entfernen
    local marker
    marker=$(hook_marker)
    # run_list braucht EWORK; nach einem Abbruch durch Signal kann der Hauptprozess es schon entfernt haben
    mkdir -p -- "$EWORK" 2>/dev/null
    if [ "$(elen master.postRequest)" -eq 0 ]; then
        log WARN "master.postRequest ist leer, eine mit preRequest geöffnete Freigabe wird nicht geschlossen"
    elif ! run_list master.postRequest postRequest "" weiter; then
        log ERROR "postRequest fehlgeschlagen, Vormerkung bleibt: $marker"
        return 1
    fi
    rm -f -- "$marker"
}

request_with_hooks() {   # request_with_hooks <ziel-pfx>: master.preRequest -> preRequestWait -> certbot -> master.postRequest
    # postRequest läuft immer, sobald preRequest begonnen hat, auch nach TERM/INT/HUP. Bricht der Prozess hart ab,
    # holt der nächste Lauf postRequest über die Vormerkung nach. Schlägt nur postRequest fehl, wird das neue
    # Zertifikat trotzdem verteilt (HOOK_FAILED lässt den Eintrag am Ende scheitern).
    local rc=0 delay marker
    if [ "$(elen master.preRequest)" -eq 0 ] && [ "$(elen master.postRequest)" -eq 0 ]; then
        request_certbot "$1"
        return
    fi
    marker=$(hook_marker)
    date -u +%Y-%m-%dT%H:%M:%SZ >"$marker" || { log ERROR "Vormerkung nicht schreibbar: $marker"; return 1; }
    trap 'log ERROR "Abbruch durch Signal, führe postRequest aus"; post_request; exit 1' TERM INT HUP
    if run_list master.preRequest preRequest ""; then
        delay=$(ecfg master.preRequestWait)
        if [ "${delay:-0}" -gt 0 ]; then log INFO "Warte $delay Sekunden (preRequestWait)"; sleep "$delay"; fi
        request_certbot "$1" || rc=1
    else
        rc=1
    fi
    post_request || HOOK_FAILED=1
    trap - TERM INT HUP
    return "$rc"
}

master_step() {
    local offset now newpfx=$EWORK/new.pfx
    offset=$(ecfg master.renewalDayOffset)
    now=$(date -u +%s)
    if [ "$FORCE" = 1 ]; then
        log INFO "Erneuerung erzwungen (--force)"
    elif [ -z "$LOCAL_THUMB" ]; then
        log INFO "Kein lokales Zertifikat, Erstbeantragung"
    elif [ "$now" -ge $((LOCAL_NA_EPOCH - offset * 86400)) ]; then
        log INFO "Zertifikat läuft am $LOCAL_NA_ISO ab, Erneuerung fällig (Offset $offset Tage)"
    else
        log INFO "Zertifikat gültig bis $LOCAL_NA_ISO, keine Erneuerung"
        return 0
    fi

    request_with_hooks "$newpfx" || { log ERROR "Beantragung fehlgeschlagen"; return 1; }
    pfx_info "$newpfx" || { log ERROR "Neu erzeugte PFX ist nicht lesbar"; return 1; }
    log INFO "Neues Zertifikat $PFX_THUMB, gültig bis $PFX_NA_ISO"
    distribute_pfx "$newpfx" || return 1
    set_local
}

slave_step() {
    local uri metaurl mthumb
    uri=$(ecfg slave.masteruri)
    metaurl="${uri%.[pP][fF][xX]}.meta.json"

    if ! download "$metaurl" "$EWORK/master.meta.json"; then
        log ERROR "Metadatei vom Master nicht abrufbar: $metaurl"
        return 1
    fi
    mthumb=$(meta_thumb "$EWORK/master.meta.json")
    if [ -z "$mthumb" ]; then log ERROR "Metadatei vom Master ohne Thumbprint: $metaurl"; return 1; fi
    if [ "$mthumb" = "$LOCAL_THUMB" ]; then
        log INFO "Master-Zertifikat unverändert ($mthumb)"
        return 0
    fi

    log INFO "Master hat neues Zertifikat $mthumb (lokal: ${LOCAL_THUMB:-keins}), lade PFX"
    if ! download "$uri" "$EWORK/master.pfx"; then log ERROR "PFX vom Master nicht abrufbar: $uri"; return 1; fi
    if ! pfx_info "$EWORK/master.pfx"; then log ERROR "PFX vom Master nicht lesbar (Kennwort?)"; return 1; fi
    if [ "$PFX_THUMB" != "$mthumb" ]; then
        log ERROR "Thumbprint der PFX ($PFX_THUMB) passt nicht zur Metadatei ($mthumb)"
        return 1
    fi
    distribute_pfx "$EWORK/master.pfx" || return 1
    set_local
}

download() {   # download <url> <datei>: direkt, ohne Proxy
    curl -fsS --noproxy '*' --max-time 120 -o "$2" "$1" 2>&1 | log_output
    return "${PIPESTATUS[0]}"
}

# ------------------------------------------------------------------ Installation

key_spec() {   # key_spec <eintrag>: setzt KEY_FMT (pkcs1|pkcs8) und KEY_PATH
    case "$1" in
        pkcs1:*) KEY_FMT=pkcs1; KEY_PATH=${1#pkcs1:} ;;
        pkcs8:*) KEY_FMT=pkcs8; KEY_PATH=${1#pkcs8:} ;;
        *)       KEY_FMT=pkcs1; KEY_PATH=$1 ;;
    esac
}

ensure_pem() {   # PEM-Satz einmal je Lauf aus pfxWorkingCopy erzeugen
    PEM_DIR=$EWORK/pem
    [ -f "$PEM_DIR/cert.pem" ] && return 0
    mkdir -p "$PEM_DIR" || return 1
    run_script pem-from-pfx.sh "$REF" "$PEM_DIR" 2>&1 | log_output
    if [ "${PIPESTATUS[0]}" -ne 0 ]; then log ERROR "PEM-Erzeugung aus $REF fehlgeschlagen"; return 1; fi
}

write_files() {
    local p
    local -a list
    # PFX an die pfxcombined-Orte und an die pfx-Orte (COMBINED[0] ist pfxWorkingCopy selbst)
    for p in "${COMBINED[@]:1}"; do atomic_put "$REF" "$p" || return 1; done
    mapfile -t list < <(elist filelocations.pfx)
    for p in "${list[@]}"; do atomic_put "$REF" "$p" || return 1; done

    mapfile -t list < <(elist filelocations.privatekey)
    for p in "${list[@]}"; do
        ensure_pem || return 1
        key_spec "$p"
        atomic_put "$PEM_DIR/key-$KEY_FMT.pem" "$KEY_PATH" || return 1
    done
    mapfile -t list < <(elist filelocations.certificate)
    for p in "${list[@]}"; do ensure_pem && atomic_put "$PEM_DIR/cert.pem" "$p" || return 1; done
    mapfile -t list < <(elist filelocations.intermediates)
    for p in "${list[@]}"; do ensure_pem && atomic_put "$PEM_DIR/chain.pem" "$p" || return 1; done
    mapfile -t list < <(elist filelocations.fullchain)
    for p in "${list[@]}"; do ensure_pem && atomic_put "$PEM_DIR/fullchain.pem" "$p" || return 1; done
    mapfile -t list < <(elist filelocations.combined)
    for p in "${list[@]}"; do
        ensure_pem || return 1
        key_spec "$p"
        cat "$PEM_DIR/key-$KEY_FMT.pem" "$PEM_DIR/cert.pem" "$PEM_DIR/chain.pem" >"$PEM_DIR/combined-$KEY_FMT.pem" || return 1
        atomic_put "$PEM_DIR/combined-$KEY_FMT.pem" "$KEY_PATH" || return 1
    done

    write_jks
}

write_jks() {
    local alias kp p src=$EWORK/jks-src.p12 out=$EWORK/out.jks
    local -a locs chainopt=()
    mapfile -t locs < <(elist filelocations.jks.locations)
    [ ${#locs[@]} -gt 0 ] || return 0
    ensure_pem || return 1

    alias=$(ecfg filelocations.jks.alias)
    VITACME_JKSSTORE=$(ecfg filelocations.jks.storePassword)
    kp=$(ecfg filelocations.jks.keyPassword)
    VITACME_JKSKEY=${kp:-$VITACME_JKSSTORE}
    export VITACME_JKSSTORE VITACME_JKSKEY

    # PKCS12 mit festem Alias (Java-kompatible Verschlüsselung), dann nach JKS
    if [ -s "$PEM_DIR/chain.pem" ]; then chainopt=(-certfile "$PEM_DIR/chain.pem"); fi
    "$OPENSSL" pkcs12 -export -name "$alias" -inkey "$PEM_DIR/key-pkcs8.pem" -in "$PEM_DIR/cert.pem" "${chainopt[@]}" \
        -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 -passout env:VITACME_JKSSTORE -out "$src" 2>&1 | log_output
    if [ "${PIPESTATUS[0]}" -ne 0 ]; then log ERROR "PKCS12 für JKS nicht erzeugbar"; return 1; fi
    rm -f -- "$out"
    "$KEYTOOL" -importkeystore -noprompt \
        -srckeystore "$src" -srcstoretype PKCS12 -srcstorepass:env VITACME_JKSSTORE -srckeypass:env VITACME_JKSSTORE -srcalias "$alias" \
        -destkeystore "$out" -deststoretype JKS -deststorepass:env VITACME_JKSSTORE -destkeypass:env VITACME_JKSKEY -destalias "$alias" \
        2>&1 | log_output
    if [ "${PIPESTATUS[0]}" -ne 0 ]; then log ERROR "keytool -importkeystore fehlgeschlagen"; return 1; fi
    for p in "${locs[@]}"; do atomic_put "$out" "$p" || return 1; done
}

set_links() {
    local n i src tgt
    n=$(elen linklocations)
    for ((i = 0; i < n; i++)); do
        src=$(eitem linklocations "$i" source)
        tgt=$(eitem linklocations "$i" target)
        if [ -z "$src" ] || [ -z "$tgt" ]; then log ERROR "linklocations[$i]: source und target sind Pflicht"; return 1; fi
        if [ ! -e "$src" ]; then log ERROR "Linkquelle fehlt: $src"; return 1; fi
        if [ ! -d "$(dirname -- "$tgt")" ]; then log ERROR "Zielverzeichnis fehlt: $(dirname -- "$tgt")"; return 1; fi
        if [ -d "$tgt" ] && [ ! -L "$tgt" ]; then log ERROR "Linkziel ist ein Verzeichnis: $tgt"; return 1; fi
        ln -sfn -- "$src" "$tgt" || { log ERROR "Link nicht anlegbar: $tgt"; return 1; }
        log INFO "Link $tgt -> $src"
    done
}

expand_placeholders() {   # expand_placeholders <wort> <alter-thumbprint>
    local w=$1
    w=${w//"{CertThumbprint}"/"$LOCAL_THUMB"}
    w=${w//"{OldCertThumbprint}"/"$2"}
    w=${w//"{pfxWorkingCopy}"/"$REF"}
    w=${w//"{pfxPassword}"/"$VITACME_PFXPASS"}
    w=${w//"{CertCommonName}"/"$LOCAL_CN"}
    w=${w//"{RenewalId}"/"$ENTRY"}
    w=${w//"{Knoten}"/"$ENTRY"}
    w=${w//"{Role}"/"$EFF_ROLE"}
    printf '%s' "$w"
}

run_list() {   # run_list <listenpfad> <bezeichnung> <alter-thumbprint> [weiter]: Skriptliste ({ script, args }) ausführen
    # Standard: Abbruch beim ersten Fehler. Mit "weiter" laufen alle Skripte, Rückgabe 1, wenn eins fehlschlug.
    local path=$1 label=$2 old=$3 cont=${4:-} n i script tmpl w out rc failed=0
    local -a words argv
    n=$(elen "$path")
    for ((i = 0; i < n; i++)); do
        script=$(eitem "$path" "$i" script)
        tmpl=$(eitem "$path" "$i" args)
        # Wörter aus der Vorlage (Anführungszeichen wie in der Shell), Platzhalter erst danach ersetzen
        printf '%s' "$tmpl" | xargs -r -n1 printf '%s\0' >"$EWORK/args" 2>/dev/null
        if [ "${PIPESTATUS[1]}" -ne 0 ]; then
            log ERROR "$label $((i + 1)): args nicht zerlegbar: $tmpl"
            if [ -n "$cont" ]; then failed=1; continue; fi
            return 1
        fi
        mapfile -d '' -t words <"$EWORK/args"
        argv=()
        for w in "${words[@]}"; do argv+=("$(expand_placeholders "$w" "$old")"); done

        log INFO "$label $((i + 1))/$n: $script $tmpl"
        out=$(run_script "$script" "${argv[@]}" 2>&1)
        rc=$?
        if [ -n "$out" ]; then printf '%s\n' "$out" | log_output; fi
        if [ "$rc" -ne 0 ]; then
            if [ -n "$cont" ]; then log ERROR "$label-Skript $script mit Exitcode $rc beendet"; failed=1; continue; fi
            log ERROR "$label-Skript $script mit Exitcode $rc beendet, Abbruch"
            return 1
        fi
    done
    return "$failed"
}

run_processing() {   # run_processing <alter-thumbprint>
    run_list client.processing Processing "$1"
}

write_meta() {
    local p
    local -a extra
    jq -n --arg t "$LOCAL_THUMB" --arg nb "$LOCAL_NB_ISO" --arg na "$LOCAL_NA_ISO" \
        '{thumbprint: $t, notBefore: $nb, notAfter: $na}' >"$EWORK/meta.json" || return 1
    mapfile -t extra < <(elist filelocations.metafile)
    for p in "${extra[@]}"; do atomic_put "$EWORK/meta.json" "$p" || return 1; done
    # zuletzt neben pfxWorkingCopy und die pfxcombined-PFX: erst damit sehen Slaves das neue Zertifikat
    for p in "${COMBINED[@]}"; do atomic_put "$EWORK/meta.json" "$(meta_path "$p")" || return 1; done
}

previous_thumb() {   # ohne lokale Metadatei (erster Lauf): Zertifikat in der ersten vorhandenen Zieldatei, vor dem Überschreiben
    local k p t
    for k in certificate fullchain combined; do
        while IFS= read -r p; do
            key_spec "$p"; p=$KEY_PATH
            [ -f "$p" ] || continue
            t=$(cert_thumb "$p")
            [ -n "$t" ] || continue
            [ "$t" = "$LOCAL_THUMB" ] && return 0   # Zieldateien sind schon neu
            log INFO "Keine lokale Metadatei, bisheriges Zertifikat aus $p: $t"
            printf '%s\n' "$t"
            return 0
        done < <(elist "filelocations.$k")
    done
}

provision() {   # Bereitstellung prüfen, bei Abweichung installieren
    local p need=0 old
    if [ -z "$LOCAL_THUMB" ]; then log ERROR "Kein gültiges Zertifikat vorhanden"; return 1; fi
    for p in "${COMBINED[@]}"; do
        if [ ! -f "$p" ] || [ "$(meta_thumb "$(meta_path "$p")")" != "$LOCAL_THUMB" ]; then need=1; fi
    done
    if [ "$need" = 0 ]; then log INFO "Bereitstellung aktuell ($LOCAL_THUMB)"; return 0; fi

    old=$(meta_thumb "$(meta_path "$REF")")
    [ -n "$old" ] || old=$(previous_thumb)
    if [ "$old" = "$LOCAL_THUMB" ]; then old=""; fi
    log INFO "Installation von $LOCAL_THUMB (bisher: ${old:-keins})"
    write_files || return 1
    set_links || return 1
    run_processing "$old" || return 1
    write_meta || return 1
    log INFO "Installation abgeschlossen ($LOCAL_THUMB)"
    if [ "$(ecfg client.reboot)" = true ]; then
        # Einträge laufen in einer Subshell: Vormerkung über eine Datei im Arbeitsverzeichnis des Laufs
        printf '%s\n' "$ENTRY" >>"$WORK/reboot"
        log INFO "Neustart am Ende des Laufs vorgemerkt (client.reboot)"
    fi
}

process_entry() {
    local failed=0 ip crc
    EWORK=$WORK/$(printf '%s' "$ENTRY" | tr -c 'A-Za-z0-9._-' '_')
    mkdir -p "$EWORK" || return 1
    validate_entry || return 1

    EFF_ROLE=$(ecfg role)
    if [ "$EFF_ROLE" = cluster ]; then
        # Nur Exitcode 1 ergibt Master; jeder Fehler ergibt Slave, damit nie zwei Master entstehen
        ip=$(ecfg cluster.ip)
        EFF_ROLE=slave
        if [ ! -f "$(script_path "$CLUSTER_SCRIPT")" ]; then
            log ERROR "IP-Weiche: Skript nicht gefunden: $(script_path "$CLUSTER_SCRIPT") -> weiter als Slave"
            failed=1
        else
            run_script "$CLUSTER_SCRIPT" "$ip" >/dev/null 2>&1
            crc=$?
            case "$crc" in
                1) EFF_ROLE=master; log INFO "IP-Weiche: $ip -> Exitcode 1 -> master" ;;
                0) log INFO "IP-Weiche: $ip -> Exitcode 0 -> slave" ;;
                *) log WARN "IP-Weiche: $ip -> Exitcode $crc -> slave" ;;
            esac
        fi
    fi

    VITACME_PFXPASS=$(ecfg pfxPassword)
    export VITACME_PFXPASS
    # REF = pfxWorkingCopy; COMBINED = pfxWorkingCopy und die zusätzlichen pfxcombined-Orte (jeweils PFX + Metadatei)
    REF=$(ecfg pfxWorkingCopy)
    mapfile -t COMBINED < <(elist filelocations.pfxcombined)
    COMBINED=("$REF" "${COMBINED[@]}")
    LOCAL_THUMB="" LOCAL_CN="" LOCAL_NB_ISO="" LOCAL_NA_ISO="" LOCAL_NA_EPOCH=0
    if [ -f "$REF" ]; then
        if pfx_info "$REF"; then set_local; else log WARN "pfxWorkingCopy nicht lesbar (Kennwort?): $REF"; fi
    fi

    # Ein abgebrochener Lauf hat eine mit preRequest geöffnete Freigabe evtl. nicht geschlossen; auch wenn der
    # Knoten inzwischen Slave ist (Cluster), denn die Freigabe wurde auf diesem Knoten geöffnet
    HOOK_FAILED=0
    if [ -f "$(hook_marker)" ]; then
        log WARN "postRequest aus einem abgebrochenen Lauf steht aus, wird nachgeholt"
        post_request || failed=1
    fi

    if [ "$EFF_ROLE" = master ]; then master_step || failed=1; else slave_step || failed=1; fi
    [ "$HOOK_FAILED" = 0 ] || failed=1
    provision || failed=1
    return "$failed"
}

# ------------------------------------------------------------------ Hauptprogramm

while [ $# -gt 0 ]; do
    case "$1" in
        --config) CONFIG_FILE=${2:?--config braucht einen Dateinamen}; shift 2 ;;
        --force)  FORCE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "Unbekannte Option: $1" >&2; usage >&2; exit 2 ;;
        *)  ONLY=$1; shift ;;
    esac
done

command -v jq >/dev/null || { echo "jq nicht gefunden" >&2; exit 2; }
command -v flock >/dev/null || { echo "flock nicht gefunden" >&2; exit 2; }
[ -r "$CONFIG_FILE" ] || { echo "Konfiguration nicht lesbar: $CONFIG_FILE" >&2; exit 2; }
jq empty "$CONFIG_FILE" 2>/dev/null || { echo "Konfiguration ist kein gültiges JSON: $CONFIG_FILE" >&2; exit 2; }

LOG_FILE=$(ccfg logFile)
TEMP_DIR=$(ccfg tempDir)
if [ -z "$LOG_FILE" ] || [ -z "$TEMP_DIR" ]; then
    LOG_FILE=""
    die "_common: logFile und tempDir sind Pflicht"
fi
mkdir -p -- "$(dirname -- "$LOG_FILE")" "$TEMP_DIR" || { LOG_FILE=""; die "Log- oder Temp-Verzeichnis nicht anlegbar"; }

OPENSSL=$(ccfg openssl); OPENSSL=${OPENSSL:-openssl}
CERTBOT=$(ccfg certbot); CERTBOT=${CERTBOT:-certbot}
KEYTOOL=$(ccfg keytool); KEYTOOL=${KEYTOOL:-keytool}
export VITACME_OPENSSL=$OPENSSL
command -v "$OPENSSL" >/dev/null || die "openssl nicht gefunden: $OPENSSL"

exec 9>"$TEMP_DIR/vit-acme.lock"
flock -n 9 || die "Es läuft bereits eine Instanz (Sperre $TEMP_DIR/vit-acme.lock)"

WORK=$(mktemp -d "$TEMP_DIR/run.XXXXXX") || die "Arbeitsverzeichnis nicht anlegbar"
trap 'rm -rf -- "$WORK"' EXIT

if [ "$FORCE" = 1 ]; then log INFO "Start (Konfiguration $CONFIG_FILE, --force)"; else log INFO "Start (Konfiguration $CONFIG_FILE)"; fi

mapfile -t ENTRIES < <(jq -r 'keys_unsorted[] | select(startswith("_") | not)' "$CONFIG_FILE")
if [ -n "$ONLY" ]; then
    jq -e --arg k "$ONLY" 'has($k)' "$CONFIG_FILE" >/dev/null || die "Eintrag nicht in der Konfiguration: $ONLY"
    ENTRIES=("$ONLY")
fi

rc=0
for ENTRY in "${ENTRIES[@]}"; do
    ( process_entry ) || rc=1
done
ENTRY="-"
if [ -s "$WORK/reboot" ]; then
    # einmal je Lauf, nach allen Einträgen; die Metadateien sind dann geschrieben
    mapfile -t REBOOT_BY <"$WORK/reboot"
    names=$(IFS=,; printf '%s' "${REBOOT_BY[*]}"); names=${names//,/, }
    log INFO "Neustart in 1 Minute (client.reboot: $names)"
    shutdown -r +1 "vit-acme: Neustart nach Zertifikatswechsel ($names)" 2>&1 | log_output
    if [ "${PIPESTATUS[0]}" -ne 0 ]; then log ERROR "Neustart nicht eingeplant (shutdown)"; rc=1; fi
fi
log INFO "Ende (Exitcode $rc)"
exit "$rc"
