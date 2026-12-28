# vit-acme – Systembeschreibung

Stand: 28.12.2026

## 1. Ziel und Abgrenzung

vit-acme beantragt Serverzertifikate bei Let's Encrypt (LE) und verteilt sie in Umgebungen mit Reverse Proxy und Clustern mit gemeinsam genutzter IP.

- Validierung ausschließlich per **HTTP-01** (unabhängig von DNS-Providern, keine Wildcards).
- **certbot** (Linux) und **win-acme** (Windows) werden **nur für die Beantragung** verwendet. Installation, Verteilung und Erneuerungssteuerung übernimmt vit-acme.
- Port 80 muss nur während der Beantragung offen sein. Der Master kann ihn über Skripte in der Firewall öffnen und danach wieder schließen (Abschnitt 6).
- Aufruf **immer über eigene Aufgaben** (cron/systemd-Timer bzw. Aufgabenplanung). Die automatisch eingerichteten Aufgaben von certbot und win-acme werden nicht verwendet.
- Für Windows-Dienste werden die **Skripte von win-acme** verwendet, wo vorhanden.
- Nur Serverzertifikate, nur On-Premises (kein Exchange-Hybrid).
- **Keine Sperrprüfung (CRL/OCSP).** Die Server haben im Normalfall keinen Internetzugang, und LE liegt hinter wechselnden IP-Adressen. Eine Sperrprüfung auf dem Master (über Proxy) kann später ergänzt werden.

Nicht Bestandteil (bewusst):

| Thema | Regelung |
|---|---|
| Zeitplanung | Admins legen Aufgaben manuell an (Ausführungszeitpunkt steuert auch Staffelung von Neustarts) |
| Verteilung von Konfiguration und Skripten | manuell |
| Dateirechte | Windows: neue Dateien erben die Rechte des Zielverzeichnisses. Linux: neue Dateien sind `0600 root:root`. Vorhandene Dateien behalten ihre Rechte; für Abweichungen die Datei vorher leer mit den passenden Rechten anlegen oder ein Processing-Skript verwenden |
| Schutz der Kennwörter | systemseitig (dedizierte Server, Dateirechte) |
| Änderung von `requestSAN` | keine automatische Erkennung; manueller Aufruf (Abschnitt 5) oder nächste reguläre Erneuerung |
| Monitoring | spätere Version |
| Backup/Rollback alter Zertifikate | spätere Version |
| Testmodus, Rückbau | nicht vorgesehen (Test auf Testsystemen; LE-Staging über `production: false`) |

## 2. Begriffe

| Begriff | Bedeutung |
|---|---|
| Host | Server, auf dem vit-acme läuft. |
| Konfigurationsdatei | `config.json` im Konfigurationsverzeichnis, eine pro Host. Wird von vit-acme nur gelesen. |
| Zertifikatseintrag („Knoten“) | Ein Zertifikat (VHost/Host) in der Konfiguration. Ein Host kann mehrere Einträge haben, jeder mit eigener Rolle. |
| Master | Beantragt das Zertifikat und stellt es intern per HTTP bereit. |
| Slave | Holt das Zertifikat vom Master. |
| Cluster | Aktiv-Passiv-Cluster. Die Rolle (Master/Slave) wird bei jedem Lauf über die Cluster-IP bestimmt. |
| Metadatei | `<name>.meta.json`, liegt neben der PFX `<name>.pfx` und beschreibt das bereitgestellte Zertifikat. |
| pfxWorkingCopy | Arbeitskopie der PFX (Pfad auf Ebene des Zertifikatseintrags), Metadatei daneben. Aus ihr entstehen alle anderen Formate, ihr `notAfter` steuert die Erneuerung. |
| pfxcombined | Eintrag in `filelocations`: zusätzliche Kopien von PFX und Metadatei, optional. |
| Hauptskript | Einsprungsdatei je OS: `vit-acme.sh` (Linux), `vit-acme.ps1` (Windows). |

## 3. Topologien und Rollen

| Szenario | Master | Slaves |
|---|---|---|
| Einzelserver | Server selbst (`role: master`) | – |
| Reverse Proxy | Reverse Proxy (`role: master`) oder Aktiv-Passiv-Cluster aus Reverse Proxies (`role: cluster`) | Backends (`role: slave`) |
| Aktiv-Passiv-Cluster | aktiver Knoten (`role: cluster`, IP-Weiche) | passive Knoten (`role: cluster`, IP-Weiche) |
| Aktiv-Aktiv-Cluster | Loadbalancer (`role: master`) oder Aktiv-Passiv-Cluster (`role: cluster`) | alle Knoten des Aktiv-Aktiv-Clusters (`role: slave`); sie wissen nichts voneinander |

Voraussetzungen für HTTP-01:

- Port 80 aller Namen aus `requestSAN` muss beim Master ankommen.
- Auf einem Reverse Proxy wird `/.well-known/acme-challenge/` lokal beantwortet und **nicht** an Backends weitergeleitet. Eine Umleitung HTTP→HTTPS muss diesen Pfad ausnehmen oder auf denselben Host zeigen.

### IP-Weiche (`role: cluster`)

Das Hauptskript ruft immer dasselbe Skript aus `scripts` mit `cluster.ip` als Parameter auf: `has-ip.sh` (Linux) bzw. `Test-ClusterIP.ps1` (Windows). Es prüft, ob die IP auf dem Knoten konfiguriert ist. Das passt für keepalived, Pacemaker und Windows Failover Cluster, weil dort die Cluster-IP am Netzwerkadapter des aktiven Knotens liegt. In der Konfiguration steht dazu nur `cluster.ip`.

- Exitcode **1** = Knoten hat die Cluster-IP → **Master**.
- Exitcode **0** = Knoten hat sie nicht → **Slave**.
- Geprüft wird auf `== 1`. Jeder andere Wert, auch ein Skriptfehler, ergibt Slave. So kann ein Fehler nie zu zwei Mastern führen.
- Andere Exitcodes als 0 und 1 stehen als Warnung im Log. Fehlt das Skript, protokolliert vit-acme einen Fehler, arbeitet als Slave weiter und beendet den Lauf mit Exitcode 1. Bricht unter Windows ein `.ps1`-Skript mit einer Exception ab, gilt Exitcode 2.
- Wird das Skript für eine Umgebung angepasst, darf es im Fehlerfall nicht mit 1 enden. Unter bash ist 1 der übliche Fehlercode, z. B. bei `set -e`.

`cluster` bestimmt nur die Rolle. Abgerufen wird über `slave.masteruri` (zeigt typischerweise auf die Cluster-IP oder den Clusternamen). Clusterknoten haben immer `master`- und `slave`-Teil.

- Alle Knoten eines Clusters haben dieselbe `config.json` und dieselbe Einrichtung wie ein Master (ACME-Client, Webserver für Challenge und Bereitstellung, Aufgabe). Jeder Knoten legt beim ersten Antrag sein eigenes ACME-Konto an.
- Auch der passive Knoten installiert das Zertifikat (Processing). Nach einem Schwenk ist es auf dem neuen aktiven Knoten schon eingerichtet. Er beantragt erst, wenn die Erneuerung fällig ist.

## 4. Verzeichnisse und Dateien

| Zweck | Linux (Vorschlag) | Windows (Vorschlag) | Konfiguriert über |
|---|---|---|---|
| Konfiguration | `/etc/vit-acme/config.json` | `config\config.json` | Linux fest, Windows neben `vit-acme.ps1`; abweichend mit `--config` bzw. `-Config` |
| Skripte | `/opt/vit-acme/scripts/` | `scripts\` | fest: `scripts` neben dem Hauptskript |
| ACME-Client | certbot aus dem Paket (`_common.certbot`) | `wacs\` (win-acme mit `settings.json`, Skripte in `wacs\Scripts\`) | Windows fest: `wacs` neben dem Hauptskript |
| PFX + Metadatei je Zertifikat, Slave | `/var/lib/vit-acme/<knoten>.pfx` | `C:\vit-acme\data\<knoten>.pfx` | `pfxWorkingCopy` |
| PFX + Metadatei je Zertifikat, Master und Cluster | `/var/www/vit-acme/<knoten>.pfx` | `C:\inetpub\vit-acme\<knoten>.pfx` | `pfxWorkingCopy` |
| Temporär | `/var/tmp/vit-acme/` | `temp\` | `_common.tempDir` |
| Logdatei | `/var/log/vit-acme/vit-acme.log` | `log\vit-acme.log` | `_common.logFile` |

Unter Windows gelten relative Pfade in `_common` (`tempDir`, `logFile`) ab dem Verzeichnis von `vit-acme.ps1`. Die Windows-Spalte zeigt deshalb relative Pfade. Pfade in `pfxWorkingCopy`, `filelocations` und `linklocations` sind immer absolut.

win-acme liegt getrennt von den eigenen Skripten in `wacs\`. Für ein Update wird der Ordner durch die neue win-acme-Version ersetzt; nur die eigene `wacs\settings.json` (u. a. `Proxy.Url`) und der Lizenztext `wacs\LICENSE` bleiben erhalten. Vorerst nicht auf 2.4 oder neuer aktualisieren, dort fehlen die Skripte in `wacs\Scripts\` (siehe Prioritaetenliste.md).

### PFX und Metadatei (`pfxWorkingCopy`)

- `pfxWorkingCopy` (Pflicht) ist der Pfad der PFX-Arbeitskopie. Daneben legt vit-acme die Metadatei ab: gleicher Name, Endung `.meta.json` statt `.pfx` (`san0.sld.tld.pfx` → `san0.sld.tld.meta.json`).
- Aus der Arbeitskopie entstehen alle anderen Formate, ihr `notAfter` steuert die Erneuerung.
- `filelocations` enthält nur zusätzliche Kopien und kann fehlen oder leer sein. `filelocations.pfxcombined` legt weitere Kopien von PFX und Metadatei ab, `filelocations.pfx` nur PFX-Kopien ohne Metadatei, `filelocations.metafile` nur Kopien der Metadatei.
- Beim Master liegt die Arbeitskopie oder eine `pfxcombined`-Kopie in einem Verzeichnis, das der lokale Webserver intern per HTTP bereitstellt. Zugriffsbeschränkung und Authentifizierung leistet die Webserver-Konfiguration.
- Ein Webserver auf dem Master wird vorausgesetzt (bei RRAS/SSTP ist IIS immer vorhanden).

### Metadatei `<name>.meta.json`

```json
{
  "thumbprint": "3A1F0C9B5E7D2A4C6B8E0F1D3C5A7B9E2D4F6A8C",
  "notBefore": "2026-10-25T07:12:44Z",
  "notAfter": "2027-01-23T07:12:43Z"
}
```

- `thumbprint`: SHA-1, Großbuchstaben, ohne Trennzeichen.
- Zeitangaben: ISO 8601, UTC.
- Die Metadatei beschreibt das zuletzt **erfolgreich installierte** Zertifikat. Bis zum Abschluss eines Austauschs enthält sie den Thumbprint des alten Zertifikats. Daraus stammt `{OldCertThumbprint}`, und daran erkennt der nächste Lauf eine abgebrochene Installation. Beim ersten Lauf gibt es noch keine Metadatei; dann sucht vit-acme das bisher genutzte Zertifikat im System (Abschnitt 8, Platzhalter). Vorbereitung von Hand ist nicht nötig.
- Schreiben immer **atomar** (temporäre Datei im selben Verzeichnis, dann umbenennen) und **als letzter Schritt** einer Installation.

### Verteilte PFX

- **Linux-Master:** aus dem PEM-Satz von certbot, Windows-kompatibel (auch Server 2016) nach [Erstellen PKCS12/PFX für Windows aus PEM-Dateien](https://voelker-it.com/de/administration/pki-zertifikate/erstellen-pkcs12-pfx-fuer-windows-aus-pem-dateien):

  ```
  openssl pkcs12 -export -inkey <keyfile> -in <cert> -chain -CAfile <cafile> -nomac -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -out <pfx-out>
  ```

  Beim späteren Lesen meldet OpenSSL 3 „Warning: MAC is absent!“. Das ist erwartet. Ein falsches Kennwort wird trotzdem erkannt (Entschlüsselungsfehler, Exitcode 1). Getestet mit OpenSSL 3.2.3.

  `-chain` braucht eine Kette bis zum Root. Die `chain.pem` von certbot enthält kein Root. Findet OpenSSL das Root nicht im Zertifikatsspeicher des Systems, erzeugt vit-acme die PFX stattdessen mit `-certfile <chain>` und schreibt eine Warnung ins Log.

- **Windows-Master:** die PFX, die win-acme ablegt (`--store pfxfile`). Den Import auf Server 2016 im Test prüfen, weil win-acme die verwendete PFX-Verschlüsselung nicht dokumentiert.

- Kennwort: `pfxPassword` des Zertifikatseintrags. Es muss auf Master und allen Slaves gleich sein (lokale Konfiguration, kein Abgleich).

- Slaves laden nur Metadatei und PFX. Alle anderen Formate erzeugen sie lokal, der private Schlüssel geht also nie unverschlüsselt über das Netz.

## 5. Ablauf

Das Hauptskript läuft täglich (Aufgabe/cron) und bearbeitet jeden Zertifikatseintrag unabhängig.

- Ein Fehler in einem Eintrag bricht nur diesen Eintrag ab.
- Exitcode des Hauptskripts ≠ 0, wenn mindestens ein Eintrag fehlgeschlagen ist.
- Parallele Läufe verhindert eine Sperrdatei in `tempDir`.

```
für jeden Zertifikatseintrag:
  1. Rolle bestimmen (master | slave | cluster → IP-Weiche)
     postRequest aus einem abgebrochenen Lauf vorgemerkt → nachholen (Abschnitt 6)
  2. Master: Erneuerung fällig?
               (keine Arbeitskopie, jetzt > notAfter − renewalDayOffset, oder --force)
               ja → preRequest-Skripte, beantragen, postRequest-Skripte (immer),
                    neue PFX sofort atomar nach pfxWorkingCopy und an alle pfxcombined-Orte
     Slave:  Metadatei vom Master laden (masteruri mit Endung .meta.json statt .pfx)
               Thumbprint ≠ Thumbprint der Arbeitskopie → PFX von masteruri laden,
               prüfen, atomar nach pfxWorkingCopy und an alle pfxcombined-Orte
  3. Bereitstellung prüfen:
       Thumbprint der Arbeitskopie = Thumbprint der Metadatei neben pfxWorkingCopy
       und an allen pfxcombined-Orten → Ende
  4. Installation:
       a) übrige filelocations erzeugen (aus der Arbeitskopie)
       b) linklocations setzen
       c) processing-Skripte nacheinander ausführen (Fehler → Abbruch)
       d) Metadatei atomar an die metafile-Orte, dann neben pfxWorkingCopy und jede pfxcombined-PFX
          ← erst jetzt sehen Slaves das neue Zertifikat
       e) client.reboot = true → Neustart vormerken
nach allen Einträgen:
  Neustart vorgemerkt → Neustart in 1 Minute einplanen (einmal je Lauf)
```

### Master

- Maßgeblich für die Erneuerung ist `notAfter` der Arbeitskopie (`pfxWorkingCopy`). Bei `renewalDayOffset: 5` beantragt der Master ab 5 Tagen vor Ablauf. Die tägliche Prüfung wiederholt den Antrag bis zum Erfolg.
- Die neue PFX wird direkt nach dem Antrag nach `pfxWorkingCopy` und an alle `pfxcombined`-Orte geschrieben. Scheitert danach die Installation, ist die PFX schon neu: Der nächste Lauf beantragt nicht erneut, sondern holt nur die Installation nach (Schritt 3). Das vermeidet LE-Rate-Limits (5 identische Zertifikate pro 7 Tage).
- Das ACME-Konto wird beim ersten Antrag automatisch angelegt (`master.email`, `master.production`).
- Nach einem Failover hat der neue Master das Zertifikat bereits (als bisheriger Slave). Er beantragt erst im Erneuerungsfenster.
- LE verkürzt die Laufzeiten (Standardprofil ab 10.02.2027: 64 Tage, ab 16.02.2028: 45 Tage). `renewalDayOffset` muss deutlich kleiner bleiben als die Laufzeit.

### Slave

- Der Slave vergleicht bei jedem Lauf nur den Thumbprint der Metadatei des Masters mit seiner Arbeitskopie. Ein Ablaufdatum wertet er nicht aus.
- Gleicher Thumbprint → keine Änderung beim Master, weiter mit Schritt 3.
- Abweichender Thumbprint → PFX laden, mit `pfxPassword` öffnen, Thumbprint gegen die Metadatei des Masters prüfen. Abweichung → Abbruch, nächster Lauf versucht es erneut.
- Master nicht erreichbar → Fehler ins Log, Schritt 3 läuft trotzdem (eine abgebrochene lokale Installation wird nachgeholt).
- Abruf vom Master immer **ohne Proxy** (direkt, intern).

### Manueller Aufruf (z. B. nach Änderung von `requestSAN`)

`vit-acme.sh --force [<knoten>]` bzw. `vit-acme.ps1 -Force [-Knoten <knoten>]`: Der Master beantragt sofort, unabhängig vom Erneuerungsfenster. Der Thumbprint ändert sich, die Slaves übernehmen das neue Zertifikat bei ihrem nächsten Lauf. Ohne manuellen Aufruf greift die Änderung bei der nächsten regulären Erneuerung.

### Neustart (`client.reboot`)

- Mit `"client": { "reboot": true }` startet vit-acme den Rechner neu, wenn der Eintrag in diesem Lauf ein neues Zertifikat installiert hat. Die Installation einschließlich aller `processing`-Skripte muss erfolgreich gewesen und die Metadatei geschrieben sein.
- Der Neustart wird einmal je Lauf eingeplant, und zwar am Ende nach allen Einträgen, mit 1 Minute Verzögerung:
  - Linux: `shutdown -r +1`
  - Windows: `shutdown.exe /r /t 60`
  
  Die übrigen Einträge werden also noch bearbeitet.
- Kein Neustart, wenn:
  - die Bereitstellung aktuell ist
  - die Installation fehlschlägt. Der nächste Lauf holt sie nach und startet dann neu.
- Gilt auch beim manuellen Aufruf (`--force` bzw. `-Force`).
- Der Neustart folgt direkt auf den Lauf. Der Zeitpunkt der Aufgabe bestimmt deshalb den Neustartzeitpunkt (Staffelung, Abschnitt 1).
- Windows: Ist bereits ein Neustart geplant (z. B. durch `reboot.ps1`), plant vit-acme keinen weiteren ein und schreibt eine Warnung ins Log.

### Prüfungen

Geprüft wird nur lokal: PFX lässt sich mit dem Kennwort öffnen, enthält den privaten Schlüssel, Thumbprint stimmt, Gültigkeitszeitraum. **Keine Sperrprüfung.** Wo eine Kette aufgebaut wird (z. B. .NET `X509Chain`), ist die Sperrprüfung abzuschalten (`RevocationMode = NoCheck`).

## 6. Beantragung

Der Master erreicht die LE-API über einen Proxy. Er wird systemseitig konfiguriert, nicht in vit-acme:

- certbot: Umgebungsvariable `HTTPS_PROXY` in der Aufgabe.
- win-acme: `wacs\settings.json`, `Proxy.Url`. Der Standard `[System]` verwendet die WinINet-Einstellungen des ausführenden Kontos. Für eine Aufgabe unter SYSTEM die URL deshalb explizit setzen.

### Linux: certbot

```
certbot certonly --non-interactive --agree-tos -m <master.email> \
  --webroot -w <master.challengeDir> \
  --cert-name <knoten> -d <san1> -d <san2> ... \
  --force-renewal [--staging] [--reuse-key] \
  [--key-type rsa --rsa-key-size <keySize> | --key-type ecdsa --elliptic-curve secp<keySize>r1]
```

- `--force-renewal`, weil vit-acme über das Erneuerungsfenster entscheidet, nicht certbot.
- Der certbot-Timer des Pakets (`certbot.timer` bzw. `snap.certbot.renew.timer`) wird deaktiviert.
- Ergebnis: `/etc/letsencrypt/live/<knoten>/{privkey,cert,chain}.pem` → PFX nach Abschnitt 4.
- `challengeDir` ist Pflicht (Webroot des lokalen Webservers).

### Windows: win-acme

```
wacs.exe --source manual --host <san1>,<san2>,... --id <knoten> --friendlyname <knoten>
  --validation selfhosting | --validation filesystem --webroot <master.challengeDir>
  --store pfxfile --pfxfilepath <tempDir>\<knoten> --pfxpassword <pfxPassword>
  --installation none
  --accepttos --emailaddress <master.email>
  --notaskscheduler --closeonfinish
  --baseuri https://acme-v02.api.letsencrypt.org/ | https://acme-staging-v02.api.letsencrypt.org/
  [--reuse-privatekey] [--csr ec]
```

- `--notaskscheduler`: keine eigene Aufgabe von win-acme.
- vit-acme kopiert die abgelegte PFX nach `pfxWorkingCopy` und an alle `pfxcombined`-Orte.
- `challengeDir` leer → `selfhosting` (http.sys, funktioniert neben IIS). Gesetzt → `filesystem` mit Webroot.
- RSA-Schlüssellänge ist bei win-acme global in `settings.json` (`Csr.Rsa.KeyBits`, Standard 3072), nicht pro Aufruf.
- Aufrufparameter bei der Implementierung gegen win-acme 2.2.9.x verifizieren (Verhalten bei bestehender Renewal-ID, Cache).

### Freigabe nur während der Beantragung (`master.preRequest`, `master.postRequest`)

Port 80 muss nur während der Validierung erreichbar sein. Dafür führt der Master direkt vor der Beantragung die Skripte aus `master.preRequest` aus und danach die aus `master.postRequest`, z. B. um eine Firewallregel ein- und wieder auszuschalten. Format, Skriptsuche und Platzhalter wie bei `client.processing` (Abschnitt 8).

- Die Skripte laufen nur, wenn tatsächlich beantragt wird (Erneuerung fällig oder `--force`), nicht bei jedem Lauf. Auf einem Clusterknoten nur, wenn er in diesem Lauf Master ist.
- `master.preRequestWait`: Wartezeit in Sekunden nach `preRequest`, z. B. weil eine Perimeter-Firewall die Regel erst nach einigen Sekunden anwendet. Eine zu früh gestartete Validierung schlägt fehl und zählt gegen das LE-Limit (5 fehlgeschlagene Validierungen je Stunde, Konto und Hostname).
- `preRequest` scheitert (Exitcode ≠ 0) → keine Beantragung, Eintrag fehlgeschlagen. Die übrigen `preRequest`-Skripte laufen nicht mehr.
- `postRequest` läuft immer, sobald `preRequest` begonnen hat: auch nach einem Fehler in `preRequest` oder bei der Beantragung, unter Linux auch nach TERM, INT oder HUP. Alle `postRequest`-Skripte laufen, auch wenn eines davon scheitert.
- `postRequest` scheitert → ERROR im Log, Eintrag fehlgeschlagen (Exitcode 1). Ein neues Zertifikat wird trotzdem verteilt und installiert.
- **Vormerkung:** Vor `preRequest` legt vit-acme `postRequest-<knoten>.pending` in `tempDir` an und löscht sie erst nach erfolgreichem `postRequest`. Bricht ein Lauf hart ab (Prozess beendet, Stromausfall) oder scheitert `postRequest`, holt der nächste Lauf `postRequest` als Erstes nach, unabhängig von der Rolle. Bis dahin bleibt die Freigabe offen.
- Platzhalter: Vor der Beantragung beziehen sich `{CertThumbprint}` und `{CertCommonName}` auf das bisherige Zertifikat (beim ersten Antrag leer), `{OldCertThumbprint}` ist leer.
- Die Skripte müssen wiederholbar sein: Ausschalten ohne aktive Freigabe ist kein Fehler.
- Ist nur `preRequest` gesetzt, warnt vit-acme bei jeder Beantragung.

```json
"master": {
  "...": "...",
  "preRequest":  [ { "script": "fw-iptables.sh", "args": "enable" } ],
  "postRequest": [ { "script": "fw-iptables.sh", "args": "disable" } ]
}
```

Vollständige Vorlagen dazu: `apache-master-firewall` (iptables) und `iis-master-firewall` (Windows-Firewall), Beschreibung in der README.

Mitgelieferte Firewall-Skripte (in `scripts`):

| Firewall | Skript | `args` pre / post | Funktionsweise, Optionen |
|---|---|---|---|
| Windows-Firewall | `fw-windows.ps1` | `Enable` / `Disable` | Regel `vit-acme-http-01` (eingehend TCP 80, alle Profile), beim ersten Aufruf angelegt, danach nur ein- und ausgeschaltet. `-Port`, `-Name`, `-FirewallProfile` |
| iptables/ip6tables, auch unter ufw und mit iptables-nft | `fw-iptables.sh` | `enable` / `disable` | Kette `VIT-ACME` mit ACCEPT für den Port, Sprung an Position 1 von `INPUT`; IPv4 und IPv6. `-p <port>`, `-c <kette>` (z. B. `FORWARD` bei DNAT), `-i <interface>`, `-4`/`-6` |
| nftables | `fw-nftables.sh` | `enable` / `disable` | Regel `tcp dport 80 accept comment "vit-acme"` am Anfang der vorhandenen Kette (Standard `inet filter input`). Eine eigene Tabelle reicht nicht: Ein drop in einer anderen Basiskette verwirft das Paket trotzdem. `-p`, `-t "<familie> <tabelle>"`, `-c` |
| firewalld | `fw-firewalld.sh` | `enable` / `disable` | Rich Rule mit Priorität −100, nur zur Laufzeit; greift vor reject/drop der Zone. Ab firewalld 0.7. `-p`, `-z <zone>` |

- **Windows:** Die Windows-Firewall kennt keine Reihenfolge, eine aktive Blockregel hat immer Vorrang. Geschlossen ist Port 80 deshalb über die Standardaktion „eingehend blockieren“, nicht über eine Blockregel. Die IIS-Regel „WWW-Dienste (Eingehender HTTP-Datenverkehr)“ (`IIS-WebServerRole-HTTP-In-TCP`) hält Port 80 dauerhaft offen und muss deaktiviert werden. `fw-windows.ps1` warnt bei aktiven Blockregeln für den Port, bei per Gruppenrichtlinie abgeschalteten lokalen Regeln und beim Ausschalten, wenn eine andere Regel den Port offen hält.
- **Linux:** Die Regeln der Skripte sind nicht persistent. Ein Neustart oder das Neuladen des Regelsatzes entfernt eine offen gebliebene Freigabe.
- **Perimeter-Firewall** (OPNsense, Sophos, FortiGate …): eigenes Skript, das die Regel über deren API schaltet. Zugangsdaten bleiben lokal auf dem Master; die API muss von ihm aus erreichbar sein. `preRequestWait` passend setzen.
- Während der Freigabe ist Port 80 für alle Absender offen. Auf Let's Encrypt eingrenzen lässt er sich nicht, die Adressen der Validierungsserver sind nicht veröffentlicht.

## 7. Dateioperationen

### filelocations

Alle Formate werden auf allen Knoten aus der Arbeitskopie (`pfxWorkingCopy`) erzeugt. Master und Slave nutzen damit denselben Weg, und eine abgebrochene Installation lässt sich jederzeit aus der PFX nachholen.

- `filelocations` ist optional und kann fehlen oder leer sein (`{}`), z. B. wenn ein Windows-Slave die Arbeitskopie nur importiert.
- Alle Einträge sind Listen von Zielpfaden. Eine leere Liste (`[]`, z. B. `"pfxcombined": []`) bedeutet: keine Kopie. `jks` darf ebenfalls leer sein (`{}` oder `[]`).
- Jede Datei wird atomar geschrieben.
- Das Zielverzeichnis muss existieren. Es wird nicht automatisch angelegt, damit ein Tippfehler im Pfad keine Verzeichnisse an falscher Stelle erzeugt. Fehlt es → Abbruch.

| Schlüssel | Inhalt | Typische Verwendung |
|---|---|---|
| `pfxcombined` | zusätzliche Kopie von PFX + Metadatei (siehe Abschnitt 4) | Bereitstellung für Slaves, wenn die Arbeitskopie nicht im Webserver-Verzeichnis liegt |
| `metafile` | zusätzliche Kopie der Metadatei | lokale Auswertung |
| `pfx` | Kopie der PFX ohne Metadatei | Windows-Dienste, Tomcat (PKCS12) |
| `privatekey` | privater Schlüssel, PEM, unverschlüsselt. Format per Präfix je Eintrag: `pkcs1:` oder `pkcs8:`, ohne Präfix `pkcs1` | Apache, nginx |
| `certificate` | Serverzertifikat, PEM | Apache |
| `intermediates` | alle Zwischenzertifikate in einer Datei, PEM | Apache (`SSLCertificateChainFile`) |
| `fullchain` | Zertifikat + Zwischenzertifikate, PEM | nginx, Apache ≥ 2.4.8 |
| `combined` | Schlüssel + Zertifikat + Zwischenzertifikate, PEM; Präfix wie bei `privatekey` | HAProxy |
| `jks` | Objekt mit `alias`, `storePassword`, `keyPassword`, `locations` (gilt für alle JKS des Eintrags) | Java-Anwendungen |

Präfix: `pkcs8:/etc/ssl/private/www.key`, `pkcs1:C:\Apache\conf\ssl\www.key`. Es wird nur erkannt, wenn der Pfad mit `pkcs1:` oder `pkcs8:` beginnt, Windows-Laufwerksbuchstaben bleiben eindeutig. OpenSSL: `openssl pkey -traditional` erzeugt PKCS#1 (`BEGIN RSA PRIVATE KEY`), `openssl pkey` PKCS#8 (`BEGIN PRIVATE KEY`). Bei EC-Schlüsseln ergibt `pkcs1:` das klassische SEC1-Format (`BEGIN EC PRIVATE KEY`).

Erzeugung:

- **PEM-Formate:** Hilfsskript „PEM aus PFX“ (OpenSSL), vom Hauptskript aufgerufen. Parameter sind hier abweichend Dateinamen.
- **JKS:** mit `keytool -importkeystore` aus der PFX. Das win-acme-Skript `ImportJKS.ps1` kennt keinen Alias (Parameter: `PfxFile`, `PfxPassword`, `KeyStoreFile`, `KeyStorePassword`, `KeyStoreKeyPassword`), daher eigene Umsetzung.

### linklocations

Liste von Objekten `{ "source": "...", "target": "..." }`.

- `source`: vorhandene Datei, aus `filelocations` oder extern (z. B. `/etc/letsencrypt/live/<knoten>/fullchain.pem`).
- Es werden nur **symbolische Links** angelegt. Hardlinks würden nach dem atomaren Ersetzen der Quelle auf den alten Inhalt zeigen.
- Ein vorhandenes `target` wird ersetzt.
- Windows: Symlinks erfordern Administratorrechte; die Aufgabe läuft als SYSTEM.

## 8. Processing-Skripte

`client.processing` ist eine Liste von Objekten `{ "script": "...", "args": "..." }`. Sie werden nach den Datei- und Linkoperationen nacheinander ausgeführt. Dasselbe Format haben `master.preRequest` und `master.postRequest` (Abschnitt 6).

- `script`: Dateiname. Gesucht wird in `scripts` neben dem Hauptskript, unter Windows danach in `wacs\Scripts\` (win-acme-Skripte). Ein eigenes Skript gleichen Namens hat Vorrang.
- `args`: Parameterzeichenkette mit Platzhaltern. Platzhalter für Konfigurationswerte heißen wie das Konfigurationsfeld (`{pfxWorkingCopy}`, `{pfxPassword}`), die übrigen wie bei win-acme. Die win-acme-Skripte laufen unverändert; aus der win-acme-Dokumentation übernommene `args` brauchen statt `{CacheFile}`/`{CachePassword}` die vit-acme-Namen.
  - Die Vorlage wird wie in der Shell in Wörter zerlegt (`'…'`, `"…"`), erst danach werden die Platzhalter ersetzt. Werte mit Leerzeichen oder Anführungszeichen bleiben so ein einziges Argument.
  - Unter Windows werden Wörter, die wie ein Parametername aussehen (`-PfxFile`), ungequotet übergeben, alle anderen als Zeichenkette.
- Exitcode ≠ 0 → Abbruch der Kette, die Metadatei wird nicht geschrieben, der nächste Lauf versucht es erneut. Skripte müssen deshalb **wiederholbar** (idempotent) sein.
- Viele win-acme-Skripte melden Fehler nur als Ausgabe, nicht per Exitcode. vit-acme wertet sie dann als erfolgreich; die Ausgabe steht im Log.
- Ausführung Windows: `.ps1` mit `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand`, `.bat`/`.cmd` mit `cmd.exe /c`. Linux: ausführbare Datei bzw. `bash`.

### Platzhalter

| Platzhalter | Ersetzt durch |
|---|---|
| `{CertThumbprint}` | Thumbprint des neuen Zertifikats |
| `{OldCertThumbprint}` | Thumbprint aus der lokalen Metadatei vor dem Austausch. Fehlt sie (erster Lauf), das bisher genutzte Zertifikat: Windows aus `LocalMachine\My`/`WebHosting` mit gleichem Common Name und privatem Schlüssel (bei mehreren das mit dem spätesten Ablauf), Linux aus der ersten vorhandenen Zieldatei (`certificate`, `fullchain`, `combined`). Sonst leer. |
| `{pfxWorkingCopy}` | `pfxWorkingCopy`: Pfad der PFX-Arbeitskopie |
| `{pfxPassword}` | `pfxPassword` |
| `{CertCommonName}` | Common Name des neuen Zertifikats |
| `{RenewalId}`, `{Knoten}` | Name des Zertifikatseintrags |
| `{Role}` | wirksame Rolle in diesem Lauf (`master` / `slave`) |

### Skriptkatalog

Die win-acme-Skripte suchen das Zertifikat per Thumbprint im Zertifikatsspeicher des Computers und kopieren es bei Bedarf nach `My`. Ein Import-Skript muss deshalb **vor** ihnen in der Liste stehen.

| Funktion | Skript | Herkunft | Parameter (`args`) |
|---|---|---|---|
| PFX nach `LocalMachine\My` importieren | `importPFX.ps1` | eigen | `'{pfxWorkingCopy}' '{pfxPassword}'` |
| PFX nach `LocalMachine\WebHosting` importieren | `importPFX-webhosting.ps1` | eigen | `'{pfxWorkingCopy}' '{pfxPassword}'` |
| IIS-HTTPS-Bindungen umstellen (Bindungen mit altem Zertifikat, mit Hostname aus dem Zertifikat oder der angegebenen Sites) | `setIIS.ps1` | eigen (win-acme hat dafür nur das integrierte IIS-Plugin) | `{CertThumbprint} {OldCertThumbprint} ['Site1,Site2']` |
| altes Zertifikat aus `My`/`WebHosting` entfernen, **als letztes Skript** | `removeOldCert.ps1` | eigen | `{OldCertThumbprint} {CertThumbprint}` |
| RRAS/SSTP | `ImportSSTP.ps1` | win-acme | `{CertThumbprint} [RecreateDefaultBindings=1]` |
| Exchange (On-Prem): Zertifikat den Diensten zuweisen, bisheriges internes Transportzertifikat beibehalten, Fehler per Exitcode melden | `Set-ExchangeCert.ps1` | eigen (statt `ImportExchange.v2.ps1` von win-acme, das Fehler nur ausgibt) | `{CertThumbprint} ['IIS,SMTP,IMAP,POP']` |
| RD Gateway | `ImportRDGateway.ps1` | win-acme | `{CertThumbprint}` |
| RDP-Listener | `ImportRDListener.ps1` | win-acme | `{CertThumbprint}` |
| weitere bei Bedarf | `ImportRDSFull.ps1`, `ImportSQL.ps1`, `ImportWinRM.v2.ps1`, `ImportWindowsAdminCenter.ps1`, `ImportADFS.ps1`, `ImportNTDS.ps1` | win-acme | siehe Skriptkopf |
| Apache prüfen und neu laden | `reload-apache.sh` | eigen | – (reload statt restart) |
| HAProxy prüfen und neu laden | `reload-haproxy.sh` | eigen | `[konfigurationsdatei]` |
| Tomcat neu starten (Dateien kommen über `filelocations`) | `restart-tomcat.sh` / `restart-tomcat.ps1` | eigen | `[unit]` / `[dienstname]` |
| Rechnerneustart mit eigener Verzögerung (damit vit-acme die Metadatei noch schreibt). Einfacher ist `client.reboot` (Abschnitt 5). | `reboot.sh` / `reboot.ps1` | eigen | `[minuten]` / `[sekunden]` |
| Firewall-Freigabe für HTTP-01, nur in `master.preRequest`/`master.postRequest` | `fw-windows.ps1`, `fw-iptables.sh`, `fw-nftables.sh`, `fw-firewalld.sh` | eigen | siehe Abschnitt 6 |

Hilfsskript (vom Hauptskript aufgerufen, nicht in `processing`): **PEM aus PFX**, Parameter: PFX-Datei, Kennwort, Zieldateien.

Die win-acme-Skripte werden nicht kopiert. vit-acme nimmt sie aus `wacs\Scripts\`, also immer in der Version der eingesetzten win-acme-Release.

## 9. Konfiguration `config.json`

Eine Datei pro Host. Oberste Ebene: `_common` und je Zertifikat ein Eintrag mit dem Namen des Zertifikats (VHost/Host). Listen sind JSON-Arrays. Backslashes in Windows-Pfaden werden in JSON verdoppelt.

Schlüssel der obersten Ebene, die mit `_` beginnen, sind keine Zertifikatseinträge. `_beschreibung` dient als Kommentar, weil JSON keine Kommentare kennt.

Vollständige Vorlagen heißen `config.json.example.<typ>`:

- **Linux** in `examples/`: `apache-master`, `apache-master-firewall`, `apache-slave`, `apache-cluster`
- **Windows** in `windows/config/`: `rras-master`, `rras-slave`, `exchange-master`, `exchange-slave`, `iis-master`, `iis-master-firewall`, `iis-slave`, `iis-cluster`

Die Vorlagen mit `-firewall` öffnen Port 80 nur während der Beantragung (Abschnitt 6).

`san0.sld.tld`, `san1.sld.tld`, `master.sld.tld`, `10.0.0.x` und `SECRET_TO_CHANGE` sind Platzhalter, auch in den Beispielen unten. Vor der Inbetriebnahme mit `production: false` testen.

### `_common`

| Schlüssel | Pflicht | Bedeutung |
|---|---|---|
| `tempDir` | ja | beschreibbares Verzeichnis für temporäre Dateien und Downloads |
| `logFile` | ja | Logdatei, alle Ausgaben |
| `certbot` | Linux-Master | Pfad certbot (Standard: `certbot` aus PATH) |
| `openssl` | Linux immer, Windows bei PEM-Formaten und JKS | Pfad openssl (Standard: `openssl` bzw. `openssl.exe` aus PATH) |
| `keytool` | bei JKS | Pfad keytool (Standard: aus PATH) |

Windows: `tempDir` und `logFile` dürfen relativ angegeben werden und gelten dann ab dem Verzeichnis von `vit-acme.ps1`.

Hilfs-, Processing- und Hook-Skripte und die IP-Weiche liegen immer in `scripts` neben dem Hauptskript, win-acme unter Windows immer in `wacs\` (`wacs\wacs.exe`). Beides wird deshalb nicht konfiguriert.

### Zertifikatseintrag

| Schlüssel | Pflicht | Bedeutung |
|---|---|---|
| `role` | ja | `master`, `slave`, `cluster` |
| `pfxPassword` | ja | Kennwort der PFX, auf Master und Slaves identisch |
| `pfxWorkingCopy` | ja | Pfad der PFX-Arbeitskopie (Endung `.pfx`), Metadatei daneben; siehe Abschnitt 4 |
| `filelocations` | nein | zusätzliche Kopien und Formate, siehe Abschnitt 7; kann fehlen oder leer sein (`{}`) |
| `linklocations` | nein | siehe Abschnitt 7 |
| `cluster.ip` | bei `cluster` | Cluster-IP für die IP-Weiche |
| `master.production` | Master/Cluster | `true` = LE-Produktion, `false` = LE-Staging |
| `master.email` | Master/Cluster | E-Mail-Adresse für das ACME-Konto |
| `master.challengeDir` | Linux-Master/Cluster | Webroot für HTTP-01; Windows optional (leer = selfhosting) |
| `master.requestSAN` | Master/Cluster | Namen im Zertifikat, erster Eintrag = Common Name |
| `master.renewalDayOffset` | Master/Cluster | Tage vor `notAfter`, ab denen erneuert wird |
| `master.keyType` | nein | `rsa` (Standard) oder `ec` |
| `master.keySize` | nein | RSA: 2048/3072/4096, EC: 256/384 (win-acme: global, siehe Abschnitt 6) |
| `master.reuseKey` | nein | Schlüssel bei Erneuerung wiederverwenden (z. B. bei DANE/TLSA), Standard `false` |
| `master.preRequest` | nein | Skripte direkt vor der Beantragung, z. B. Firewall-Freigabe einschalten (Abschnitt 6) |
| `master.postRequest` | nein | Skripte nach der Beantragung, laufen immer, sobald `preRequest` begonnen hat (Abschnitt 6) |
| `master.preRequestWait` | nein | Wartezeit in Sekunden zwischen `preRequest` und Beantragung, Standard 0 |
| `slave.masteruri` | Slave/Cluster | URL der PFX beim Master; die Metadatei wird unter derselben URL mit `.meta.json` statt `.pfx` abgerufen |
| `client.processing` | nein | siehe Abschnitt 8 |
| `client.reboot` | nein | `true` = Rechner nach einer neuen Installation neu starten (Abschnitt 5), Standard `false` |

### Beispiel 1: Windows-Einzelserver mit RRAS/SSTP und IIS (Master)

```json
{
  "_common": {
    "tempDir": "temp",
    "logFile": "log\\vit-acme.log"
  },
  "san0.sld.tld": {
    "role": "master",
    "pfxPassword": "SECRET_TO_CHANGE",
    "pfxWorkingCopy": "C:\\inetpub\\vit-acme\\san0.sld.tld.pfx",
    "master": {
      "production": false,
      "email": "admin@sld.tld",
      "challengeDir": "",
      "requestSAN": [ "san0.sld.tld", "san1.sld.tld" ],
      "renewalDayOffset": 5
    },
    "client": {
      "processing": [
        { "script": "importPFX.ps1",     "args": "'{pfxWorkingCopy}' '{pfxPassword}'" },
        { "script": "setIIS.ps1",        "args": "{CertThumbprint} {OldCertThumbprint} 'Default Web Site'" },
        { "script": "ImportSSTP.ps1",    "args": "{CertThumbprint}" },
        { "script": "removeOldCert.ps1", "args": "{OldCertThumbprint} {CertThumbprint}" }
      ]
    }
  }
}
```

### Beispiel 2: Linux-Reverse-Proxy als Aktiv-Passiv-Cluster (Apache + HAProxy)

```json
{
  "_common": {
    "tempDir": "/var/tmp/vit-acme",
    "logFile": "/var/log/vit-acme/vit-acme.log",
    "certbot": "/usr/bin/certbot",
    "openssl": "/usr/bin/openssl"
  },
  "san0.sld.tld": {
    "role": "cluster",
    "pfxPassword": "SECRET_TO_CHANGE",
    "pfxWorkingCopy": "/var/www/vit-acme/san0.sld.tld.pfx",
    "filelocations": {
      "privatekey": [ "pkcs8:/etc/ssl/private/san0.sld.tld.key" ],
      "fullchain":  [ "/etc/ssl/certs/san0.sld.tld.fullchain.pem" ],
      "combined":   [ "/etc/haproxy/certs/san0.sld.tld.pem" ]
    },
    "cluster": { "ip": "10.0.0.10" },
    "master": {
      "production": false,
      "email": "admin@sld.tld",
      "challengeDir": "/var/www/acme",
      "requestSAN": [ "san0.sld.tld", "san1.sld.tld" ],
      "renewalDayOffset": 5
    },
    "slave": { "masteruri": "http://10.0.0.10:8080/vit-acme/san0.sld.tld.pfx" },
    "client": {
      "processing": [
        { "script": "reload-apache.sh",  "args": "" },
        { "script": "reload-haproxy.sh", "args": "" }
      ]
    }
  }
}
```

### Beispiel 3: Windows-Knoten eines Aktiv-Aktiv-Clusters (Slave, Exchange)

```json
{
  "_common": {
    "tempDir": "temp",
    "logFile": "log\\vit-acme.log"
  },
  "san0.sld.tld": {
    "role": "slave",
    "pfxPassword": "SECRET_TO_CHANGE",
    "pfxWorkingCopy": "C:\\vit-acme\\data\\san0.sld.tld.pfx",
    "slave": { "masteruri": "http://master.sld.tld:8080/vit-acme/san0.sld.tld.pfx" },
    "client": {
      "processing": [
        { "script": "importPFX.ps1",        "args": "'{pfxWorkingCopy}' '{pfxPassword}'" },
        { "script": "Set-ExchangeCert.ps1", "args": "{CertThumbprint} 'IIS,SMTP,IMAP,POP'" }
      ]
    }
  }
}
```

## 10. Voraussetzungen

**Linux:**

- bash ≥ 4.4, jq (JSON), curl, openssl, flock (util-linux), GNU coreutils
- certbot (nur Master), keytool (nur bei JKS)
- Webserver auf dem Master: stellt PFX und Metadatei (`pfxWorkingCopy` oder eine `pfxcombined`-Kopie) intern bereit und liefert `challengeDir` für `/.well-known/acme-challenge/` aus
- certbot-Timer deaktiviert

**Windows:**

- Windows Server 2016 mit PowerShell 5.1 (Rückfall: ab Server 2019)
- Dateien ohne Internet-Markierung: nach dem Kopieren `Get-ChildItem C:\vit-acme -Recurse -File | Unblock-File`. Eine per Gruppenrichtlinie gesetzte Ausführungsrichtlinie (`RemoteSigned`, `AllSigned`) hat Vorrang vor `-ExecutionPolicy Bypass`; bei `AllSigned` müssen alle `.ps1` signiert sein.
- win-acme 2.2.9.x in `wacs\` (Master und Cluster; Slaves nur, wenn `processing` ein win-acme-Skript nutzt, z. B. `ImportSSTP.ps1` bei RRAS), `openssl.exe` (bei PEM-Formaten), keytool (nur bei JKS)
- IIS auf dem Master
- Abruf vom Master mit `System.Net.WebClient`, ohne Proxy; verlangt der Webserver eine Windows-Anmeldung, meldet sich der Slave mit dem Computerkonto an
- Windows-Master: `pfxPassword` ohne doppelte Anführungszeichen (`"`), weil PowerShell 5.1 sie an `wacs.exe` nicht korrekt übergibt

**Netz:**

- Master: ausgehend zur LE-API über Proxy (Abschnitt 6), eingehend Port 80 für HTTP-01
- Slaves: nur intern zum Master, kein Internet nötig

**Aufgaben:**

- täglich, als root bzw. SYSTEM, von den Admins angelegt
- Slaves sinnvollerweise zeitlich nach dem Master
- Neustarts über den Ausführungszeitpunkt staffeln, reload bevorzugen
