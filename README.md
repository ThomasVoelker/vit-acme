# vit-acme

Let's-Encrypt-Zertifikate per HTTP-01 beantragen (certbot unter Linux, win-acme unter Windows) und in Umgebungen mit Reverse Proxy und Clustern mit gemeinsam genutzter IP verteilen.

## Warum vit-acme?

vit-acme ist für Umgebungen gedacht, in denen übliche ACME-Clients allein nicht ausreichen:

- **Port 80 soll nicht dauerhaft offen sein:** Der Master kann ihn in der Firewall direkt vor der Beantragung öffnen und danach wieder schließen. Skripte für Windows-Firewall, iptables (auch ufw), nftables und firewalld liegen bei, eigene Skripte sind möglich (siehe [Firewall: Port 80 nur während der Beantragung](#firewall-port-80-nur-während-der-beantragung)).
- **Exchange, RRAS oder Webserver stehen hinter einem Reverse-Proxy-Cluster oder haben keinen Internetzugang:** Ein Knoten beantragt das Zertifikat, die anderen holen es intern bei ihm ab und installieren es selbst.
- **Der DNS-Provider bietet keine API für DNS-01:** vit-acme arbeitet mit HTTP-01 und braucht keinen Zugriff auf das DNS. Wildcard-Zertifikate sind damit nicht möglich.
- **Es gibt kein Ansible und keinen Management-Server:** Auf jedem Knoten genügen die Skripte, eine JSON-Konfiguration und eine geplante Aufgabe bzw. ein Cronjob. Windows und Linux lassen sich mischen.

Konzept, Ablauf und Konfiguration: [Systembeschreibung](Dokumentation/Systembeschreibung.md)

## Beispielarchitekturen

LENCR steht in den Schaubildern für Let's Encrypt.

**Frontend-Cluster mit Verteilung über die Reverse Proxies:** Der Knoten mit der Shared IP beantragt das Zertifikat. Der inaktive Knoten und die Exchange-Server holen es bei ihm ab.

![Frontend-Cluster: Der aktive Reverse Proxy beantragt das Zertifikat, der inaktive Knoten und zwei Exchange-Server holen es per HTTP ab](Dokumentation/msx-over-rprx-cluster.png)

**Zentraler Antragspunkt mit verschiedenen Slaves:** Ein Master beantragt das Zertifikat, die Slaves holen es bei ihm ab. Reverse Proxy 1 gibt es an die Exchange-Server dahinter weiter (Kaskade).

![Zentraler Master mit Reverse Proxies, IIS und Apache als Slaves, zwei Exchange-Server holen das Zertifikat bei Reverse Proxy 1 ab](Dokumentation/central-master-multiple-slaves.png)

## Getestete Konfigurationen

| Dienst | System | Processing-Skripte | Vorlagen `config.json.example.<typ>` |
|---|---|---|---|
| Apache | Linux | `reload-apache.sh` | `apache-master`, `apache-master-firewall`, `apache-slave` |
| RRAS (SSTP) | Windows | `importPFX.ps1`, `setIIS.ps1`, `ImportSSTP.ps1`, `removeOldCert.ps1` | `rras-master`, `rras-slave` |
| IIS | Windows | `importPFX.ps1`, `setIIS.ps1`, `removeOldCert.ps1` | `iis-master`, `iis-slave` |
| Exchange (On-Prem) | Windows | `importPFX.ps1`, `Set-ExchangeCert.ps1` | `exchange-master`, `exchange-slave` |

Von den Firewall-Skripten ist `fw-iptables.sh` im Betrieb getestet. Bei `fw-windows.ps1` (Vorlage `iis-master-firewall`) ist das Ein- und Ausschalten an einer echten Windows-Firewall getestet, ein vollständiger Lauf mit Beantragung noch nicht. `fw-nftables.sh` und `fw-firewalld.sh` sind bisher nur mit nachgebauten Befehlen geprüft. Diese drei vor dem Einsatz auf dem Zielsystem testen.

## Inhalt

Alle Pfade in dieser Anleitung beziehen sich auf das Verzeichnis `vit-acme`, also das entpackte ZIP oder den Klon des Repositorys.

```
linux/
  vit-acme.sh                 Hauptskript
  scripts/
    pem-from-pfx.sh           Hilfsskript: PEM-Dateien aus der PFX
    has-ip.sh                 IP-Weiche (role: cluster)
    reload-apache.sh          Processing: Apache prüfen und neu laden
    reload-haproxy.sh         Processing: HAProxy prüfen und neu laden
    restart-tomcat.sh         Processing: Tomcat neu starten
    reboot.sh                 Processing: Neustart, verzögert
    fw-iptables.sh            Hook: Port 80 mit iptables/ip6tables freigeben (auch ufw, iptables-nft)
    fw-nftables.sh            Hook: Port 80 mit nftables freigeben
    fw-firewalld.sh           Hook: Port 80 mit firewalld freigeben
windows/                      entspricht dem Installationsverzeichnis
  vit-acme.ps1                Hauptskript
  config/
    config.json               aktive Konfiguration (Standard für -Config), wird bei der Installation angelegt
    config.json.example.rras-master          Vorlage: RRAS/SSTP mit IIS als Master
    config.json.example.rras-slave           Vorlage: RRAS/SSTP mit IIS als Slave
    config.json.example.exchange-master      Vorlage: Exchange als Master
    config.json.example.exchange-slave       Vorlage: Exchange als Slave
    config.json.example.iis-master           Vorlage: IIS als Master
    config.json.example.iis-master-firewall  Vorlage: IIS als Master, Port 80 nur während der Beantragung offen
    config.json.example.iis-slave            Vorlage: IIS als Slave
    config.json.example.iis-cluster          Vorlage: Aktiv-Passiv-Cluster aus IIS-Servern (Windows-Failover-Cluster)
  scripts/
    pem-from-pfx.ps1          Hilfsskript: PEM-Dateien aus der PFX
    Test-ClusterIP.ps1        IP-Weiche (role: cluster)
    importPFX.ps1             Processing: PFX nach LocalMachine\My
    importPFX-webhosting.ps1  Processing: PFX nach LocalMachine\WebHosting
    setIIS.ps1                Processing: IIS-HTTPS-Bindungen umstellen
    Set-ExchangeCert.ps1      Processing: Zertifikat den Exchange-Diensten zuweisen
    removeOldCert.ps1         Processing: altes Zertifikat entfernen (als letztes Skript)
    restart-tomcat.ps1        Processing: Tomcat-Dienst neu starten
    reboot.ps1                Processing: Neustart, verzögert
    fw-windows.ps1            Hook: Port 80 in der Windows-Firewall freigeben
  wacs/                       win-acme 2.2.9 (wacs.exe, settings.json), nicht Teil von vit-acme, Lizenz in wacs/LICENSE
    Scripts/                  win-acme-Skripte (ImportSSTP.ps1 …)
examples/                     Vorlagen für Linux
  config.json.example.apache-master           Apache als Master
  config.json.example.apache-master-firewall  Apache als Master, Port 80 nur während der Beantragung offen (iptables)
  config.json.example.apache-slave            Apache als Slave
  config.json.example.apache-cluster          Aktiv-Passiv-Cluster aus Reverse Proxies (keepalived, Apache + HAProxy)
Dokumentation/
  Systembeschreibung.md       Konzept, Ablauf und alle Konfigurationsfelder
  Prioritaetenliste.md        offene Punkte und Planung
  *.png                       Schaubilder der Beispielarchitekturen
  *.vsdx                      dieselben Schaubilder als Visio-Zeichnung
Symbole/
  knoten-*.svg                Symbole für Master, Slave, Cluster-Master und Cluster-Slave
  vit-acme.vssx               dieselben Symbole als Visio-Schablone
LICENSE                       MIT-Lizenz (gilt nicht für windows/wacs/)
VERSION                       Versionsnummer von vit-acme
```

**Platzhalter in den Vorlagen:** `san0.sld.tld` und `san1.sld.tld` sind die Namen im Zertifikat, `san0.sld.tld` ist zugleich der Name des Eintrags und der Dateien. `master.sld.tld` ist der interne Name des Masters, `admin@sld.tld` die Adresse für das ACME-Konto, `10.0.0.x` die Cluster-IP. `SECRET_TO_CHANGE` durch ein eigenes Kennwort je Zertifikat ersetzen, auf Master und Slaves gleich.

Feste Orte, die nicht konfiguriert werden:
- **Hilfs-, Processing- und Hook-Skripte, IP-Weiche:** in `scripts` neben dem Hauptskript.
- **win-acme (Windows):** in `wacs\` neben `vit-acme.ps1`. Seine Skripte liegen in `wacs\Scripts\`, so wie sie im win-acme-Paket mitkommen.
- **Processing:** Die Konfiguration nennt nur den Dateinamen. Unter Windows sucht vit-acme zuerst in `scripts\`, dann in `wacs\Scripts\`. Eigene Skripte gleichen Namens haben also Vorrang.

**Zeitaufwand:** Wer vit-acme kennt, richtet einen Master in etwa 10 Minuten ein und einen Slave in etwa 5. Voraussetzung ist, dass die Freigaben an Firewall, Proxy und DNS-Filter vorhanden sind und Port 80 zum Master weitergeleitet wird. Bei der ersten Installation kommt die Zeit zum Einlesen dazu.

## Installation: Freigaben im DNS-Filter

Zugriff nach außen brauchen nur Master und Clusterknoten. Er läuft über den Proxy: unter Linux `HTTPS_PROXY`, unter Windows `Proxy.Url` in `wacs\settings.json`. Slaves sprechen nur intern mit dem Master (`slave.masteruri`).

| Domain | Wofür |
|---|---|
| `acme-v02.api.letsencrypt.org` | ACME-API Produktion (`"production": true`) |
| `acme-staging-v02.api.letsencrypt.org` | ACME-API Staging (`"production": false`) |
| `publicsuffix.org` | nur Windows (win-acme): Aktualisierung der Public Suffix List; empfohlen, nicht zwingend |

Alle laufen über HTTPS auf Port 443. Konto, Auftrag, Validierung und Abholung des Zertifikats samt Kette gehen bei certbot und win-acme ausschließlich über die beiden ACME-Hosts.

**publicsuffix.org:** win-acme versucht bei jedem Lauf, seine Public Suffix List zu aktualisieren. Die Adresse ist in 2.2.9 fest eingestellt, der Abruf lässt sich nicht abschalten. Ohne Freigabe steht `Error updating public suffix list from https://publicsuffix.org/…` im Log. win-acme arbeitet dann mit der mitgelieferten `wacs\public_suffix_list.dat` weiter, die Beantragung läuft normal.

Diese Domains brauchen keine Freigabe:
- `*.lencr.org` (Sperrlisten, Zwischenzertifikate): vit-acme prüft keine Sperrung, und die Kette kommt mit dem Zertifikat von der ACME-API.
- die Versionsprüfung von win-acme: Sie ist abgeschaltet (`VersionCheck: false` in `wacs\settings.json`).

**Eingehend (Firewall, nicht DNS-Filter):** Für HTTP-01 rufen die Validierungsserver von Let's Encrypt für jeden Namen aus `requestSAN` `http://<name>/.well-known/acme-challenge/…` auf Port 80 ab. Sie kommen von wechselnden IP-Adressen aus mehreren Regionen, eine Liste veröffentlicht Let's Encrypt nicht. Port 80 muss deshalb aus dem Internet erreichbar sein, aber nur während der Beantragung (siehe [Firewall: Port 80 nur während der Beantragung](#firewall-port-80-nur-während-der-beantragung)).

**Geo-IP-Filter:** Ein vorhandener Geo-IP-Filter muss für diese Zugriffe abgeschaltet werden, mindestens für Port 80 bzw. den Pfad `/.well-known/acme-challenge/`. Let's Encrypt prüft von mehreren Standorten weltweit, und die Prüfung muss an mehreren davon gelingen. Sperrt der Filter Regionen, schlägt die Validierung fehl. Eine Ausnahme für die Adressen von Let's Encrypt geht nicht, weil sie nicht veröffentlicht sind.

## Installation Linux

1. Pakete: bash ≥ 4.4, jq, curl, openssl, util-linux (`flock`). Master zusätzlich certbot, bei JKS Java (`keytool`).
2. Dateien kopieren:

   ```bash
   install -d /opt/vit-acme/scripts /etc/vit-acme
   install -m 755 linux/vit-acme.sh /opt/vit-acme/
   install -m 755 linux/scripts/*.sh /opt/vit-acme/scripts/
   ```

3. Konfiguration `/etc/vit-acme/config.json` anlegen, Rechte `600`, Besitzer root. Vorlagen: `examples/config.json.example.apache-master`, `apache-master-firewall`, `apache-slave` und `apache-cluster`, z. B.:

   ```bash
   install -m 600 examples/config.json.example.apache-slave /etc/vit-acme/config.json
   ```

4. Verzeichnisse anlegen. vit-acme legt nur `tempDir` und das Log-Verzeichnis selbst an. Das Verzeichnis von `pfxWorkingCopy` und die Zielverzeichnisse aus `filelocations`, `pfxcombined` und `linklocations` müssen vorhanden sein, sonst bricht der Eintrag mit „Zielverzeichnis fehlt“ ab. So legt ein Tippfehler im Pfad keine Verzeichnisse an falscher Stelle an. Für die Vorlagen:

   ```bash
   install -d -m 700 /var/lib/vit-acme   # Slave: pfxWorkingCopy
   install -d -m 755 /var/www/acme       # Master: challengeDir
   install -d -m 755 /var/www/vit-acme   # Master: pfxWorkingCopy, wird vom Webserver ausgeliefert
   ```

   `/etc/ssl/certs` und `/etc/ssl/private` sind unter Debian und Ubuntu vorhanden. Unter RHEL und verwandten Systemen fehlt `/etc/ssl/private`.
5. Master:
   - certbot-Timer abschalten: `systemctl disable --now certbot.timer` (Snap: `snap.certbot.renew.timer`).
   - Webserver: `challengeDir` ist das Webroot für die Validierung. `/.well-known/acme-challenge/` daraus für alle Namen aus `requestSAN` ausliefern. Das Verzeichnis von `pfxWorkingCopy` (oder einer `pfxcombined`-Kopie) nur intern bereitstellen.
   - PFX und Metadatei vor dem ersten Lauf leer anlegen, damit der Webserver sie lesen darf (siehe Dateirechte). Die Warnung „pfxWorkingCopy nicht lesbar“ beim ersten Lauf ist dann normal:

     ```bash
     install -m 640 -g www-data /dev/null /var/www/vit-acme/san0.sld.tld.pfx
     install -m 640 -g www-data /dev/null /var/www/vit-acme/san0.sld.tld.meta.json
     ```
6. Aufgabe, z. B. `/etc/cron.d/vit-acme`:

   ```
   17 3 * * * root HTTPS_PROXY=http://proxy.intern:3128 /opt/vit-acme/vit-acme.sh
   ```

   `HTTPS_PROXY` nur auf dem Master. Den Abruf vom Master führen Slaves immer ohne Proxy aus.

**Dateirechte:** vit-acme läuft mit `umask 077`, neue Dateien sind deshalb `0600 root:root`. Default-ACLs auf dem Zielverzeichnis helfen nicht, weil der Dateimodus `0600` sie auf „kein Zugriff“ begrenzt. Vorhandene Dateien behalten beim Ersetzen Besitzer und Rechte. Braucht ein anderer Benutzer Zugriff, die Datei also vorher leer mit den passenden Rechten anlegen. Die Gruppe des Webservers heißt unter Debian und Ubuntu `www-data`, unter RHEL und verwandten Systemen `apache`.

## Installation Windows

1. Windows Server 2016 oder neuer (PowerShell 5.1). Master und Clusterknoten zusätzlich IIS. Für PEM-Formate und JKS `openssl.exe`, für JKS zusätzlich `keytool.exe`.
2. Installationsverzeichnis frei wählbar, z. B. `C:\vit-acme`. Den Inhalt von `windows\` dorthin kopieren:

   ```
   C:\vit-acme\
     vit-acme.ps1          Hauptskript
     config\config.json    Konfiguration (Standard für -Config)
     scripts\              Hilfs-, Processing- und Hook-Skripte
     wacs\                 win-acme 2.2.9.x (wacs.exe, settings.json, Scripts\), Master und Cluster;
                           Slaves nur, wenn processing ein win-acme-Skript nutzt (z. B. RRAS: ImportSSTP.ps1)
     data\                 Slave: pfxWorkingCopy, vorher anlegen
     log\                  wird beim ersten Lauf angelegt
     temp\                 wird beim ersten Lauf angelegt
   ```

   Danach die Internet-Markierung (Zone.Identifier) von allen Dateien entfernen. Sie entsteht z. B. beim Entpacken eines heruntergeladenen ZIP. Ist die Ausführungsrichtlinie per Gruppenrichtlinie auf `RemoteSigned` gesetzt, blockiert sie sonst die Skripte, und `-ExecutionPolicy Bypass` wirkt dann nicht:

   ```powershell
   Get-ChildItem C:\vit-acme -Recurse -File | Unblock-File
   ```

   Nach jedem Update von vit-acme oder win-acme wiederholen.

3. Konfiguration als `config\config.json` anlegen, dazu die passende Vorlage kopieren (`config\config.json.example.<typ>`, Typen siehe [Inhalt](#inhalt)). Weitere Dateien in `config\` liest vit-acme nicht. Relative Pfade in `_common` (`tempDir`, `logFile`) gelten ab dem Verzeichnis von `vit-acme.ps1`. Zugriff auf das Installationsverzeichnis nur für SYSTEM und Administratoren: Dort steht das PFX-Kennwort, und während eines Laufs liegen unverschlüsselte Schlüssel im `tempDir`. Das Verzeichnis von `pfxWorkingCopy` und die Zielverzeichnisse aus `filelocations`, `pfxcombined` und `linklocations` vorher anlegen. vit-acme legt nur `log\` und `temp\` selbst an und bricht sonst mit „Zielverzeichnis fehlt“ ab. Für die Slave-Vorlagen, z. B. IIS:

   ```powershell
   Copy-Item C:\vit-acme\config\config.json.example.iis-slave C:\vit-acme\config\config.json
   New-Item -ItemType Directory -Force C:\vit-acme\data | Out-Null
   icacls C:\vit-acme /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
   ```

   Die Master-Vorlagen legen die PFX nach `C:\inetpub\vit-acme`. IIS stellt diesen Ordner intern bereit.
4. Master und Cluster: Läuft der Zugriff nach außen über einen Proxy, in `wacs\settings.json` `Proxy.Url` setzen, z. B. `http://proxy.intern:3128`. Mitgeliefert ist der Standardwert `[System]`, der die Proxy-Einstellung des ausführenden Kontos verwendet. Das Konto SYSTEM hat meist keine.

   **win-acme aktualisieren:** den Ordner `wacs\` durch die neue Version ersetzen und die eigene `settings.json` und den Lizenztext `LICENSE` zurückkopieren. Eigene Skripte in `scripts\` sind davon nicht betroffen. Vorerst bei 2.2.9.x bleiben: Ab 2.4 fehlen die Skripte in `wacs\Scripts\`, z. B. `ImportSSTP.ps1` für RRAS (siehe [Prioritätenliste](Dokumentation/Prioritaetenliste.md)).
5. Aufgabe, z. B.:

   ```powershell
   $action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\vit-acme\vit-acme.ps1'
   $trigger = New-ScheduledTaskTrigger -Daily -At 03:17
   Register-ScheduledTask -TaskName 'vit-acme' -Action $action -Trigger $trigger -User 'SYSTEM' -RunLevel Highest
   ```

Die Skripte sind als UTF-8 mit BOM gespeichert. Beim Bearbeiten so lassen, sonst zeigt PowerShell 5.1 Umlaute falsch an.

## Installation auf weitere Rechner kopieren

Eine fertige Installation lässt sich als Vorlage für weitere Rechner nehmen. Dabei gilt:

- **`data\`, `log\` und `temp\` nicht mitkopieren**, unter Linux `/var/lib/vit-acme`, `/var/log/vit-acme` und `/var/tmp/vit-acme`. Neben der PFX liegt die Metadatei, und sie meldet das Zertifikat als bereits installiert. vit-acme schreibt dann „Bereitstellung aktuell“, endet mit Exitcode 0 und installiert nichts. Sind die Ordner schon mitkopiert, den Inhalt auf dem neuen Rechner löschen und vit-acme erneut starten. `data\` muss danach leer vorhanden sein.
- **`config.json` prüfen:** Sie muss zu Rolle und Dienst des Rechners passen. Mit der Konfiguration eines Exchange-Servers scheitert z. B. ein IIS-Server an `Set-ExchangeCert.ps1`.
- **Rechte neu setzen:** Beim Kopieren gehen sie meist nicht mit, und in der `config.json` steht das PFX-Kennwort. Danach unter Windows `Unblock-File` ausführen.
- **Zwischenkopien löschen**, z. B. auf einem Domänencontroller oder einer Freigabe. Auch sie enthalten das Kennwort.
- **Nach dem ersten Lauf ins Log sehen:** Dort muss „Installation abgeschlossen“ stehen, nicht nur Exitcode 0.

## Firewall: Port 80 nur während der Beantragung

Der Master kann vor der Beantragung Skripte ausführen (`master.preRequest`) und danach wieder (`master.postRequest`). Damit ist Port 80 nur offen, solange Let's Encrypt validiert, meist unter einer Minute. Die Skripte laufen nur, wenn tatsächlich beantragt wird, nicht bei jedem täglichen Lauf.

Ablauf bei beiden Beispielen:

1. Die Erneuerung ist fällig (oder `--force` bzw. `-Force`): `preRequest` öffnet Port 80. Scheitert das, wird nichts beantragt.
2. certbot bzw. win-acme beantragt das Zertifikat, Let's Encrypt validiert über Port 80.
3. `postRequest` schließt Port 80 wieder, auch wenn die Beantragung gescheitert ist. Bricht ein Lauf hart ab, holt der nächste Lauf es nach. Bis dahin bleibt der Port offen.
4. Das neue Zertifikat wird installiert und für die Slaves bereitgestellt.

### Beispiel Linux: Apache mit iptables

Vorlage: `examples/config.json.example.apache-master-firewall`. Sie entspricht `apache-master`, zusätzlich stehen im Abschnitt `master` diese Zeilen:

```json
"preRequest":  [ { "script": "fw-iptables.sh", "args": "enable" } ],
"postRequest": [ { "script": "fw-iptables.sh", "args": "disable" } ]
```

- **`enable`** legt die Kette `VIT-ACME` mit einer Erlaubregel für TCP 80 an und springt an Position 1 von `INPUT` hinein. Die Freigabe steht damit vor allen vorhandenen Sperrregeln und gilt für IPv4 und IPv6.
- **`disable`** entfernt den Sprung und die Kette. Die eigenen Regeln bleiben unverändert.
- **Voraussetzung:** `INPUT` sperrt Port 80 sonst, z. B. mit `REJECT` am Ende oder der Policy `DROP`.
- **Andere Firewalls:** Unter ufw funktioniert `fw-iptables.sh` ebenfalls. Für nftables `fw-nftables.sh` eintragen, für firewalld `fw-firewalld.sh`, jeweils mit denselben `args`.

Vor dem ersten Lauf als root testen. Nach `enable` zeigt `iptables` den Sprung und die Kette, nach `disable` nichts mehr:

```bash
/opt/vit-acme/scripts/fw-iptables.sh enable
iptables -S | grep VIT-ACME
/opt/vit-acme/scripts/fw-iptables.sh disable
iptables -S | grep VIT-ACME
```

### Beispiel Windows: IIS mit Windows-Firewall

Vorlage: `windows/config/config.json.example.iis-master-firewall`. Sie entspricht `iis-master`, zusätzlich stehen im Abschnitt `master` diese Zeilen. In `rras-master` und `exchange-master` lassen sie sich genauso ergänzen:

```json
"preRequest":  [ { "script": "fw-windows.ps1", "args": "Enable" } ],
"postRequest": [ { "script": "fw-windows.ps1", "args": "Disable" } ]
```

- **`Enable`** schaltet die Regel `vit-acme-http-01` ein (eingehend, TCP 80, alle Profile). Beim ersten Aufruf legt das Skript sie an.
- **`Disable`** schaltet die Regel aus. Sie bleibt angelegt.
- **Voraussetzung 1:** Die IIS-Regel „WWW-Dienste (Eingehender HTTP-Datenverkehr)“ ist deaktiviert. Sie hält Port 80 sonst dauerhaft offen:

  ```powershell
  Disable-NetFirewallRule -Name IIS-WebServerRole-HTTP-In-TCP
  ```

- **Voraussetzung 2:** Es gibt keine aktive Blockregel für Port 80, sie hätte immer Vorrang. Geschlossen ist der Port über die Standardaktion „eingehend blockieren“.
- **Warnungen im Log:** `fw-windows.ps1` meldet Blockregeln, per Gruppenrichtlinie abgeschaltete lokale Regeln und andere Regeln, die Port 80 offen halten.

Vor dem ersten Lauf in einer PowerShell als Administrator testen. `Enabled` muss erst `True`, dann `False` sein:

```powershell
C:\vit-acme\scripts\fw-windows.ps1 Enable
Get-NetFirewallRule -Name vit-acme-http-01 | Select-Object Name, Enabled, Action
C:\vit-acme\scripts\fw-windows.ps1 Disable
Get-NetFirewallRule -Name vit-acme-http-01 | Select-Object Name, Enabled, Action
```

### Gilt für beide Beispiele

- **Umleitung auf HTTPS:** Solange Port 80 zu ist, erreichen Aufrufe mit `http://` den Server nicht, eine Umleitung auf `https://` greift dann nicht mehr.
- **Slaves:** Den Port, über den sie PFX und Metadatei abholen (in den Vorlagen 8080), dauerhaft und nur für ihre Adressen freigeben. Die Firewall-Skripte schalten ihn nicht.
- **Perimeter-Firewall:** Sie muss Port 80 zum Master durchlassen. Soll auch sie nur bei Bedarf öffnen, ein eigenes Skript eintragen, das die Regel über deren API schaltet. Braucht sie einige Sekunden, bis eine Regel greift, `"preRequestWait": <sekunden>` setzen.
- **Optionen** wie Port, Kette oder Zone stehen im Kopf der Skripte und in der Systembeschreibung, Abschnitt 6.

## Bedienung

| Aufgabe | Linux | Windows |
|---|---|---|
| regulärer Lauf | `vit-acme.sh` | `vit-acme.ps1` |
| ein Eintrag | `vit-acme.sh san0.sld.tld` | `vit-acme.ps1 -Knoten san0.sld.tld` |
| sofort beantragen (z. B. nach Änderung von `requestSAN`) | `vit-acme.sh --force san0.sld.tld` | `vit-acme.ps1 -Force -Knoten san0.sld.tld` |
| andere Konfigurationsdatei | `--config <datei>` | `-Config <datei>` |

Exitcode: 0 = in Ordnung, 1 = mindestens ein Eintrag fehlgeschlagen, 2 = Konfigurations- oder Startfehler. Alle Meldungen stehen in `_common.logFile`.

**Inbetriebnahme:** zuerst mit `"production": false` (LE-Staging). Nach dem Umstellen auf `true` einmal mit `--force` bzw. `-Force` aufrufen, im Cluster auf dem aktiven Knoten. Das Staging-Zertifikat ist noch gültig, ein regulärer Lauf würde deshalb nicht neu beantragen.

**Clusterknoten (`role: cluster`):** Alle Knoten bekommen dieselbe `config.json` und werden wie ein Master eingerichtet: certbot bzw. win-acme, Webserver für Challenge und Bereitstellung, Aufgabe. `slave.masteruri` zeigt auf die Cluster-IP, der passive Knoten holt die PFX also immer vom aktiven. Nach einem Schwenk hat der neue aktive Knoten das aktuelle Zertifikat schon und beantragt erst, wenn die Erneuerung fällig ist. Zum Testen der IP-Weiche den Lauf auf beiden Knoten starten: Im Log steht `IP-Weiche: <ip> -> Exitcode 1 -> master` bzw. `… 0 -> slave`.

## Hinweise

- **PFX unter Linux:** Sie wird nach dem Verfahren aus der Systembeschreibung erzeugt (`-chain -CAfile`). Fehlt das Root im Zertifikatsspeicher des Systems, nimmt vit-acme `-certfile` und schreibt eine Warnung ins Log.
- **win-acme-Skripte** melden Fehler oft nur als Ausgabe, nicht per Exitcode. vit-acme sieht dann einen Erfolg, deshalb nach Änderungen das Log prüfen.
- **Windows-Master:** `pfxPassword` ohne doppelte Anführungszeichen. PowerShell 5.1 übergibt sie an `wacs.exe` nicht korrekt.
- **setIIS.ps1** ersetzt die betroffenen Bindungen, damit die Zuordnung in HTTP.sys sicher aktualisiert wird. Bindungen ohne Hostnamen (z. B. `*:443`) findet es über das alte Zertifikat. Beim ersten Lauf ermittelt vit-acme das bisherige Zertifikat aus dem Zertifikatsspeicher (gleicher Common Name). Die Site als drittes Argument, z. B. `'Default Web Site'`, ist nur nötig, wenn vorher kein solches Zertifikat gebunden war.
- **Set-ExchangeCert.ps1** ersetzt `ImportExchange.v2.ps1` aus win-acme. Es meldet eine gescheiterte Zuweisung per Exitcode, vit-acme versucht es dann beim nächsten Lauf erneut. Außerdem behält es das bisherige interne Transportzertifikat bei, das `Enable-ExchangeCertificate` bei SMTP sonst mit ersetzt. Das alte Zertifikat bleibt im Speicher, weil es noch an Konnektoren gebunden sein kann. Deshalb fehlt `removeOldCert.ps1` in den Exchange-Vorlagen.
- **removeOldCert.ps1** entfernt nur den Eintrag im Zertifikatsspeicher, der Schlüsselcontainer bleibt.
- **Neustart:** Mit `"client": { "reboot": true }` im Eintrag startet vit-acme den Rechner neu, wenn ein neues Zertifikat erfolgreich installiert wurde. Das passiert einmal am Ende des Laufs mit 1 Minute Verzögerung, auch bei einem manuellen Aufruf. `reboot.sh` und `reboot.ps1` sind nur noch für eine eigene Verzögerung nötig. Ein sofortiger Neustart aus einem Processing-Skript würde verhindern, dass vit-acme die Metadatei schreibt, und die Installation bei jedem Lauf wiederholen.

## Lizenz

vit-acme steht unter der MIT-Lizenz, Copyright (c) 2026 Völker IT GmbH & Co KG. Der vollständige Text steht in [LICENSE](LICENSE).

Ausgenommen ist der Ordner `windows/wacs/`. Er enthält [win-acme](https://github.com/win-acme/win-acme) 2.2.9.1701 mit dessen Skripten, dafür gilt die Apache-Lizenz 2.0 ([windows/wacs/LICENSE](windows/wacs/LICENSE)). Die enthaltene `public_suffix_list.dat` steht unter der [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/). certbot wird nicht mitgeliefert, sondern separat installiert.
