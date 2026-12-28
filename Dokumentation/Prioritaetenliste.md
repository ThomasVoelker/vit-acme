# Prioritätenliste

Offene Punkte und Ideen für die Weiterentwicklung. Planung, keine Zusage von Umfang oder Terminen.

| Prio | Punkt | Stand |
|---|---|---|
| hoch | [Umstieg von win-acme auf simple-acme](#umstieg-von-win-acme-auf-simple-acme) | offen, eingetragen 2026-11-16 |
| hoch | [Installer](#installer) | offen, eingetragen 2026-11-16 |
| niedrig | [Unterstützung anderer CAs](#unterstützung-anderer-cas) | offen, eingetragen 2026-11-16 |

## Umstieg von win-acme auf simple-acme

**Hintergrund:**
- win-acme wird seit 2024 im Fork simple-acme weiterentwickelt (github.com/simple-acme/simple-acme), vom selben Hauptentwickler.
- win-acme 2.4.1 vom 10.11.2026 ist derselbe Build 2444 wie simple-acme 2.4.1 vom 06.10.2026. Das win-acme-Repository betreut jetzt ZeroSSL, und die Releases kommen später. Die 2.3-Reihe gab es nur bei simple-acme.
- Mitgeliefert wird win-acme 2.2.9.1701 vom 25.05.2024.

**Bis zur Umstellung:** win-acme nicht auf 2.4 aktualisieren. Ab 2.4 fehlen die Skripte in `wacs\Scripts\` (ImportSSTP.ps1 …). Processing würde dann mit „Skript nicht gefunden“ abbrechen. Das betrifft alle Rechner, deren Processing win-acme-Skripte nutzt, z. B. RRAS. Exchange verwendet das eigene `Set-ExchangeCert.ps1`.

**Aufgaben:**
- [ ] simple-acme (Windows, Paket `trimmed`) auf einem Testsystem in `wacs\` einsetzen und mit `"production": false` testen. Die Programmdatei heißt weiterhin `wacs.exe`. `settings.json` ist gleich aufgebaut, `Proxy.Url` übernehmen.
- [ ] Festlegen, wo die Reference-Skripte liegen (Quelle: github.com/simple-acme/reference-scripts). Zwei Möglichkeiten:
  - in `wacs\Scripts\` lassen und beim Update zurückkopieren
  - eigener Ordner neben `wacs\`, dafür `Resolve-ScriptPath` in `vit-acme.ps1` anpassen
- [ ] Updateprüfung entscheiden: wöchentlich über die GitHub-API bei `simple-acme/simple-acme`, Proxy aus `wacs\settings.json`, nur Warnung im Log, Exitcode bleibt unverändert.
- [ ] README und Systembeschreibung anpassen: win-acme durch simple-acme ersetzen, Hinweise zu Download und Update.

**Hinweise:**
- simple-acme speichert seine Daten in `%ProgramData%\simple-acme` statt in `%ProgramData%\win-acme`. Beim ersten Lauf legt es dort ein neues ACME-Konto an. Das ist harmlos.
- vit-acme übergibt `--baseuri` immer selbst. Die Standard-CA des Clients (bei win-acme ab 2.4 ZeroSSL) spielt deshalb keine Rolle.

## Installer

**Stand:** Die Installation erfolgt von Hand nach den Schritten in der README.

**Form:** noch offen, als Skript oder mit grafischer Oberfläche.

**Was der Installer übernehmen könnte (aus der README):**
- **Windows:**
  - Inhalt von `windows\` in das Installationsverzeichnis kopieren, `Unblock-File` ausführen
  - Rechte auf das Installationsverzeichnis: nur SYSTEM und Administratoren
  - `config\config.json` aus einer Vorlage anlegen
  - bei Master und Cluster `Proxy.Url` in `wacs\settings.json` setzen
  - Aufgabe registrieren
  - Voraussetzungen prüfen: PowerShell 5.1, IIS (Master/Cluster), bei Bedarf `openssl.exe` und `keytool.exe`
- **Linux:**
  - Dateien nach `/opt/vit-acme` kopieren
  - `/etc/vit-acme/config.json` mit Rechten `600` anlegen
  - certbot-Timer abschalten (Master/Cluster)
  - cron- oder systemd-Aufgabe anlegen
  - Pakete prüfen: bash, jq, curl, openssl, flock, certbot, keytool

**Zu klären:**
- **Zeitplanung und Verteilung:** In der Systembeschreibung (Abschnitt 1) sind beide bisher bewusst manuell. Der Zeitpunkt der Aufgabe steuert auch, wie Neustarts gestaffelt werden. Legt der Installer die Aufgabe an, muss er den Zeitpunkt abfragen oder als Parameter bekommen.
- **Erneut ausführbar:** Ein zweiter Aufruf darf eine vorhandene `config.json` und `wacs\settings.json` nicht überschreiben.
- **Zusammenspiel:** mit dem geplanten Updatemechanismus (installieren vs. aktualisieren) und mit dem Umstieg auf simple-acme (Paket und Reference-Skripte liegen lokal bei, die Server haben kein Internet).
- **Rolle:** Soll der Installer sie abfragen oder als Parameter bekommen (master, slave, cluster) und daraus Vorlage und Umfang bestimmen? Ein Slave braucht z. B. kein `wacs.exe` und keinen certbot.

## Unterstützung anderer CAs

**Stand:** Let's Encrypt ist fest eingestellt.
- Windows: `--baseuri` ist fest auf LE-Produktion bzw. LE-Staging gesetzt (`windows/vit-acme.ps1`, Zeilen 279–280).
- Linux: certbot nutzt seinen Standardserver (LE) und bei `"production": false` die Option `--staging` (`linux/vit-acme.sh`, Zeile 246).
- `master.production` schaltet nur zwischen LE und LE-Staging um.

**Zu klären:**
- **Konfiguration:** ACME-URL je Eintrag (Standard LE). Wie verhält sie sich zu `production`?
- **External Account Binding (EAB):** ZeroSSL, Sectigo, DigiCert, Google Trust Services u. a. verlangen eine Key-ID und einen HMAC-Schlüssel.
  - win-acme/simple-acme: `--eab-key-identifier`, `--eab-key`
  - certbot: `--eab-kid`, `--eab-hmac-key`
  - Ablage des Schlüssels: lokal in der Konfiguration wie `pfxPassword`?
- **Interne ACME-CA** (z. B. step-ca): Der ACME-Client muss dem TLS-Zertifikat des ACME-Servers vertrauen. Das Root muss auf allen Servern und Clients verteilt sein.
- **PFX-Kette unter Linux:** Das Root der CA muss im Zertifikatsspeicher des Systems liegen. Sonst nimmt vit-acme `-certfile` und schreibt eine Warnung ins Log.
- **Proxy:** Die ACME-Hosts der anderen CA müssen freigegeben werden.
- **Doku:** README und Systembeschreibung nennen an vielen Stellen Let's Encrypt.
