<#
.SYNOPSIS
    vit-acme - Let's-Encrypt-Zertifikate per win-acme beantragen und verteilen.

.DESCRIPTION
    Ablauf und Konfiguration: siehe Systembeschreibung.md
    Exitcode: 0 = in Ordnung, 1 = mindestens ein Eintrag fehlgeschlagen,
              2 = Konfigurations- oder Startfehler

.PARAMETER Knoten
    Nur diesen Zertifikatseintrag bearbeiten.

.PARAMETER Force
    Master beantragt sofort, unabhängig vom Erneuerungsfenster.

.PARAMETER Config
    Konfigurationsdatei (Standard: config\config.json im Verzeichnis dieses Skripts).
    Relative Pfade in _common (tempDir, logFile) gelten ab dem Verzeichnis dieses Skripts.
    Feste Unterverzeichnisse daneben:
      scripts\        Hilfs- und Processing-Skripte, IP-Weiche (Test-ClusterIP.ps1)
      wacs\           win-acme (wacs.exe, settings.json); dessen Skripte in wacs\Scripts\
    Processing- und Hook-Skripte (master.preRequest, master.postRequest) werden zuerst in scripts\,
    dann in wacs\Scripts\ gesucht.
#>
[CmdletBinding()]
param(
    [string]$Knoten,
    [switch]$Force,
    [string]$Config
)

$ErrorActionPreference = 'Stop'
if (-not $Config) { $Config = Join-Path $PSScriptRoot 'config\config.json' }

# Hilfs- und Processing-Skripte sowie die IP-Weiche liegen immer in scripts\ neben diesem Skript
$script:ScriptDir = Join-Path $PSScriptRoot 'scripts'
$script:ClusterScript = 'Test-ClusterIP.ps1'
# win-acme liegt immer in wacs\ neben diesem Skript, seine mitgelieferten Skripte in wacs\Scripts\
$script:Wacs = Join-Path $PSScriptRoot 'wacs\wacs.exe'
$script:WacsScriptDir = Join-Path $PSScriptRoot 'wacs\Scripts'
$script:LogFile = $null
$script:Entry = '-'
$script:EntryFailed = $false
# Einträge mit client.reboot = true, die in diesem Lauf ein neues Zertifikat installiert haben
$script:RebootBy = New-Object System.Collections.Generic.List[string]
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding $false

$script:KeyFlags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet
if ([Enum]::GetNames([Security.Cryptography.X509Certificates.X509KeyStorageFlags]) -contains 'EphemeralKeySet') {
    $script:KeyFlags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]'EphemeralKeySet'
}

# ------------------------------------------------------------------ Hilfsfunktionen

function Write-Log {
    param([string]$Level, [string]$Message)
    $line = '{0} [{1}] [{2}] {3}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $script:Entry, $Message
    if ($script:LogFile) { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 }
    if (-not $script:LogFile -or [Environment]::UserInteractive) { Write-Host $line }
}

function Get-Cfg {
    # Wert aus einem Konfigurationsobjekt, Pfad mit Punkten (z. B. 'master.email'); keine Ausgabe, wenn nicht vorhanden
    param($Object, [string]$Path)
    $cur = $Object
    foreach ($part in $Path.Split('.')) {
        if ($null -eq $cur) { return }
        $prop = $cur.PSObject.Properties[$part]
        if ($null -eq $prop) { return }
        $cur = $prop.Value
    }
    if ($null -ne $cur) { $cur }
}

function Format-Utc([datetime]$Date) {
    $Date.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

function Get-MetaPath([string]$PfxPath) { $PfxPath -replace '\.pfx$', '.meta.json' }

function Read-MetaThumbprint([string]$Path) {
    # Thumbprint aus einer Metadatei, leer wenn nicht vorhanden oder nicht lesbar
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    try { $meta = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return '' }
    return ([string](Get-Cfg $meta 'thumbprint')).ToUpperInvariant()
}

function Resolve-BasePath([string]$Path) {
    # relative Pfade aus _common gelten ab dem Verzeichnis dieses Skripts
    if (-not $Path -or [IO.Path]::IsPathRooted($Path)) { return $Path }
    return [IO.Path]::GetFullPath((Join-Path $PSScriptRoot $Path))
}

function Resolve-ScriptPath([string]$Name) {
    # eigene Skripte in scripts\ haben Vorrang, sonst die win-acme-Skripte in wacs\Scripts\
    if ([IO.Path]::IsPathRooted($Name)) { return $Name }
    $own = Join-Path $script:ScriptDir $Name
    $fromWacs = Join-Path $script:WacsScriptDir $Name
    if (-not (Test-Path -LiteralPath $own -PathType Leaf) -and (Test-Path -LiteralPath $fromWacs -PathType Leaf)) { return $fromWacs }
    return $own
}

function Invoke-Native {
    # Externes Programm ausführen, Ausgabe ins Log; Rückgabe: Exitcode
    param([string]$FilePath, [string[]]$ArgumentList)
    if (-not (Get-Command $FilePath -ErrorAction SilentlyContinue)) { throw "Programm nicht gefunden: $FilePath" }
    $ErrorActionPreference = 'Continue'
    $output = & $FilePath @ArgumentList 2>&1
    $code = $LASTEXITCODE
    foreach ($line in $output) {
        $text = "$line".TrimEnd()
        if ($text) { Write-Log INFO "  $text" }
    }
    return $code
}

function Copy-Atomic {
    # Ziel atomar ersetzen (temporäre Datei im Zielverzeichnis, dann umbenennen); das Zielverzeichnis muss existieren.
    # Neue Dateien erben die Rechte des Verzeichnisses, vorhandene behalten ihre.
    param([string]$Source, [string]$Destination)
    $dir = [IO.Path]::GetDirectoryName($Destination)
    if (-not [IO.Directory]::Exists($dir)) { throw "Zielverzeichnis fehlt: $dir" }
    $tmp = Join-Path $dir ('.' + [IO.Path]::GetFileName($Destination) + '.vit-acme.tmp')
    [IO.File]::Copy($Source, $tmp, $true)
    if ([IO.File]::Exists($Destination)) { [IO.File]::Replace($tmp, $Destination, [NullString]::Value) }
    else { [IO.File]::Move($tmp, $Destination) }
}

function Get-PfxInfo {
    # Thumbprint, Laufzeit und CN des Zertifikats mit privatem Schlüssel; Ausnahme, wenn die PFX nicht lesbar ist
    param([string]$Path, [string]$Password)
    $col = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
    $col.Import($Path, $Password, $script:KeyFlags)
    try {
        $leaf = @($col | Where-Object { $_.HasPrivateKey })
        if ($leaf.Count -ne 1) { throw "PFX enthält kein eindeutiges Zertifikat mit privatem Schlüssel: $Path" }
        return [pscustomobject]@{
            Thumbprint = $leaf[0].Thumbprint.ToUpperInvariant()
            NotBefore  = $leaf[0].NotBefore.ToUniversalTime()
            NotAfter   = $leaf[0].NotAfter.ToUniversalTime()
            CommonName = $leaf[0].GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
        }
    }
    finally {
        foreach ($c in $col) { $c.Reset() }
    }
}

function Get-FromMaster([string]$Url, [string]$Path) {
    # Abruf direkt (ohne Proxy); Anmeldung mit dem Computerkonto, falls der Webserver sie verlangt
    $wc = New-Object System.Net.WebClient
    $wc.Proxy = $null
    $wc.UseDefaultCredentials = $true
    try { $wc.DownloadFile($Url, $Path) } finally { $wc.Dispose() }
}

function Split-ArgTemplate([string]$Template) {
    # args-Vorlage in Wörter zerlegen ('...' mit '' als Apostroph, "..."); Platzhalter werden erst danach ersetzt
    $words = New-Object System.Collections.Generic.List[string]
    $sb = New-Object System.Text.StringBuilder
    $inWord = $false
    $quote = [char]0
    for ($i = 0; $i -lt $Template.Length; $i++) {
        $c = $Template[$i]
        if ($quote -ne [char]0) {
            if ($c -eq $quote) {
                if ($quote -eq [char]"'" -and $i + 1 -lt $Template.Length -and $Template[$i + 1] -eq [char]"'") { [void]$sb.Append("'"); $i++ }
                else { $quote = [char]0 }
            }
            else { [void]$sb.Append($c) }
        }
        elseif ($c -eq [char]"'" -or $c -eq [char]'"') { $quote = $c; $inWord = $true }
        elseif ([char]::IsWhiteSpace($c)) {
            if ($inWord) { $words.Add($sb.ToString()); [void]$sb.Clear(); $inWord = $false }
        }
        else { [void]$sb.Append($c); $inWord = $true }
    }
    if ($quote -ne [char]0) { throw "Nicht geschlossenes Anführungszeichen in args: $Template" }
    if ($inWord) { $words.Add($sb.ToString()) }
    return , $words.ToArray()
}

function Invoke-ExternalScript {
    # Skript in eigenem Prozess ausführen. .ps1 über -EncodedCommand, damit leere und sonderzeichenhaltige
    # Argumente erhalten bleiben; Argumente mit Bare = $true (Parameternamen wie -PfxFile) werden nicht gequotet.
    param([string]$Path, [object[]]$Arguments)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Skript nicht gefunden: $Path" }
    $Arguments = @($Arguments | Where-Object { $null -ne $_ })
    $extension = [IO.Path]::GetExtension($Path).ToLowerInvariant()
    if ($extension -eq '.ps1') {
        $parts = foreach ($a in $Arguments) { if ($a.Bare) { $a.Value } else { "'" + $a.Value.Replace("'", "''") + "'" } }
        # Abbruch durch Exception -> Exitcode 2, nicht 1: bei der IP-Weiche bedeutet 1 "Master"
        $command = "try { & '" + $Path.Replace("'", "''") + "' " + ($parts -join ' ') +
                   '; exit [int]$LASTEXITCODE } catch { Write-Output ($_ | Out-String); exit 2 }'
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        return Invoke-Native (Join-Path $PSHOME 'powershell.exe') @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded)
    }
    $values = @($Arguments | ForEach-Object { $_.Value })
    if ($extension -eq '.bat' -or $extension -eq '.cmd') { return Invoke-Native $env:ComSpec (@('/c', $Path) + $values) }
    return Invoke-Native $Path $values
}

function New-ScriptArg([string]$Value, [bool]$Bare = $false) { [pscustomobject]@{ Value = $Value; Bare = $Bare } }

# ------------------------------------------------------------------ Konfiguration prüfen

function Test-EntryConfig {
    # Gibt die gefundenen Fehler als Texte aus
    param($Def)
    if ($Def -isnot [System.Management.Automation.PSCustomObject]) { 'Eintrag ist kein JSON-Objekt'; return }
    $role = Get-Cfg $Def 'role'
    if ($role -notin 'master', 'slave', 'cluster') { "role muss master, slave oder cluster sein (ist: '$role')" }
    if (-not (Get-Cfg $Def 'pfxPassword')) { 'pfxPassword fehlt' }
    # filelocations darf fehlen oder leer sein ({}), sonst muss es ein Objekt sein
    $fl = $Def.PSObject.Properties['filelocations']
    if ($fl -and $null -ne $fl.Value -and $fl.Value -isnot [System.Management.Automation.PSCustomObject]) { 'filelocations muss ein JSON-Objekt sein'; return }
    $working = [string](Get-Cfg $Def 'pfxWorkingCopy')
    if (-not $working) { 'pfxWorkingCopy fehlt' }
    elseif ($working -notmatch '\.pfx$') { "pfxWorkingCopy: Endung .pfx erwartet: $working" }
    foreach ($p in @(Get-Cfg $Def 'filelocations.pfxcombined')) { if ("$p" -notmatch '\.pfx$') { "pfxcombined: Endung .pfx erwartet: $p" } }
    if ($role -in 'master', 'cluster') {
        if ((Get-Cfg $Def 'master.production') -isnot [bool]) { 'master.production muss true oder false sein' }
        if (-not (Get-Cfg $Def 'master.email')) { 'master.email fehlt' }
        if (@(Get-Cfg $Def 'master.requestSAN').Count -eq 0) { 'master.requestSAN braucht mindestens einen Namen' }
        if ("$(Get-Cfg $Def 'master.renewalDayOffset')" -notmatch '^\d+$') { 'master.renewalDayOffset muss eine ganze Zahl sein' }
        $keyType = Get-Cfg $Def 'master.keyType'
        if ($keyType -and $keyType -notin 'rsa', 'ec') { 'master.keyType muss rsa oder ec sein' }
        # Get-Cfg entrollt Listen, deshalb den Typ direkt am Objekt prüfen
        $m = Get-Cfg $Def 'master'
        foreach ($k in 'preRequest', 'postRequest') {
            $p = if ($m -is [System.Management.Automation.PSCustomObject]) { $m.PSObject.Properties[$k] }
            if ($p -and $null -ne $p.Value -and $p.Value -isnot [array]) { "master.$k muss eine Liste sein" }
        }
        $wait = Get-Cfg $Def 'master.preRequestWait'
        if ($null -ne $wait -and "$wait" -notmatch '^\d+$') { 'master.preRequestWait muss eine ganze Zahl sein' }
        if (-not (Test-Path -LiteralPath $script:Wacs -PathType Leaf)) { "win-acme nicht gefunden: $($script:Wacs)" }
    }
    if ($role -eq 'cluster') {
        if (-not (Get-Cfg $Def 'cluster.ip')) { 'cluster.ip fehlt' }
    }
    if ($role -in 'slave', 'cluster') {
        if ([string](Get-Cfg $Def 'slave.masteruri') -notmatch '\.pfx$') { 'slave.masteruri muss auf .pfx enden' }
    }
    $reboot = Get-Cfg $Def 'client.reboot'
    if ($null -ne $reboot -and $reboot -isnot [bool]) { 'client.reboot muss true oder false sein' }
    $needsOpenSsl = $false
    foreach ($k in 'privatekey', 'certificate', 'intermediates', 'fullchain', 'combined') {
        if (@(Get-Cfg $Def "filelocations.$k").Count) { $needsOpenSsl = $true }
    }
    if (@(Get-Cfg $Def 'filelocations.jks.locations').Count) {
        $needsOpenSsl = $true
        if (-not (Get-Cfg $Def 'filelocations.jks.alias')) { 'filelocations.jks.alias fehlt' }
        if (-not (Get-Cfg $Def 'filelocations.jks.storePassword')) { 'filelocations.jks.storePassword fehlt' }
        if (-not (Get-Command $script:KeyTool -ErrorAction SilentlyContinue)) { "keytool nicht gefunden: $($script:KeyTool)" }
    }
    if ($needsOpenSsl -and -not (Get-Command $script:OpenSsl -ErrorAction SilentlyContinue)) { "openssl nicht gefunden: $($script:OpenSsl)" }
}

# ------------------------------------------------------------------ Master / Slave

function Request-WinAcme {
    # Zertifikat mit win-acme beantragen; Rückgabe: Pfad der abgelegten PFX
    param($State)
    $def = $State.Def
    $outDir = Join-Path $State.Work 'wacs'
    if (Test-Path -LiteralPath $outDir) { Remove-Item -LiteralPath $outDir -Recurse -Force }
    New-Item -ItemType Directory -Path $outDir | Out-Null

    $sans = @(Get-Cfg $def 'master.requestSAN')
    $challenge = [string](Get-Cfg $def 'master.challengeDir')
    $production = (Get-Cfg $def 'master.production') -eq $true

    $wargs = @('--source', 'manual', '--host', ($sans -join ','), '--id', $State.Name, '--friendlyname', $State.Name)
    if ($challenge) { $wargs += @('--validation', 'filesystem', '--webroot', $challenge) }
    else { $wargs += @('--validation', 'selfhosting') }
    $wargs += @('--store', 'pfxfile', '--pfxfilepath', $outDir, '--pfxpassword', $State.Password,
                '--installation', 'none', '--accepttos', '--emailaddress', [string](Get-Cfg $def 'master.email'),
                '--notaskscheduler', '--closeonfinish')
    if ($production) { $wargs += @('--baseuri', 'https://acme-v02.api.letsencrypt.org/') }
    else { $wargs += @('--baseuri', 'https://acme-staging-v02.api.letsencrypt.org/') }
    if ((Get-Cfg $def 'master.reuseKey') -eq $true) { $wargs += '--reuse-privatekey' }
    if ((Get-Cfg $def 'master.keyType') -eq 'ec') { $wargs += @('--csr', 'ec') }
    if (Get-Cfg $def 'master.keySize') { Write-Log WARN 'master.keySize gilt bei win-acme nicht pro Aufruf (settings.json: Csr.Rsa.KeyBits)' }

    $shown = ($wargs | ForEach-Object { if ($_ -eq $State.Password) { '********' } else { $_ } }) -join ' '
    Write-Log INFO ('win-acme ({0}): wacs.exe {1}' -f $(if ($production) { 'Produktion' } else { 'Staging' }), $shown)
    $code = Invoke-Native $script:Wacs $wargs
    if ($code -ne 0) { throw "win-acme mit Exitcode $code beendet" }

    $pfx = Get-ChildItem -LiteralPath $outDir -Filter '*.pfx' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $pfx) { throw "win-acme hat keine PFX abgelegt ($outDir)" }
    return $pfx.FullName
}

function Get-HookMarker([string]$Name) {
    # Vormerkung "postRequest ausstehend" je Eintrag; liegt in tempDir, nicht im Arbeitsverzeichnis des Laufs
    Join-Path $script:TempDir ('postRequest-' + ($Name -replace '[^A-Za-z0-9._-]', '_') + '.pending')
}

function Invoke-PostRequest {
    # master.postRequest: alle Skripte, auch nach einem Fehler; Vormerkung nur bei Erfolg entfernen.
    # Rückgabe: $true = in Ordnung
    param($State)
    $marker = Get-HookMarker $State.Name
    $steps = @(Get-Cfg $State.Def 'master.postRequest')
    if (-not $steps.Count) { Write-Log WARN 'master.postRequest ist leer, eine mit preRequest geöffnete Freigabe wird nicht geschlossen' }
    $failed = Invoke-ScriptList $steps 'postRequest' (Get-PlaceholderMap $State '') -ContinueOnError
    if ($failed) { Write-Log ERROR "postRequest fehlgeschlagen, Vormerkung bleibt: $marker"; return $false }
    Remove-Item -LiteralPath $marker -Force -ErrorAction SilentlyContinue
    return $true
}

function Request-WithHooks {
    # master.preRequest -> preRequestWait -> win-acme -> master.postRequest; Rückgabe: Pfad der abgelegten PFX.
    # postRequest läuft immer, sobald preRequest begonnen hat. Bricht der Prozess hart ab, holt der nächste Lauf
    # postRequest über die Vormerkung nach. Schlägt nur postRequest fehl, wird das neue Zertifikat trotzdem verteilt.
    param($State)
    $pre = @(Get-Cfg $State.Def 'master.preRequest')
    $post = @(Get-Cfg $State.Def 'master.postRequest')
    if (($pre.Count + $post.Count) -eq 0) { return Request-WinAcme $State }
    [IO.File]::WriteAllText((Get-HookMarker $State.Name), (Format-Utc (Get-Date).ToUniversalTime()), $script:Utf8NoBom)
    try {
        $null = Invoke-ScriptList $pre 'preRequest' (Get-PlaceholderMap $State '')
        $delay = [int](Get-Cfg $State.Def 'master.preRequestWait')
        if ($delay -gt 0) { Write-Log INFO "Warte $delay Sekunden (preRequestWait)"; Start-Sleep -Seconds $delay }
        return Request-WinAcme $State
    }
    finally {
        if (-not (Invoke-PostRequest $State)) { $script:EntryFailed = $true }
    }
}

function Invoke-MasterStep {
    param($State)
    $offset = [int](Get-Cfg $State.Def 'master.renewalDayOffset')
    $now = (Get-Date).ToUniversalTime()
    if ($Force) { Write-Log INFO 'Erneuerung erzwungen (-Force)' }
    elseif ($null -eq $State.Cert) { Write-Log INFO 'Kein lokales Zertifikat, Erstbeantragung' }
    elseif ($now -ge $State.Cert.NotAfter.AddDays(-$offset)) {
        Write-Log INFO ('Zertifikat läuft am {0} ab, Erneuerung fällig (Offset {1} Tage)' -f (Format-Utc $State.Cert.NotAfter), $offset)
    }
    else {
        Write-Log INFO ('Zertifikat gültig bis {0}, keine Erneuerung' -f (Format-Utc $State.Cert.NotAfter))
        return
    }

    $newPfx = Request-WithHooks $State
    try { $info = Get-PfxInfo $newPfx $State.Password } catch { throw "Von win-acme abgelegte PFX nicht lesbar: $($_.Exception.Message)" }
    Write-Log INFO ('Neues Zertifikat {0}, gültig bis {1}' -f $info.Thumbprint, (Format-Utc $info.NotAfter))
    foreach ($p in $State.Combined) { Copy-Atomic $newPfx $p }
    $State.Cert = $info
}

function Invoke-SlaveStep {
    param($State)
    $uri = [string](Get-Cfg $State.Def 'slave.masteruri')
    $metaUri = $uri -replace '\.pfx$', '.meta.json'
    $metaFile = Join-Path $State.Work 'master.meta.json'
    try { Get-FromMaster $metaUri $metaFile } catch { throw "Metadatei vom Master nicht abrufbar: $metaUri ($($_.Exception.Message))" }
    $masterThumb = Read-MetaThumbprint $metaFile
    if (-not $masterThumb) { throw "Metadatei vom Master ohne Thumbprint: $metaUri" }
    $localThumb = ''
    if ($State.Cert) { $localThumb = $State.Cert.Thumbprint }
    if ($masterThumb -eq $localThumb) { Write-Log INFO "Master-Zertifikat unverändert ($masterThumb)"; return }

    Write-Log INFO ('Master hat neues Zertifikat {0} (lokal: {1}), lade PFX' -f $masterThumb, $(if ($localThumb) { $localThumb } else { 'keins' }))
    $pfxFile = Join-Path $State.Work 'master.pfx'
    try { Get-FromMaster $uri $pfxFile } catch { throw "PFX vom Master nicht abrufbar: $uri ($($_.Exception.Message))" }
    try { $info = Get-PfxInfo $pfxFile $State.Password } catch { throw "PFX vom Master nicht lesbar (Kennwort?): $($_.Exception.Message)" }
    if ($info.Thumbprint -ne $masterThumb) { throw "Thumbprint der PFX ($($info.Thumbprint)) passt nicht zur Metadatei ($masterThumb)" }
    foreach ($p in $State.Combined) { Copy-Atomic $pfxFile $p }
    $State.Cert = $info
}

# ------------------------------------------------------------------ Installation

function Get-KeySpec([string]$Spec) {
    if ($Spec -match '^(pkcs1|pkcs8):(.+)$') { return [pscustomobject]@{ Format = $Matches[1].ToLowerInvariant(); Path = $Matches[2] } }
    return [pscustomobject]@{ Format = 'pkcs1'; Path = $Spec }
}

function Install-Files {
    param($State)
    $def = $State.Def
    $ref = $State.Ref
    foreach ($p in @($State.Combined | Select-Object -Skip 1)) { Copy-Atomic $ref $p }
    foreach ($p in @(Get-Cfg $def 'filelocations.pfx')) { Copy-Atomic $ref $p }

    $keys = @(Get-Cfg $def 'filelocations.privatekey')
    $certs = @(Get-Cfg $def 'filelocations.certificate')
    $inter = @(Get-Cfg $def 'filelocations.intermediates')
    $full = @(Get-Cfg $def 'filelocations.fullchain')
    $comb = @(Get-Cfg $def 'filelocations.combined')
    $jks = @(Get-Cfg $def 'filelocations.jks.locations')
    if (($keys.Count + $certs.Count + $inter.Count + $full.Count + $comb.Count + $jks.Count) -eq 0) { return }

    $pem = Join-Path $State.Work 'pem'
    New-Item -ItemType Directory -Path $pem -Force | Out-Null
    $null = & (Resolve-ScriptPath 'pem-from-pfx.ps1') -PfxFile $ref -OutDir $pem -OpenSsl $script:OpenSsl
    if (-not (Test-Path -LiteralPath (Join-Path $pem 'cert.pem'))) { throw "PEM-Erzeugung aus $ref fehlgeschlagen" }

    foreach ($e in $keys) { $k = Get-KeySpec $e; Copy-Atomic (Join-Path $pem "key-$($k.Format).pem") $k.Path }
    foreach ($p in $certs) { Copy-Atomic (Join-Path $pem 'cert.pem') $p }
    foreach ($p in $inter) { Copy-Atomic (Join-Path $pem 'chain.pem') $p }
    foreach ($p in $full) { Copy-Atomic (Join-Path $pem 'fullchain.pem') $p }
    foreach ($e in $comb) {
        $k = Get-KeySpec $e
        $file = Join-Path $pem "combined-$($k.Format).pem"
        $text = [IO.File]::ReadAllText((Join-Path $pem "key-$($k.Format).pem")) + [IO.File]::ReadAllText((Join-Path $pem 'fullchain.pem'))
        [IO.File]::WriteAllText($file, $text, $script:Utf8NoBom)
        Copy-Atomic $file $k.Path
    }
    if ($jks.Count) { Install-Jks $State $pem $jks }
}

function Install-Jks {
    param($State, [string]$Pem, [string[]]$Locations)
    $def = $State.Def
    $alias = [string](Get-Cfg $def 'filelocations.jks.alias')
    $env:VITACME_JKSSTORE = [string](Get-Cfg $def 'filelocations.jks.storePassword')
    $keyPassword = [string](Get-Cfg $def 'filelocations.jks.keyPassword')
    if ($keyPassword) { $env:VITACME_JKSKEY = $keyPassword } else { $env:VITACME_JKSKEY = $env:VITACME_JKSSTORE }
    $src = Join-Path $State.Work 'jks-src.p12'
    $out = Join-Path $State.Work 'out.jks'

    # PKCS12 mit festem Alias (Java-kompatible Verschlüsselung), dann nach JKS
    $a = @('pkcs12', '-export', '-name', $alias, '-inkey', (Join-Path $Pem 'key-pkcs8.pem'), '-in', (Join-Path $Pem 'cert.pem'))
    if ((Get-Item -LiteralPath (Join-Path $Pem 'chain.pem')).Length -gt 0) { $a += @('-certfile', (Join-Path $Pem 'chain.pem')) }
    $a += @('-certpbe', 'PBE-SHA1-3DES', '-keypbe', 'PBE-SHA1-3DES', '-macalg', 'sha1', '-passout', 'env:VITACME_JKSSTORE', '-out', $src)
    if ((Invoke-Native $script:OpenSsl $a) -ne 0) { throw 'PKCS12 für JKS nicht erzeugbar' }
    if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
    $k = @('-importkeystore', '-noprompt',
           '-srckeystore', $src, '-srcstoretype', 'PKCS12', '-srcstorepass:env', 'VITACME_JKSSTORE', '-srckeypass:env', 'VITACME_JKSSTORE', '-srcalias', $alias,
           '-destkeystore', $out, '-deststoretype', 'JKS', '-deststorepass:env', 'VITACME_JKSSTORE', '-destkeypass:env', 'VITACME_JKSKEY', '-destalias', $alias)
    if ((Invoke-Native $script:KeyTool $k) -ne 0) { throw 'keytool -importkeystore fehlgeschlagen' }
    foreach ($p in $Locations) { Copy-Atomic $out $p }
}

function Set-Links {
    param($State)
    foreach ($l in @(Get-Cfg $State.Def 'linklocations')) {
        $src = [string](Get-Cfg $l 'source')
        $tgt = [string](Get-Cfg $l 'target')
        if (-not $src -or -not $tgt) { throw 'linklocations: source und target sind Pflicht' }
        if (-not (Test-Path -LiteralPath $src)) { throw "Linkquelle fehlt: $src" }
        $dir = [IO.Path]::GetDirectoryName($tgt)
        if (-not [IO.Directory]::Exists($dir)) { throw "Zielverzeichnis fehlt: $dir" }
        $item = Get-Item -LiteralPath $tgt -Force -ErrorAction SilentlyContinue
        if ($item) {
            if ($item.PSIsContainer -and -not $item.LinkType) { throw "Linkziel ist ein Verzeichnis: $tgt" }
            # nur den Link bzw. die Datei löschen, nie den Inhalt eines verlinkten Verzeichnisses
            if ($item.PSIsContainer) { [IO.Directory]::Delete($tgt, $false) } else { [IO.File]::Delete($tgt) }
        }
        New-Item -ItemType SymbolicLink -Path $tgt -Value $src | Out-Null
        Write-Log INFO "Link $tgt -> $src"
    }
}

function Get-PlaceholderMap {
    # Platzhalter für Processing- und Hook-Skripte. Vor einer Beantragung (Hooks) beziehen sich die
    # Zertifikatswerte auf das bisherige Zertifikat und sind beim ersten Lauf leer.
    param($State, [string]$OldThumbprint)
    [ordered]@{
        '{CertThumbprint}'    = [string]$State.Cert.Thumbprint
        '{OldCertThumbprint}' = $OldThumbprint
        '{pfxWorkingCopy}'    = $State.Ref
        '{pfxPassword}'       = $State.Password
        '{CertCommonName}'    = [string]$State.Cert.CommonName
        '{RenewalId}'         = $State.Name
        '{Knoten}'            = $State.Name
        '{Role}'              = $State.Role
    }
}

function Invoke-ScriptList {
    # Skriptliste ({ script, args }) nacheinander ausführen, Platzhalter aus $Map ersetzen.
    # Standard: Abbruch beim ersten Fehler (Ausnahme). -ContinueOnError: alle ausführen, Rückgabe = Anzahl der Fehler.
    param($Steps, [string]$Label, $Map, [switch]$ContinueOnError)
    $Steps = @($Steps)
    $failed = 0
    for ($i = 0; $i -lt $Steps.Count; $i++) {
        $scriptName = [string](Get-Cfg $Steps[$i] 'script')
        $template = [string](Get-Cfg $Steps[$i] 'args')
        Write-Log INFO ('{0} {1}/{2}: {3} {4}' -f $Label, ($i + 1), $Steps.Count, $scriptName, $template)
        try {
            $argList = foreach ($word in (Split-ArgTemplate $template)) {
                $value = $word
                foreach ($key in $Map.Keys) { $value = $value.Replace($key, [string]$Map[$key]) }
                New-ScriptArg $value ($word -match '^-[A-Za-z]\w*$')
            }
            $code = Invoke-ExternalScript (Resolve-ScriptPath $scriptName) @($argList)
        }
        catch {
            if (-not $ContinueOnError) { throw }
            Write-Log ERROR "$Label-Skript ${scriptName}: $($_.Exception.Message)"
            $failed++
            continue
        }
        if ($code -ne 0) {
            if (-not $ContinueOnError) { throw "$Label-Skript $scriptName mit Exitcode $code beendet, Abbruch" }
            Write-Log ERROR "$Label-Skript $scriptName mit Exitcode $code beendet"
            $failed++
        }
    }
    return $failed
}

function Invoke-Processing {
    param($State, [string]$OldThumbprint)
    $null = Invoke-ScriptList @(Get-Cfg $State.Def 'client.processing') 'Processing' (Get-PlaceholderMap $State $OldThumbprint)
}

function Write-Meta {
    param($State)
    $json = [ordered]@{
        thumbprint = $State.Cert.Thumbprint
        notBefore  = Format-Utc $State.Cert.NotBefore
        notAfter   = Format-Utc $State.Cert.NotAfter
    } | ConvertTo-Json
    $file = Join-Path $State.Work 'meta.json'
    [IO.File]::WriteAllText($file, $json, $script:Utf8NoBom)
    foreach ($p in @(Get-Cfg $State.Def 'filelocations.metafile')) { Copy-Atomic $file $p }
    # zuletzt neben pfxWorkingCopy und die pfxcombined-PFX: erst damit sehen Slaves das neue Zertifikat
    foreach ($p in $State.Combined) { Copy-Atomic $file (Get-MetaPath $p) }
}

function Find-PreviousCert {
    # Ohne lokale Metadatei (erster Lauf): bisher genutztes Zertifikat im Zertifikatsspeicher des Computers.
    # Gleicher Common Name, mit privatem Schlüssel, nicht das neue; bei mehreren das mit dem spätesten Ablauf.
    # -Certificates nur für Tests, sonst werden LocalMachine\My und LocalMachine\WebHosting gelesen.
    param([string]$CommonName, [string]$Exclude, $Certificates)
    if (-not $CommonName) { return $null }
    if ($null -eq $Certificates) {
        $Certificates = foreach ($name in 'My', 'WebHosting') {
            $store = New-Object Security.Cryptography.X509Certificates.X509Store($name, 'LocalMachine')
            try { $store.Open('ReadOnly, OpenExistingOnly') } catch { continue }
            try { $store.Certificates } finally { $store.Close() }
        }
    }
    $nameType = [Security.Cryptography.X509Certificates.X509NameType]::SimpleName
    $match = @($Certificates | Where-Object {
            $_.HasPrivateKey -and $_.Thumbprint -ne $Exclude -and $_.GetNameInfo($nameType, $false) -eq $CommonName
        } | Sort-Object NotAfter -Descending)
    if ($match.Count) { return $match[0] }
    return $null
}

function Invoke-Provision {
    # Bereitstellung prüfen, bei Abweichung installieren
    param($State)
    if ($null -eq $State.Cert) { throw 'Kein gültiges Zertifikat vorhanden' }
    $thumb = $State.Cert.Thumbprint
    $needed = $false
    foreach ($p in $State.Combined) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf) -or (Read-MetaThumbprint (Get-MetaPath $p)) -ne $thumb) { $needed = $true }
    }
    if (-not $needed) { Write-Log INFO "Bereitstellung aktuell ($thumb)"; return }

    $old = Read-MetaThumbprint (Get-MetaPath $State.Ref)
    if (-not $old) {
        $prev = Find-PreviousCert $State.Cert.CommonName $thumb
        if ($prev) {
            $old = $prev.Thumbprint.ToUpperInvariant()
            Write-Log INFO ('Keine lokale Metadatei, bisheriges Zertifikat aus dem Zertifikatsspeicher: {0} (CN {1}, gültig bis {2})' -f
                            $old, $State.Cert.CommonName, (Format-Utc $prev.NotAfter.ToUniversalTime()))
        }
    }
    if ($old -eq $thumb) { $old = '' }
    Write-Log INFO ('Installation von {0} (bisher: {1})' -f $thumb, $(if ($old) { $old } else { 'keins' }))
    Install-Files $State
    Set-Links $State
    Invoke-Processing $State $old
    Write-Meta $State
    Write-Log INFO "Installation abgeschlossen ($thumb)"
    if ((Get-Cfg $State.Def 'client.reboot') -eq $true) {
        $script:RebootBy.Add($State.Name)
        Write-Log INFO 'Neustart am Ende des Laufs vorgemerkt (client.reboot)'
    }
}

function Invoke-Entry {
    param([string]$Name, $Def)
    $work = Join-Path $script:WorkDir ($Name -replace '[^A-Za-z0-9._-]', '_')
    New-Item -ItemType Directory -Path $work -Force | Out-Null

    $errors = @(Test-EntryConfig $Def)
    if ($errors.Count) {
        foreach ($e in $errors) { Write-Log ERROR "Konfiguration: $e" }
        $script:EntryFailed = $true
        return
    }

    $role = [string](Get-Cfg $Def 'role')
    if ($role -eq 'cluster') {
        # Nur Exitcode 1 ergibt Master; jeder Fehler ergibt Slave, damit nie zwei Master entstehen
        $ip = [string](Get-Cfg $Def 'cluster.ip')
        try { $code = Invoke-ExternalScript (Resolve-ScriptPath $script:ClusterScript) @(New-ScriptArg $ip) }
        catch {
            Write-Log ERROR "IP-Weiche: $($_.Exception.Message) -> weiter als Slave"
            $script:EntryFailed = $true
            $code = $null
        }
        if ($code -eq 1) { $role = 'master' } else { $role = 'slave' }
        if ($null -ne $code) {
            $level = if ($code -eq 0 -or $code -eq 1) { 'INFO' } else { 'WARN' }
            Write-Log $level "IP-Weiche: $ip -> Exitcode $code -> $role"
        }
    }

    $password = [string](Get-Cfg $Def 'pfxPassword')
    $env:VITACME_PFXPASS = $password
    # Ref = pfxWorkingCopy; Combined = pfxWorkingCopy und die zusätzlichen pfxcombined-Orte (jeweils PFX + Metadatei)
    $ref = [string](Get-Cfg $Def 'pfxWorkingCopy')
    $combined = @($ref) + @(Get-Cfg $Def 'filelocations.pfxcombined')
    $state = @{ Name = $Name; Def = $Def; Work = $work; Role = $role; Password = $password
                Combined = $combined; Ref = $ref; Cert = $null }
    if (Test-Path -LiteralPath $state.Ref -PathType Leaf) {
        try { $state.Cert = Get-PfxInfo $state.Ref $password }
        catch { Write-Log WARN "pfxWorkingCopy nicht lesbar (Kennwort?): $($state.Ref)" }
    }

    # Ein abgebrochener Lauf hat eine mit preRequest geöffnete Freigabe evtl. nicht geschlossen; auch wenn der
    # Knoten inzwischen Slave ist (Cluster), denn die Freigabe wurde auf diesem Knoten geöffnet
    if (Test-Path -LiteralPath (Get-HookMarker $Name) -PathType Leaf) {
        Write-Log WARN 'postRequest aus einem abgebrochenen Lauf steht aus, wird nachgeholt'
        if (-not (Invoke-PostRequest $state)) { $script:EntryFailed = $true }
    }

    try { if ($role -eq 'master') { Invoke-MasterStep $state } else { Invoke-SlaveStep $state } }
    catch { Write-Log ERROR $_.Exception.Message; $script:EntryFailed = $true }

    try { Invoke-Provision $state }
    catch { Write-Log ERROR $_.Exception.Message; $script:EntryFailed = $true }
}

# ------------------------------------------------------------------ Hauptprogramm

try {
    if (-not (Test-Path -LiteralPath $Config -PathType Leaf)) { throw "Konfiguration nicht gefunden: $Config" }
    $cfg = Get-Content -LiteralPath $Config -Raw -Encoding UTF8 | ConvertFrom-Json
    $common = Get-Cfg $cfg '_common'
    $logFile = Resolve-BasePath ([string](Get-Cfg $common 'logFile'))
    $script:TempDir = Resolve-BasePath ([string](Get-Cfg $common 'tempDir'))
    if (-not ($logFile -and $script:TempDir)) { throw '_common: logFile und tempDir sind Pflicht' }
    foreach ($d in @([IO.Path]::GetDirectoryName($logFile), $script:TempDir)) {
        if (-not [IO.Directory]::Exists($d)) { [void][IO.Directory]::CreateDirectory($d) }
    }
    $script:LogFile = $logFile
    $script:OpenSsl = [string](Get-Cfg $common 'openssl')
    if (-not $script:OpenSsl) { $script:OpenSsl = 'openssl.exe' }
    $script:KeyTool = [string](Get-Cfg $common 'keytool')
    if (-not $script:KeyTool) { $script:KeyTool = 'keytool.exe' }
}
catch {
    Write-Log ERROR $_.Exception.Message
    exit 2
}

$lockPath = Join-Path $script:TempDir 'vit-acme.lock'
try { $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
catch { Write-Log ERROR "Es läuft bereits eine Instanz (Sperre $lockPath)"; exit 2 }

$script:WorkDir = Join-Path $script:TempDir ('run-' + $PID)
$exitCode = 0
try {
    New-Item -ItemType Directory -Path $script:WorkDir -Force | Out-Null
    Write-Log INFO ('Start (Konfiguration {0}{1})' -f $Config, $(if ($Force) { ', -Force' } else { '' }))

    $entries = @($cfg.PSObject.Properties | Where-Object { -not $_.Name.StartsWith('_') } | ForEach-Object { $_.Name })
    if ($Knoten) {
        if ($entries -contains $Knoten) { $entries = @($Knoten) }
        else { Write-Log ERROR "Eintrag nicht in der Konfiguration: $Knoten"; $entries = @(); $exitCode = 2 }
    }
    foreach ($name in $entries) {
        $script:Entry = $name
        $script:EntryFailed = $false
        try { Invoke-Entry -Name $name -Def $cfg.PSObject.Properties[$name].Value | Out-Null }
        catch { Write-Log ERROR $_.Exception.Message; $script:EntryFailed = $true }
        if ($script:EntryFailed) { $exitCode = 1 }
    }
    $script:Entry = '-'
    if ($script:RebootBy.Count) {
        # einmal je Lauf, nach allen Einträgen; die Metadateien sind dann geschrieben
        $names = $script:RebootBy -join ', '
        Write-Log INFO "Neustart in 60 Sekunden (client.reboot: $names)"
        try { $code = Invoke-Native 'shutdown.exe' @('/r', '/t', '60', '/d', 'p:4:1', '/c', "vit-acme: Neustart nach Zertifikatswechsel ($names)") }
        catch { Write-Log ERROR $_.Exception.Message; $code = -1 }
        if ($code -eq 1190) { Write-Log WARN 'Es ist bereits ein Herunterfahren oder Neustart geplant, kein weiterer Neustart eingeplant' }
        elseif ($code -ne 0) { Write-Log ERROR "Neustart nicht eingeplant (shutdown.exe Exitcode $code)"; $exitCode = 1 }
    }
    Write-Log INFO "Ende (Exitcode $exitCode)"
}
finally {
    $env:VITACME_PFXPASS = $null
    $env:VITACME_JKSSTORE = $null
    $env:VITACME_JKSKEY = $null
    if (Test-Path -LiteralPath $script:WorkDir) { Remove-Item -LiteralPath $script:WorkDir -Recurse -Force -ErrorAction SilentlyContinue }
    $lock.Dispose()
}
exit $exitCode

# SIG # Begin signature block
# MIIqQQYJKoZIhvcNAQcCoIIqMjCCKi4CAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDnheZoFte1uM4Z
# ksLZPlI9y+k8ofI2N4ySy1T6WegbQaCCDugwggboMIIE0KADAgECAhB3vQ4Ft1kL
# th1HYVMeP3XtMA0GCSqGSIb3DQEBCwUAMFMxCzAJBgNVBAYTAkJFMRkwFwYDVQQK
# ExBHbG9iYWxTaWduIG52LXNhMSkwJwYDVQQDEyBHbG9iYWxTaWduIENvZGUgU2ln
# bmluZyBSb290IFI0NTAeFw0yMDA3MjgwMDAwMDBaFw0zMDA3MjgwMDAwMDBaMFwx
# CzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9iYWxTaWduIG52LXNhMTIwMAYDVQQD
# EylHbG9iYWxTaWduIEdDQyBSNDUgRVYgQ29kZVNpZ25pbmcgQ0EgMjAyMDCCAiIw
# DQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAMsg75ceuQEyQ6BbqYoj/SBerjgS
# i8os1P9B2BpV1BlTt/2jF+d6OVzA984Ro/ml7QH6tbqT76+T3PjisxlMg7BKRFAE
# eIQQaqTWlpCOgfh8qy+1o1cz0lh7lA5tD6WRJiqzg09ysYp7ZJLQ8LRVX5YLEeWa
# tSyyEc8lG31RK5gfSaNf+BOeNbgDAtqkEy+FSu/EL3AOwdTMMxLsvUCV0xHK5s2z
# BZzIU+tS13hMUQGSgt4T8weOdLqEgJ/SpBUO6K/r94n233Hw0b6nskEzIHXMsdXt
# HQcZxOsmd/KrbReTSam35sOQnMa47MzJe5pexcUkk2NvfhCLYc+YVaMkoog28vmf
# vpMusgafJsAMAVYS4bKKnw4e3JiLLs/a4ok0ph8moKiueG3soYgVPMLq7rfYrWGl
# r3A2onmO3A1zwPHkLKuU7FgGOTZI1jta6CLOdA6vLPEV2tG0leis1Ult5a/dm2tj
# IF2OfjuyQ9hiOpTlzbSYszcZJBJyc6sEsAnchebUIgTvQCodLm3HadNutwFsDeCX
# pxbmJouI9wNEhl9iZ0y1pzeoVdwDNoxuz202JvEOj7A9ccDhMqeC5LYyAjIwfLWT
# yCH9PIjmaWP47nXJi8Kr77o6/elev7YR8b7wPcoyPm593g9+m5XEEofnGrhO7izB
# 36Fl6CSDySrC/blTAgMBAAGjggGtMIIBqTAOBgNVHQ8BAf8EBAMCAYYwEwYDVR0l
# BAwwCgYIKwYBBQUHAwMwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQUJZ3Q
# /FkJhmPF7POxEztXHAOSNhEwHwYDVR0jBBgwFoAUHwC/RoAK/Hg5t6W0Q9lWULvO
# ljswgZMGCCsGAQUFBwEBBIGGMIGDMDkGCCsGAQUFBzABhi1odHRwOi8vb2NzcC5n
# bG9iYWxzaWduLmNvbS9jb2Rlc2lnbmluZ3Jvb3RyNDUwRgYIKwYBBQUHMAKGOmh0
# dHA6Ly9zZWN1cmUuZ2xvYmFsc2lnbi5jb20vY2FjZXJ0L2NvZGVzaWduaW5ncm9v
# dHI0NS5jcnQwQQYDVR0fBDowODA2oDSgMoYwaHR0cDovL2NybC5nbG9iYWxzaWdu
# LmNvbS9jb2Rlc2lnbmluZ3Jvb3RyNDUuY3JsMFUGA1UdIAROMEwwQQYJKwYBBAGg
# MgECMDQwMgYIKwYBBQUHAgEWJmh0dHBzOi8vd3d3Lmdsb2JhbHNpZ24uY29tL3Jl
# cG9zaXRvcnkvMAcGBWeBDAEDMA0GCSqGSIb3DQEBCwUAA4ICAQAldaAJyTm6t6E5
# iS8Yn6vW6x1L6JR8DQdomxyd73G2F2prAk+zP4ZFh8xlm0zjWAYCImbVYQLFY4/U
# ovG2XiULd5bpzXFAM4gp7O7zom28TbU+BkvJczPKCBQtPUzosLp1pnQtpFg6bBNJ
# +KUVChSWhbFqaDQlQq+WVvQQ+iR98StywRbha+vmqZjHPlr00Bid/XSXhndGKj0j
# fShziq7vKxuav2xTpxSePIdxwF6OyPvTKpIz6ldNXgdeysEYrIEtGiH6bs+XYXvf
# cXo6ymP31TBENzL+u0OF3Lr8psozGSt3bdvLBfB+X3Uuora/Nao2Y8nOZNm9/Lws
# 80lWAMgSK8YnuzevV+/Ezx4pxPTiLc4qYc9X7fUKQOL1GNYe6ZAvytOHX5OKSBoR
# HeU3hZ8uZmKaXoFOlaxVV0PcU4slfjxhD4oLuvU/pteO9wRWXiG7n9dqcYC/lt5y
# A9jYIivzJxZPOOhRQAyuku++PX33gMZMNleElaeEFUgwDlInCI2Oor0ixxnJpsoO
# qHo222q6YV8RJJWk4o5o7hmpSZle0LQ0vdb5QMcQlzFSOTUpEYck08T7qWPLd0jV
# +mL8JOAEek7Q5G7ezp44UCb0IXFl1wkl1MkHAHq4x/N36MXU4lXQ0x72f1LiSY25
# EXIMiEQmM2YBRN/kMw4h3mKJSAfa9TCCB/gwggXgoAMCAQICDElDWuBq2LlbSLp2
# wjANBgkqhkiG9w0BAQsFADBcMQswCQYDVQQGEwJCRTEZMBcGA1UEChMQR2xvYmFs
# U2lnbiBudi1zYTEyMDAGA1UEAxMpR2xvYmFsU2lnbiBHQ0MgUjQ1IEVWIENvZGVT
# aWduaW5nIENBIDIwMjAwHhcNMjYxMjE4MTMyNDE3WhcNMjcxMjE5MTMyNDE3WjCC
# ATwxHTAbBgNVBA8MFFByaXZhdGUgT3JnYW5pemF0aW9uMREwDwYDVQQFEwhIUkEg
# OTE3MTETMBEGCysGAQQBgjc8AgEDEwJERTEYMBYGCysGAQQBgjc8AgECEwdTYWNo
# c2VuMRkwFwYLKwYBBAGCNzwCAQETCENoZW1uaXR6MQswCQYDVQQGEwJERTEQMA4G
# A1UECBMHU2FjaHNlbjEYMBYGA1UEBxMPT2Vsc25pdHovVm9ndGwuMR0wGwYDVQQJ
# DBRBbSBOZXVubcO8aGxlbnRhbCAyODEgMB4GA1UECgwXVsO2bGtlciBJVCBHbWJI
# ICYgQ28gS0cxIDAeBgNVBAMMF1bDtmxrZXIgSVQgR21iSCAmIENvIEtHMSIwIAYJ
# KoZIhvcNAQkBFhNpbmZvQHZvZWxrZXItaXQuY29tMIICIjANBgkqhkiG9w0BAQEF
# AAOCAg8AMIICCgKCAgEAyoGLLz4XO58dI/AraIUNODO5Z/HcpHbHDYrbYmwUeetc
# eAyvEf+8d07RXHPGysc0GJFhX5pUa98jBK9O8pCtkojmUAOjTGFyGXVIZ3fiN3bm
# RkFnhXIGPozDybAu4YAt9I1dIs6AeXn61Eah5vFqWQAxxVHhEi5utm5yLsK0/2c8
# ZTVQw7JUBN+Z8qHIlc3LfQoSaGy12eu0PM0vt7BHQztDH7TUXHyjk/IHZCH+TqGh
# 2POyX9bFpnTrN8zDZUQxbO/SHW67d+fESpoxIUeTSAc8CMPbXuNOcGl2qIVzERmB
# siU3xzi3JEMqZxqaGYbPvZGumJ6wudHidGuJ53RIGOnxE4M7cKmKKCZlU9QyNJU/
# zD0RBUbX53zSkGyQeoEYrGJjMN0M0/6lXQxnZFd1Y+irSmPMUZB8HaJ0WY8Wri/B
# dV4kJO4LjGrHHYI/e/RDI27IEPtP+rWnBQ6/3pr31B0yc14/Aa52o8xdqYMqRQhO
# xrHuwIKj9ukHpMETZ3jZZ/Xzhw/FXSCS1Y7lXU+Klz986DSfKXaVeWbXPm94tjkB
# 7UWAT/lUK916b7KReferkXSGRIcie+aua1wWMHQ7M5t+r/lUs7nInLEGVV+FcVkR
# +OxkSS1GKJVKLSNsje1pTK4rRULbC6PSgB0ql3GozzpBqAY4gy1ptR2U81IMZqkC
# AwEAAaOCAdYwggHSMA4GA1UdDwEB/wQEAwIHgDCBnwYIKwYBBQUHAQEEgZIwgY8w
# TAYIKwYBBQUHMAKGQGh0dHA6Ly9zZWN1cmUuZ2xvYmFsc2lnbi5jb20vY2FjZXJ0
# L2dzZ2NjcjQ1ZXZjb2Rlc2lnbmNhMjAyMC5jcnQwPwYIKwYBBQUHMAGGM2h0dHA6
# Ly9vY3NwLmdsb2JhbHNpZ24uY29tL2dzZ2NjcjQ1ZXZjb2Rlc2lnbmNhMjAyMDBV
# BgNVHSAETjBMMEEGCSsGAQQBoDIBAjA0MDIGCCsGAQUFBwIBFiZodHRwczovL3d3
# dy5nbG9iYWxzaWduLmNvbS9yZXBvc2l0b3J5LzAHBgVngQwBAzAJBgNVHRMEAjAA
# MEcGA1UdHwRAMD4wPKA6oDiGNmh0dHA6Ly9jcmwuZ2xvYmFsc2lnbi5jb20vZ3Nn
# Y2NyNDVldmNvZGVzaWduY2EyMDIwLmNybDAeBgNVHREEFzAVgRNpbmZvQHZvZWxr
# ZXItaXQuY29tMBMGA1UdJQQMMAoGCCsGAQUFBwMDMB8GA1UdIwQYMBaAFCWd0PxZ
# CYZjxezzsRM7VxwDkjYRMB0GA1UdDgQWBBTFWFHe7fvs4oD5U7sNBRpXYTT88zAN
# BgkqhkiG9w0BAQsFAAOCAgEAKMwbICA6rfm7mgsCM6WL/eXxbs9zyrKvmXihKfL3
# 8wCnVR4SiATGk+/eB3t0pY4Q56vtLFyICgGHy4tzEkrk081nowPNKaSR32gfwXJ1
# mFx4R5mOmCR3Tm4CjXWm929W1T0TUHLbtQUSpHGkxLzZ61G+nrX38/NxN+tRnG5d
# jsV5nUr2U2mXoZ6zL8WDP8IjGzALr37WgPC6kxRDjchN3+6PFd6C4KnZaz21M7TW
# eVM/Gvw+4RohlHAgNUodVvAcuNzdzqTvCSspApnztt1WRZ8uE2mVmCxdvCCMAkjD
# kWABdvzBUjy3ci0fDGDBPn3jMQe06yYQp1xVu0Q7wyodfcEgXDdPrDZpeVmer7z1
# 91w8k8qInuvpbcXGzix0lN5FzOmre9BVI4RK9CbHygCBX7Dj5K46kePyFR4h3WlS
# 1Ur4bvMJ1rb0sCV1B3wOQ7JB11Rnro7eBCVZYsunaDUgSW1nzGoLMuA3eKCt/PBB
# swr0m9K4h8CCA0LuQsPc+4XNvBp4KvfjFbetYX71GfNhGquftFiMeN/X5UatcMW6
# MY+s7GoSL+wVxrZFJ89sGLy2ZiWKrIgiVVIwsbEzj7rNkLpVsJK2XgQAZ6KcoW47
# yvB9UJfubiEzxXRIRXO0G2qn1Mc40oFHFVm35XT7NkSvGq6C7rn2HN1sU9RkcPTr
# sZMxghqvMIIaqwIBATBsMFwxCzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9iYWxT
# aWduIG52LXNhMTIwMAYDVQQDEylHbG9iYWxTaWduIEdDQyBSNDUgRVYgQ29kZVNp
# Z25pbmcgQ0EgMjAyMAIMSUNa4GrYuVtIunbCMA0GCWCGSAFlAwQCAQUAoIGaMBkG
# CSqGSIb3DQEJAzEMBgorBgEEAYI3AgEEMBwGCisGAQQBgjcCAQsxDjAMBgorBgEE
# AYI3AgEVMC4GCisGAQQBgjcCAQwxIDAeoRyAGmh0dHBzOi8vd3d3LnZvZWxrZXIt
# aHVkLmRlMC8GCSqGSIb3DQEJBDEiBCDt9rXW5ZxDK7sDfzCL9JXvQv0GjONPjXU/
# ZBuxr8eM0zANBgkqhkiG9w0BAQEFAASCAgCU3BSuoAslI2fqpNv3FakwQjseNJj0
# ahAgjhpgOg9raBzv52J9Is+RHdrqsIrPLXRYLWU9nU9LSuF1fLnj8Bj05xwYF5FN
# /T5ftLD/cgZqHi+nZzAu9MXAjhkgaFgG8Hlj2ihNoXO8Y7Y1SA02uG+Z6/YmZkGR
# Qt+g+bUgDmfkQcC02x/gl117CAxV8TDyRlrYXdW6ZczFQNPCIJGbYjLsj7MZAbXB
# bIa5HauLskT14mJHEQBc7dMlRdXwiQATovfVHPY2P1Pf1JEqyg8w9qXFG4Hde6IP
# S8wvzTT8O3WaWa6/p9ucpJBnIm8MnQs7NVr+PxiLAoe0jrGzO9PrJkbHcFYGHwpE
# iJI3gcXa+ZIDuEsVSMINa/yJq0THvKAO4GchWbIGamQ9XKWZ3iv5Av5W8J7wOz8k
# I+v1jsEuP4Skv2r19xEmbriNok0C3kO17gVuRb69iUu5OJunZxSF73y9Y8VM4R7d
# rQk1ffKhq0KOiZhwU959tVf/fEvz3vDRQUL2MP6ldXGNljMwP3FtDtmdbJThqBU2
# GSN4HUYcL6riCaJnMef8akAHplpmXJ2Nlv1i+bst7WmTHmrBWqGulF4SwsB/nH6c
# uiCg01MTAgpyucaYyoybO0/KAInbzm1LmW2kN0jYsSFRBSnSEUZw7+XWWxlGSBCq
# J9XFoHCk7uoJx6GCF3cwghdzBgorBgEEAYI3AwMBMYIXYzCCF18GCSqGSIb3DQEH
# AqCCF1AwghdMAgEDMQ8wDQYJYIZIAWUDBAIBBQAweAYLKoZIhvcNAQkQAQSgaQRn
# MGUCAQEGCWCGSAGG/WwHATAxMA0GCWCGSAFlAwQCAQUABCA6gGpdgz/flB39Z59n
# uPytKPdfx7M+WdHLlNXUKc57VAIRAMuAIiJmY56w2eSEvRM1DcQYDzIwMjYxMjI4
# MTM0MTUzWqCCEzowggbtMIIE1aADAgECAhAIT9wzT35FTtvDD4/5khg1MA0GCSqG
# SIb3DQEBCwUAMGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5j
# LjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3RhbXBpbmcgUlNB
# NDA5NiBTSEEyNTYgMjAyNSBDQTEwHhcNMjYwODA1MDAwMDAwWhcNMzcxMTA0MjM1
# OTU5WjBjMQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xOzA5
# BgNVBAMTMkRpZ2lDZXJ0IFNIQTI1NiBSU0E0MDk2IFRpbWVzdGFtcCBSZXNwb25k
# ZXIgMjAyNiAxMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAtnum8sn+
# zUr41JtMZbP9OMYw+HwJDpG5xkIu/lqcfNYmMX81YmsUiHLbh9ykpeWBGKTLhYBr
# AN9Tdg/QEzG32XcObmgIblnr0CoQ3WSAeDZ6nH6X6VkFyYkJw3QBJREwvm4UhLzS
# xmwPA7cFKRTEOMsmEEj6qJk/dqLEAL+oQYuOwE2UuiX1Vnul8YReIyWd4kgLn9gq
# 6LNXM0UplkR6jL/QHxmb6fMoGBJYbnaUI7XD6cKDpekK2SVMld4iDbzeHDtOaaxl
# dH5IxuNusQ69nd8/ZXEiB5Hbxj3RlK13cX1W4DlFXKdv/CEhM8Cj1vvlmvhNroyP
# dRGbbpBlgyf8Wdu5N6ByhFwURn0U6ozlPoxN22v+fviUhP+6DR547OZnpBMWDfei
# 1f5sVGwiiW/KQTWOK97g+4RJpPzPNV4VYMAwO2jM2Aty2QYPVmOQTJm0msuXnJrS
# bl2gf9JylpkJlWXqk1Q4LJsxz+TELoQCZIljbgvTJgoPU2R12ydv8i1UqL/adelA
# 0y7U9Pmmtbze9Xx3rtajC5SzQd1jgfwAwsa90v9YcSPdmeoyoBBA/27cCL237l5D
# TYYPDLQ4ON3OLTGWnvRb6jDrf/T75gMRfUzSLCBQfBusm9+mSWRlC/Df6S/e9Q8i
# 13CuhzOT2Jx+V/nlbXM4QoBwlUAhelwwJT0CAwEAAaOCAZUwggGRMAwGA1UdEwEB
# /wQCMAAwHQYDVR0OBBYEFBTJY4owLtRK+26U8+bjQH717M3iMB8GA1UdIwQYMBaA
# FO9vU0rp5AZ8esrikFb2L9RJ7MtOMA4GA1UdDwEB/wQEAwIHgDAWBgNVHSUBAf8E
# DDAKBggrBgEFBQcDCDCBlQYIKwYBBQUHAQEEgYgwgYUwJAYIKwYBBQUHMAGGGGh0
# dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNvbTBdBggrBgEFBQcwAoZRaHR0cDovL2NhY2Vy
# dHMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZEc0VGltZVN0YW1waW5nUlNB
# NDA5NlNIQTI1NjIwMjVDQTEuY3J0MF8GA1UdHwRYMFYwVKBSoFCGTmh0dHA6Ly9j
# cmwzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRHNFRpbWVTdGFtcGluZ1JT
# QTQwOTZTSEEyNTYyMDI1Q0ExLmNybDAgBgNVHSAEGTAXMAgGBmeBDAEEAjALBglg
# hkgBhv1sBwEwDQYJKoZIhvcNAQELBQADggIBAI3FOmEenVIK35msCYB+fShAsWvS
# YvLBItoNdAgQ2jIqrGsVsluXMJU/+mRebBc52s6lbKAvOVPXaizmKkMLLflEEKDZ
# Qx4CkS2t8aHPjkXha3hYZ010htFa3dhNgmalH5vuWvh3tTCf4frTS7gPtGc4Z/xa
# PhQ2AB1mR8eEe/WbH0RWHvVIl6VwQ3+g5FKNfN2N/DWJkf13w2H+2GfqEfbd35Ww
# 8CvoYBjLNIDTadcPWdgsjsiOaK/7EsKJgLjUNIVgvcaFOLLQ/GlrA+0ZHJoFUbOr
# 5SJN8zykPspXIXlpDJY/gqFUZRROeab9GVgmhbdOJcD/63RhxPahFUGbckRONqMe
# 6DYAv6/mOG0pWd3cPStsdcS7buj5DyniwRY8yooMH6ptx5vpP/pZzBPBeZD2U4Is
# thyxB5Jaa8qrOkB5z160TXiM5ADMspZ0TfD9MJoq0tFpFPssKRFhWeEDYPvcUuN7
# U7lvcdHl4ezQ3NT/7Ffs1sR1yh/LRbdZ3B3Vc6q2WmD8mDC0p9kzl2o73iVtS946
# IkEj7FkRsZGww1teYxERROC745xrtjvcw9ZyyUjHZWGRIpJeMNsPquCDf0fkyHtB
# +J4AiNZqCQk23rxh+KbpyMTNVKItJ5l92Svl20U9NbqMBOVYl1h54NEYLJq1/xHW
# FKPNK903zJZA9P2DMIIGtDCCBJygAwIBAgIQDcesVwX/IZkuQEMiDDpJhjANBgkq
# hkiG9w0BAQsFADBiMQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5j
# MRkwFwYDVQQLExB3d3cuZGlnaWNlcnQuY29tMSEwHwYDVQQDExhEaWdpQ2VydCBU
# cnVzdGVkIFJvb3QgRzQwHhcNMjUwNTA3MDAwMDAwWhcNMzgwMTE0MjM1OTU5WjBp
# MQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMT
# OERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2
# IDIwMjUgQ0ExMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAtHgx0wqY
# QXK+PEbAHKx126NGaHS0URedTa2NDZS1mZaDLFTtQ2oRjzUXMmxCqvkbsDpz4aH+
# qbxeLho8I6jY3xL1IusLopuW2qftJYJaDNs1+JH7Z+QdSKWM06qchUP+AbdJgMQB
# 3h2DZ0Mal5kYp77jYMVQXSZH++0trj6Ao+xh/AS7sQRuQL37QXbDhAktVJMQbzIB
# HYJBYgzWIjk8eDrYhXDEpKk7RdoX0M980EpLtlrNyHw0Xm+nt5pnYJU3Gmq6bNMI
# 1I7Gb5IBZK4ivbVCiZv7PNBYqHEpNVWC2ZQ8BbfnFRQVESYOszFI2Wv82wnJRfN2
# 0VRS3hpLgIR4hjzL0hpoYGk81coWJ+KdPvMvaB0WkE/2qHxJ0ucS638ZxqU14lDn
# ki7CcoKCz6eum5A19WZQHkqUJfdkDjHkccpL6uoG8pbF0LJAQQZxst7VvwDDjAmS
# FTUms+wV/FbWBqi7fTJnjq3hj0XbQcd8hjj/q8d6ylgxCZSKi17yVp2NL+cnT6To
# y+rN+nM8M7LnLqCrO2JP3oW//1sfuZDKiDEb1AQ8es9Xr/u6bDTnYCTKIsDq1Btm
# XUqEG1NqzJKS4kOmxkYp2WyODi7vQTCBZtVFJfVZ3j7OgWmnhFr4yUozZtqgPrHR
# VHhGNKlYzyjlroPxul+bgIspzOwbtmsgY1MCAwEAAaOCAV0wggFZMBIGA1UdEwEB
# /wQIMAYBAf8CAQAwHQYDVR0OBBYEFO9vU0rp5AZ8esrikFb2L9RJ7MtOMB8GA1Ud
# IwQYMBaAFOzX44LScV1kTN8uZz/nupiuHA9PMA4GA1UdDwEB/wQEAwIBhjATBgNV
# HSUEDDAKBggrBgEFBQcDCDB3BggrBgEFBQcBAQRrMGkwJAYIKwYBBQUHMAGGGGh0
# dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNvbTBBBggrBgEFBQcwAoY1aHR0cDovL2NhY2Vy
# dHMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZFJvb3RHNC5jcnQwQwYDVR0f
# BDwwOjA4oDagNIYyaHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1
# c3RlZFJvb3RHNC5jcmwwIAYDVR0gBBkwFzAIBgZngQwBBAIwCwYJYIZIAYb9bAcB
# MA0GCSqGSIb3DQEBCwUAA4ICAQAXzvsWgBz+Bz0RdnEwvb4LyLU0pn/N0IfFiBow
# f0/Dm1wGc/Do7oVMY2mhXZXjDNJQa8j00DNqhCT3t+s8G0iP5kvN2n7Jd2E4/iEI
# UBO41P5F448rSYJ59Ib61eoalhnd6ywFLerycvZTAz40y8S4F3/a+Z1jEMK/DMm/
# axFSgoR8n6c3nuZB9BfBwAQYK9FHaoq2e26MHvVY9gCDA/JYsq7pGdogP8HRtrYf
# ctSLANEBfHU16r3J05qX3kId+ZOczgj5kjatVB+NdADVZKON/gnZruMvNYY2o1f4
# MXRJDMdTSlOLh0HCn2cQLwQCqjFbqrXuvTPSegOOzr4EWj7PtspIHBldNE2K9i69
# 7cvaiIo2p61Ed2p8xMJb82Yosn0z4y25xUbI7GIN/TpVfHIqQ6Ku/qjTY6hc3hsX
# MrS+U0yy+GWqAXam4ToWd2UQ1KYT70kZjE4YtL8Pbzg0c1ugMZyZZd/BdHLiRu7h
# AWE6bTEm4XYRkA6Tl4KSFLFk43esaUeqGkH/wyW4N7OigizwJWeukcyIPbAvjSab
# nf7+Pu0VrFgoiovRDiyx3zEdmcif/sYQsfch28bZeUz2rtY/9TCA6TD8dC3JE3rY
# krhLULy7Dc90G6e8BlqmyIjlgp2+VqsS9/wQD7yFylIz0scmbKvFoW2jNrbM1pD2
# T7m3XDCCBY0wggR1oAMCAQICEA6bGI750C3n79tQ4ghAGFowDQYJKoZIhvcNAQEM
# BQAwZTELMAkGA1UEBhMCVVMxFTATBgNVBAoTDERpZ2lDZXJ0IEluYzEZMBcGA1UE
# CxMQd3d3LmRpZ2ljZXJ0LmNvbTEkMCIGA1UEAxMbRGlnaUNlcnQgQXNzdXJlZCBJ
# RCBSb290IENBMB4XDTIyMDgwMTAwMDAwMFoXDTMxMTEwOTIzNTk1OVowYjELMAkG
# A1UEBhMCVVMxFTATBgNVBAoTDERpZ2lDZXJ0IEluYzEZMBcGA1UECxMQd3d3LmRp
# Z2ljZXJ0LmNvbTEhMB8GA1UEAxMYRGlnaUNlcnQgVHJ1c3RlZCBSb290IEc0MIIC
# IjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAv+aQc2jeu+RdSjwwIjBpM+zC
# pyUuySE98orYWcLhKac9WKt2ms2uexuEDcQwH/MbpDgW61bGl20dq7J58soR0uRf
# 1gU8Ug9SH8aeFaV+vp+pVxZZVXKvaJNwwrK6dZlqczKU0RBEEC7fgvMHhOZ0O21x
# 4i0MG+4g1ckgHWMpLc7sXk7Ik/ghYZs06wXGXuxbGrzryc/NrDRAX7F6Zu53yEio
# ZldXn1RYjgwrt0+nMNlW7sp7XeOtyU9e5TXnMcvak17cjo+A2raRmECQecN4x7ax
# xLVqGDgDEI3Y1DekLgV9iPWCPhCRcKtVgkEy19sEcypukQF8IUzUvK4bA3VdeGbZ
# OjFEmjNAvwjXWkmkwuapoGfdpCe8oU85tRFYF/ckXEaPZPfBaYh2mHY9WV1CdoeJ
# l2l6SPDgohIbZpp0yt5LHucOY67m1O+SkjqePdwA5EUlibaaRBkrfsCUtNJhbesz
# 2cXfSwQAzH0clcOP9yGyshG3u3/y1YxwLEFgqrFjGESVGnZifvaAsPvoZKYz0YkH
# 4b235kOkGLimdwHhD5QMIR2yVCkliWzlDlJRR3S+Jqy2QXXeeqxfjT/JvNNBERJb
# 5RBQ6zHFynIWIgnffEx1P2PsIV/EIFFrb7GrhotPwtZFX50g/KEexcCPorF+CiaZ
# 9eRpL5gdLfXZqbId5RsCAwEAAaOCATowggE2MA8GA1UdEwEB/wQFMAMBAf8wHQYD
# VR0OBBYEFOzX44LScV1kTN8uZz/nupiuHA9PMB8GA1UdIwQYMBaAFEXroq/0ksuC
# MS1Ri6enIZ3zbcgPMA4GA1UdDwEB/wQEAwIBhjB5BggrBgEFBQcBAQRtMGswJAYI
# KwYBBQUHMAGGGGh0dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNvbTBDBggrBgEFBQcwAoY3
# aHR0cDovL2NhY2VydHMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0QXNzdXJlZElEUm9v
# dENBLmNydDBFBgNVHR8EPjA8MDqgOKA2hjRodHRwOi8vY3JsMy5kaWdpY2VydC5j
# b20vRGlnaUNlcnRBc3N1cmVkSURSb290Q0EuY3JsMBEGA1UdIAQKMAgwBgYEVR0g
# ADANBgkqhkiG9w0BAQwFAAOCAQEAcKC/Q1xV5zhfoKN0Gz22Ftf3v1cHvZqsoYcs
# 7IVeqRq7IviHGmlUIu2kiHdtvRoU9BNKei8ttzjv9P+Aufih9/Jy3iS8UgPITtAq
# 3votVs/59PesMHqai7Je1M/RQ0SbQyHrlnKhSLSZy51PpwYDE3cnRNTnf+hZqPC/
# Lwum6fI0POz3A8eHqNJMQBk1RmppVLC4oVaO7KTVPeix3P0c2PR3WlxUjG/voVA9
# /HYJaISfb8rbII01YBwCA8sgsKxYoA5AY8WYIsGyWfVVa88nq2x2zm8jLfR+cWoj
# ayL/ErhULSd+2DrZ8LaHlv1b0VysGMNNn3O3AamfV6peKOK5lDGCA3wwggN4AgEB
# MH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYD
# VQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNI
# QTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTANBglghkgBZQMEAgEFAKCB
# 0TAaBgkqhkiG9w0BCQMxDQYLKoZIhvcNAQkQAQQwHAYJKoZIhvcNAQkFMQ8XDTI2
# MTIyODEzNDE1M1owKwYLKoZIhvcNAQkQAgwxHDAaMBgwFgQUUdmr2gNJc9hPQmas
# pIJI5rNpxDkwLwYJKoZIhvcNAQkEMSIEINO1mMPkFkPMeqMY7sQkTBtUH7ZoRKTg
# x225suPTuv6sMDcGCyqGSIb3DQEJEAIvMSgwJjAkMCIEIC2gnaf0Ex+f5y22xebp
# yWVnVa8EPx6nQswNISDhQev8MA0GCSqGSIb3DQEBAQUABIICAICB189+onv60wQ3
# PygoyfIsXhxVkMhlKNpzBN5fMbG5RQF3TSsH+6a0kdrSGkY/Sn4IA84Uzm/oQuVU
# UAY1S3AfNaUoth8QVPRwNJKjyBdCRoTOAGxik3sKDyqDz9+0pMcVaHr721KF8sZv
# wiVknWibZAp1bfTWNeN84ozEDTU/5Reag4k7ke6XyEmbnyrKwxy5Vflkp7WMkY7W
# OV9hRmoEmXBbf2gnzgxW3V31/7NQi5hGVrnnZVgf96wxksOGqNzlI3DQsPeYJNQQ
# CUQHP2FpvmAD+WFp3G2IPsLdXQkqVu5QNQh+yJ68ztW8cGfNKr7++XhAe0uPhMj/
# eyJrG+Ke+c6Zlt6j3zj7zabpWD/aBR/ttA3s0q4MIGDyacB/Ltt0KKlWnuEbL5TR
# MPU7S8EpHgzPvCv7nvVjBLQNMzKj9F7RJ1hTGJlhJEzTTCPIE33KuYmrQWPIKtGJ
# ywtzgC1w7zeUag4DOMtL3MzLQhQkWryG46aEUa9bceqd27H2Ja81YPTif22jcbey
# u2XwDxEn3JQH2sh0YiTLDMS9fEXR1oO2ClEzXxblsajUycsnlnxXP2JseR8xJ7Us
# CsUaXOTmuMcV3Cab29AZd+iWoUJW37EmwvmUOHwFtKw0xidUDs2MJfj852Z1YD0i
# hljkcXoodEbayGOBRQgXGngmoJIv
# SIG # End signature block
