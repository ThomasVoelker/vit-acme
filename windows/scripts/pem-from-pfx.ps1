<#
.SYNOPSIS
    PEM-Dateien aus einer PFX erzeugen (Hilfsskript für vit-acme.ps1).

.DESCRIPTION
    Kennwort der PFX in der Umgebungsvariablen VITACME_PFXPASS.
    Erzeugt im Zielverzeichnis:
      key-pkcs1.pem  privater Schlüssel, PKCS#1 (RSA) bzw. SEC1 (EC)   (openssl)
      key-pkcs8.pem  privater Schlüssel, PKCS#8                         (openssl)
      cert.pem       Serverzertifikat
      chain.pem      Zwischenzertifikate, geordnet ab dem Aussteller des Serverzertifikats, ohne Root
      fullchain.pem  cert.pem + chain.pem
#>
param(
    [Parameter(Mandatory = $true)][string]$PfxFile,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [string]$OpenSsl = 'openssl.exe'
)

$ErrorActionPreference = 'Stop'
$utf8 = New-Object System.Text.UTF8Encoding $false

function ConvertTo-Pem([byte[]]$Der) {
    $b64 = [Convert]::ToBase64String($Der)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("-----BEGIN CERTIFICATE-----`n")
    for ($i = 0; $i -lt $b64.Length; $i += 64) {
        [void]$sb.Append($b64.Substring($i, [Math]::Min(64, $b64.Length - $i))).Append("`n")
    }
    [void]$sb.Append("-----END CERTIFICATE-----`n")
    $sb.ToString()
}

function Invoke-OpenSsl([string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    & $OpenSsl @Arguments 2>$null | Out-Null
    $LASTEXITCODE
}

if ($null -eq $env:VITACME_PFXPASS) { throw 'VITACME_PFXPASS nicht gesetzt' }
if (-not (Test-Path -LiteralPath $OutDir -PathType Container)) { throw "Zielverzeichnis fehlt: $OutDir" }

# Privater Schlüssel (openssl, bei Bedarf mit -legacy)
$raw = Join-Path $OutDir 'key.raw'
$read = @('-in', $PfxFile, '-nocerts', '-nodes', '-nomacver', '-passin', 'env:VITACME_PFXPASS', '-out', $raw)
if ((Invoke-OpenSsl (@('pkcs12') + $read)) -ne 0 -and (Invoke-OpenSsl (@('pkcs12', '-legacy') + $read)) -ne 0) {
    throw "Schlüssel aus $PfxFile nicht lesbar (Kennwort?)"
}
try {
    if ((Invoke-OpenSsl @('pkey', '-in', $raw, '-out', (Join-Path $OutDir 'key-pkcs8.pem'))) -ne 0) { throw 'PKCS#8-Konvertierung fehlgeschlagen' }
    if ((Invoke-OpenSsl @('pkey', '-in', $raw, '-traditional', '-out', (Join-Path $OutDir 'key-pkcs1.pem'))) -ne 0) { throw 'PKCS#1-Konvertierung fehlgeschlagen' }
}
finally {
    Remove-Item -LiteralPath $raw -Force -ErrorAction SilentlyContinue
}

# Zertifikate (.NET)
$flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet
if ([Enum]::GetNames([Security.Cryptography.X509Certificates.X509KeyStorageFlags]) -contains 'EphemeralKeySet') {
    $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]'EphemeralKeySet'
}
$col = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
$col.Import($PfxFile, $env:VITACME_PFXPASS, $flags)
try {
    $leaf = @($col | Where-Object { $_.HasPrivateKey })
    if ($leaf.Count -ne 1) { throw "PFX enthält kein eindeutiges Zertifikat mit privatem Schlüssel: $PfxFile" }
    $leaf = $leaf[0]

    # Kette ab dem Aussteller des Serverzertifikats ordnen, selbstsignierte Zertifikate (Root) auslassen
    $cas = @($col | Where-Object { -not $_.HasPrivateKey -and $_.Subject -ne $_.Issuer })
    $chain = @()
    $issuer = $leaf.Issuer
    for ($n = 0; $n -lt 10; $n++) {
        $next = $cas | Where-Object { $_.Subject -eq $issuer -and $chain -notcontains $_ } | Select-Object -First 1
        if (-not $next) { break }
        $chain += $next
        $issuer = $next.Issuer
    }

    $certPem = ConvertTo-Pem $leaf.RawData
    $chainPem = ($chain | ForEach-Object { ConvertTo-Pem $_.RawData }) -join ''
    [IO.File]::WriteAllText((Join-Path $OutDir 'cert.pem'), $certPem, $utf8)
    [IO.File]::WriteAllText((Join-Path $OutDir 'chain.pem'), $chainPem, $utf8)
    [IO.File]::WriteAllText((Join-Path $OutDir 'fullchain.pem'), $certPem + $chainPem, $utf8)
}
finally {
    foreach ($c in $col) { $c.Reset() }
}

# SIG # Begin signature block
# MIIqIQYJKoZIhvcNAQcCoIIqEjCCKg4CAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCrYwmaXgtkAios
# y9ogZlyIp62xHs5z8ogeAhhRfvHEv6CCDugwggboMIIE0KADAgECAhB3vQ4Ft1kL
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
# sZMxghqPMIIaiwIBATBsMFwxCzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9iYWxT
# aWduIG52LXNhMTIwMAYDVQQDEylHbG9iYWxTaWduIEdDQyBSNDUgRVYgQ29kZVNp
# Z25pbmcgQ0EgMjAyMAIMSUNa4GrYuVtIunbCMA0GCWCGSAFlAwQCAQUAoHwwEAYK
# KwYBBAGCNwIBDDECMAAwGQYJKoZIhvcNAQkDMQwGCisGAQQBgjcCAQQwHAYKKwYB
# BAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIOQYpM6JY2mh
# qPhx/4Iz4+GGW/7mpepY8jvHMYuD2o5+MA0GCSqGSIb3DQEBAQUABIICAEX0nE6O
# c+iYh+TGasfC9ZJtNJHeZ1yBL7cZpa3MxRo53dmHvE/62FI3N21JESiuEgHo8R/F
# kv12GP7L5Wyfw4uBI+tp8S8UbAHZ5Ym8eCd/NFqpdtkD8rvvUCnEISXqOY6S7rF8
# ezKNb8t71VQ+NPdgdmVJ1coMfW7Dz6OD3x/Ym2z5ZlA7Z7iGRBc+eK/jsVzlMB22
# SspiCya7fm53/cFCImTc4mX9Uer1XLhqE9a64kIbz05VrAyKYZUpGgsuJgXGmCYw
# fNyzmVO4HT2eJVicnfzsrPa2ApThLv3GW79qqv1ENbkYVuH5MTIXkVH4376Orefg
# gI4sdPh5dM+bsH5EUDtX+CVORbWYejR7+x8Bk/yLpUWbhqaRyJyD9FmMAtlXD3YE
# WnyD0irfD/KkNTpE5cUv9YIxKHb/rH7hLNV6MR17QkMWtOTiCo7PlvBGtCau5ByA
# 5hEaztfZy+pc1kWtBsYS+htLFeuhLgvWTVO36d7DC7qeUtZGUEUpJ7z93mq7Xi7w
# iFjHAKOtaVZpcPUB0XV7G/plfEpZHxakT/za+C0vEzeTMQxuEudQjLHcl+wJxkzs
# 0BOkASzsd/U6u1Ll02N1uk4Ca8F2m+pJLHkNK7vy/6cOK6GoDG+oSSfp4sRMOhDk
# uEOTEqu3ebm62kovu5ayMsfwiCk0MxogbzEfoYIXdjCCF3IGCisGAQQBgjcDAwEx
# ghdiMIIXXgYJKoZIhvcNAQcCoIIXTzCCF0sCAQMxDzANBglghkgBZQMEAgEFADB3
# BgsqhkiG9w0BCRABBKBoBGYwZAIBAQYJYIZIAYb9bAcBMDEwDQYJYIZIAWUDBAIB
# BQAEIFOMMo3mxN2YV1frO8/oqABQCAajFVd+GD3cy3nmlVfyAhA97Z0qvb2VxKK6
# 26+XekxmGA8yMDI2MTIyODEzNTMwNlqgghM6MIIG7TCCBNWgAwIBAgIQCE/cM09+
# RU7bww+P+ZIYNTANBgkqhkiG9w0BAQsFADBpMQswCQYDVQQGEwJVUzEXMBUGA1UE
# ChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRydXN0ZWQgRzQg
# VGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExMB4XDTI2MDgwNTAw
# MDAwMFoXDTM3MTEwNDIzNTk1OVowYzELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRp
# Z2lDZXJ0LCBJbmMuMTswOQYDVQQDEzJEaWdpQ2VydCBTSEEyNTYgUlNBNDA5NiBU
# aW1lc3RhbXAgUmVzcG9uZGVyIDIwMjYgMTCCAiIwDQYJKoZIhvcNAQEBBQADggIP
# ADCCAgoCggIBALZ7pvLJ/s1K+NSbTGWz/TjGMPh8CQ6RucZCLv5anHzWJjF/NWJr
# FIhy24fcpKXlgRiky4WAawDfU3YP0BMxt9l3Dm5oCG5Z69AqEN1kgHg2epx+l+lZ
# BcmJCcN0ASURML5uFIS80sZsDwO3BSkUxDjLJhBI+qiZP3aixAC/qEGLjsBNlLol
# 9VZ7pfGEXiMlneJIC5/YKuizVzNFKZZEeoy/0B8Zm+nzKBgSWG52lCO1w+nCg6Xp
# CtklTJXeIg283hw7TmmsZXR+SMbjbrEOvZ3fP2VxIgeR28Y90ZStd3F9VuA5RVyn
# b/whITPAo9b75Zr4Ta6Mj3URm26QZYMn/FnbuTegcoRcFEZ9FOqM5T6MTdtr/n74
# lIT/ug0eeOzmZ6QTFg33otX+bFRsIolvykE1jive4PuESaT8zzVeFWDAMDtozNgL
# ctkGD1ZjkEyZtJrLl5ya0m5doH/ScpaZCZVl6pNUOCybMc/kxC6EAmSJY24L0yYK
# D1Nkddsnb/ItVKi/2nXpQNMu1PT5prW83vV8d67WowuUs0HdY4H8AMLGvdL/WHEj
# 3ZnqMqAQQP9u3Ai9t+5eQ02GDwy0ODjdzi0xlp70W+ow63/0++YDEX1M0iwgUHwb
# rJvfpklkZQvw3+kv3vUPItdwroczk9icflf55W1zOEKAcJVAIXpcMCU9AgMBAAGj
# ggGVMIIBkTAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBQUyWOKMC7USvtulPPm40B+
# 9ezN4jAfBgNVHSMEGDAWgBTvb1NK6eQGfHrK4pBW9i/USezLTjAOBgNVHQ8BAf8E
# BAMCB4AwFgYDVR0lAQH/BAwwCgYIKwYBBQUHAwgwgZUGCCsGAQUFBwEBBIGIMIGF
# MCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdpY2VydC5jb20wXQYIKwYBBQUH
# MAKGUWh0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRH
# NFRpbWVTdGFtcGluZ1JTQTQwOTZTSEEyNTYyMDI1Q0ExLmNydDBfBgNVHR8EWDBW
# MFSgUqBQhk5odHRwOi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVk
# RzRUaW1lU3RhbXBpbmdSU0E0MDk2U0hBMjU2MjAyNUNBMS5jcmwwIAYDVR0gBBkw
# FzAIBgZngQwBBAIwCwYJYIZIAYb9bAcBMA0GCSqGSIb3DQEBCwUAA4ICAQCNxTph
# Hp1SCt+ZrAmAfn0oQLFr0mLywSLaDXQIENoyKqxrFbJblzCVP/pkXmwXOdrOpWyg
# LzlT12os5ipDCy35RBCg2UMeApEtrfGhz45F4Wt4WGdNdIbRWt3YTYJmpR+b7lr4
# d7Uwn+H600u4D7RnOGf8Wj4UNgAdZkfHhHv1mx9EVh71SJelcEN/oORSjXzdjfw1
# iZH9d8Nh/thn6hH23d+VsPAr6GAYyzSA02nXD1nYLI7Ijmiv+xLCiYC41DSFYL3G
# hTiy0PxpawPtGRyaBVGzq+UiTfM8pD7KVyF5aQyWP4KhVGUUTnmm/RlYJoW3TiXA
# /+t0YcT2oRVBm3JETjajHug2AL+v5jhtKVnd3D0rbHXEu27o+Q8p4sEWPMqKDB+q
# bceb6T/6WcwTwXmQ9lOCLLYcsQeSWmvKqzpAec9etE14jOQAzLKWdE3w/TCaKtLR
# aRT7LCkRYVnhA2D73FLje1O5b3HR5eHs0NzU/+xX7NbEdcofy0W3Wdwd1XOqtlpg
# /JgwtKfZM5dqO94lbUveOiJBI+xZEbGRsMNbXmMREUTgu+Oca7Y73MPWcslIx2Vh
# kSKSXjDbD6rgg39H5Mh7QfieAIjWagkJNt68Yfim6cjEzVSiLSeZfdkr5dtFPTW6
# jATlWJdYeeDRGCyatf8R1hSjzSvdN8yWQPT9gzCCBrQwggScoAMCAQICEA3HrFcF
# /yGZLkBDIgw6SYYwDQYJKoZIhvcNAQELBQAwYjELMAkGA1UEBhMCVVMxFTATBgNV
# BAoTDERpZ2lDZXJ0IEluYzEZMBcGA1UECxMQd3d3LmRpZ2ljZXJ0LmNvbTEhMB8G
# A1UEAxMYRGlnaUNlcnQgVHJ1c3RlZCBSb290IEc0MB4XDTI1MDUwNzAwMDAwMFoX
# DTM4MDExNDIzNTk1OVowaTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0
# LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFtcGlu
# ZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMTCCAiIwDQYJKoZIhvcNAQEBBQADggIP
# ADCCAgoCggIBALR4MdMKmEFyvjxGwBysddujRmh0tFEXnU2tjQ2UtZmWgyxU7UNq
# EY81FzJsQqr5G7A6c+Gh/qm8Xi4aPCOo2N8S9SLrC6Kbltqn7SWCWgzbNfiR+2fk
# HUiljNOqnIVD/gG3SYDEAd4dg2dDGpeZGKe+42DFUF0mR/vtLa4+gKPsYfwEu7EE
# bkC9+0F2w4QJLVSTEG8yAR2CQWIM1iI5PHg62IVwxKSpO0XaF9DPfNBKS7Zazch8
# NF5vp7eaZ2CVNxpqumzTCNSOxm+SAWSuIr21Qomb+zzQWKhxKTVVgtmUPAW35xUU
# FREmDrMxSNlr/NsJyUXzdtFUUt4aS4CEeIY8y9IaaGBpPNXKFifinT7zL2gdFpBP
# 9qh8SdLnEut/GcalNeJQ55IuwnKCgs+nrpuQNfVmUB5KlCX3ZA4x5HHKS+rqBvKW
# xdCyQEEGcbLe1b8Aw4wJkhU1JrPsFfxW1gaou30yZ46t4Y9F20HHfIY4/6vHespY
# MQmUiote8ladjS/nJ0+k6MvqzfpzPDOy5y6gqztiT96Fv/9bH7mQyogxG9QEPHrP
# V6/7umw052AkyiLA6tQbZl1KhBtTasySkuJDpsZGKdlsjg4u70EwgWbVRSX1Wd4+
# zoFpp4Ra+MlKM2baoD6x0VR4RjSpWM8o5a6D8bpfm4CLKczsG7ZrIGNTAgMBAAGj
# ggFdMIIBWTASBgNVHRMBAf8ECDAGAQH/AgEAMB0GA1UdDgQWBBTvb1NK6eQGfHrK
# 4pBW9i/USezLTjAfBgNVHSMEGDAWgBTs1+OC0nFdZEzfLmc/57qYrhwPTzAOBgNV
# HQ8BAf8EBAMCAYYwEwYDVR0lBAwwCgYIKwYBBQUHAwgwdwYIKwYBBQUHAQEEazBp
# MCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdpY2VydC5jb20wQQYIKwYBBQUH
# MAKGNWh0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRS
# b290RzQuY3J0MEMGA1UdHwQ8MDowOKA2oDSGMmh0dHA6Ly9jcmwzLmRpZ2ljZXJ0
# LmNvbS9EaWdpQ2VydFRydXN0ZWRSb290RzQuY3JsMCAGA1UdIAQZMBcwCAYGZ4EM
# AQQCMAsGCWCGSAGG/WwHATANBgkqhkiG9w0BAQsFAAOCAgEAF877FoAc/gc9EXZx
# ML2+C8i1NKZ/zdCHxYgaMH9Pw5tcBnPw6O6FTGNpoV2V4wzSUGvI9NAzaoQk97fr
# PBtIj+ZLzdp+yXdhOP4hCFATuNT+ReOPK0mCefSG+tXqGpYZ3essBS3q8nL2UwM+
# NMvEuBd/2vmdYxDCvwzJv2sRUoKEfJ+nN57mQfQXwcAEGCvRR2qKtntujB71WPYA
# gwPyWLKu6RnaID/B0ba2H3LUiwDRAXx1Neq9ydOal95CHfmTnM4I+ZI2rVQfjXQA
# 1WSjjf4J2a7jLzWGNqNX+DF0SQzHU0pTi4dBwp9nEC8EAqoxW6q17r0z0noDjs6+
# BFo+z7bKSBwZXTRNivYuve3L2oiKNqetRHdqfMTCW/NmKLJ9M+MtucVGyOxiDf06
# VXxyKkOirv6o02OoXN4bFzK0vlNMsvhlqgF2puE6FndlENSmE+9JGYxOGLS/D284
# NHNboDGcmWXfwXRy4kbu4QFhOm0xJuF2EZAOk5eCkhSxZON3rGlHqhpB/8MluDez
# ooIs8CVnrpHMiD2wL40mm53+/j7tFaxYKIqL0Q4ssd8xHZnIn/7GELH3IdvG2XlM
# 9q7WP/UwgOkw/HQtyRN62JK4S1C8uw3PdBunvAZapsiI5YKdvlarEvf8EA+8hcpS
# M9LHJmyrxaFtoza2zNaQ9k+5t1wwggWNMIIEdaADAgECAhAOmxiO+dAt5+/bUOII
# QBhaMA0GCSqGSIb3DQEBDAUAMGUxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdp
# Q2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xJDAiBgNVBAMTG0Rp
# Z2lDZXJ0IEFzc3VyZWQgSUQgUm9vdCBDQTAeFw0yMjA4MDEwMDAwMDBaFw0zMTEx
# MDkyMzU5NTlaMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMx
# GTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lDZXJ0IFRy
# dXN0ZWQgUm9vdCBHNDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAL/m
# kHNo3rvkXUo8MCIwaTPswqclLskhPfKK2FnC4SmnPVirdprNrnsbhA3EMB/zG6Q4
# FutWxpdtHauyefLKEdLkX9YFPFIPUh/GnhWlfr6fqVcWWVVyr2iTcMKyunWZanMy
# lNEQRBAu34LzB4TmdDttceItDBvuINXJIB1jKS3O7F5OyJP4IWGbNOsFxl7sWxq8
# 68nPzaw0QF+xembud8hIqGZXV59UWI4MK7dPpzDZVu7Ke13jrclPXuU15zHL2pNe
# 3I6PgNq2kZhAkHnDeMe2scS1ahg4AxCN2NQ3pC4FfYj1gj4QkXCrVYJBMtfbBHMq
# bpEBfCFM1LyuGwN1XXhm2ToxRJozQL8I11pJpMLmqaBn3aQnvKFPObURWBf3JFxG
# j2T3wWmIdph2PVldQnaHiZdpekjw4KISG2aadMreSx7nDmOu5tTvkpI6nj3cAORF
# JYm2mkQZK37AlLTSYW3rM9nF30sEAMx9HJXDj/chsrIRt7t/8tWMcCxBYKqxYxhE
# lRp2Yn72gLD76GSmM9GJB+G9t+ZDpBi4pncB4Q+UDCEdslQpJYls5Q5SUUd0vias
# tkF13nqsX40/ybzTQRESW+UQUOsxxcpyFiIJ33xMdT9j7CFfxCBRa2+xq4aLT8LW
# RV+dIPyhHsXAj6KxfgommfXkaS+YHS312amyHeUbAgMBAAGjggE6MIIBNjAPBgNV
# HRMBAf8EBTADAQH/MB0GA1UdDgQWBBTs1+OC0nFdZEzfLmc/57qYrhwPTzAfBgNV
# HSMEGDAWgBRF66Kv9JLLgjEtUYunpyGd823IDzAOBgNVHQ8BAf8EBAMCAYYweQYI
# KwYBBQUHAQEEbTBrMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdpY2VydC5j
# b20wQwYIKwYBBQUHMAKGN2h0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdp
# Q2VydEFzc3VyZWRJRFJvb3RDQS5jcnQwRQYDVR0fBD4wPDA6oDigNoY0aHR0cDov
# L2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0QXNzdXJlZElEUm9vdENBLmNybDAR
# BgNVHSAECjAIMAYGBFUdIAAwDQYJKoZIhvcNAQEMBQADggEBAHCgv0NcVec4X6Cj
# dBs9thbX979XB72arKGHLOyFXqkauyL4hxppVCLtpIh3bb0aFPQTSnovLbc47/T/
# gLn4offyct4kvFIDyE7QKt76LVbP+fT3rDB6mouyXtTP0UNEm0Mh65ZyoUi0mcud
# T6cGAxN3J0TU53/oWajwvy8LpunyNDzs9wPHh6jSTEAZNUZqaVSwuKFWjuyk1T3o
# sdz9HNj0d1pcVIxv76FQPfx2CWiEn2/K2yCNNWAcAgPLILCsWKAOQGPFmCLBsln1
# VWvPJ6tsds5vIy30fnFqI2si/xK4VC0nftg62fC2h5b9W9FcrBjDTZ9ztwGpn1eq
# XijiuZQxggN8MIIDeAIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCggdEwGgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEEMBwG
# CSqGSIb3DQEJBTEPFw0yNjEyMjgxMzUzMDZaMCsGCyqGSIb3DQEJEAIMMRwwGjAY
# MBYEFFHZq9oDSXPYT0JmrKSCSOazacQ5MC8GCSqGSIb3DQEJBDEiBCCUPbesu2MI
# l6AVkSX6C0XXT7CORXYo17anc3mON7OqvDA3BgsqhkiG9w0BCRACLzEoMCYwJDAi
# BCAtoJ2n9BMfn+cttsXm6cllZ1WvBD8ep0LMDSEg4UHr/DANBgkqhkiG9w0BAQEF
# AASCAgAXiGs+p9opVBm+CkM0KlqBvefkyvx/6El/cww09YOQsqi51ss2F43QDEgE
# nS/c+Rm/HGhZUc1mNgSvpDUyR/qkyqv6hcTK6y2qAWmw1MpHOsbjcye6n6ZmzP8Q
# gWGDPWPf7AUz+Y9oWSng+7AkReV0TNAQoBnTvTnvyAnEk3aSvo/yMy8kkN+ohfYx
# taOobJBfDRWy6kyw2p3XtCCbq8qq3HpCkxDXq1gQo5yq2E+x3q9zs7jGuUe5Pit9
# d1w5LjTEjfry6HbG50y28jnogvAN2ryqZ6mGzOVElPpUY0CPWZpCnVlei1DUkDUO
# Kkel1/Yy5kUIrbkE5qtCEMeB0Ib8PT74bfLyyMFDEK3gRhjm+aHN7xU+wP0MH+Lm
# 4TsUqe5hgSBVn4TYWlft0iygQIVAvfFNTaEpvrd7ACHa5hBUSd7ckTaBlB2AOsV7
# 3HL37nSL7Sh5O0dmXI3SokjWUQTQvLi7m2lQ0cZlrSC0n5YUjAyDOAzsl3/XoceH
# gJi8xJWTJFcy09DoAxNDDRUkdS4P8NPgaHP0xcVTMGMH6I/PD9Plyvq3icw3NvsD
# q4HFSyRog9xDc4F8DVSwGju83s8MXILzJWI3bl9wVwU53PjHuPRD+8aS4V/3x5U/
# ZnbT0TfgdFEQgSQ+5WyhoejWL09aGoxh/d25wGTUhwgIjQ5iQg==
# SIG # End signature block
