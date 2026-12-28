<#
.SYNOPSIS
    IIS-HTTPS-Bindungen auf ein neues Zertifikat umstellen (Processing-Skript für vit-acme).

.DESCRIPTION
    Umgestellt werden HTTPS-Bindungen, die
      - das alte Zertifikat verwenden oder
      - deren Hostname im neuen Zertifikat enthalten ist oder
      - zu einer der angegebenen Sites gehören (kommagetrennt; nötig, wenn bisher kein Zertifikat gebunden war).
    Das Zertifikat muss bereits im Zertifikatsspeicher des Computers liegen (importPFX.ps1).
    Das alte Zertifikat bleibt im Speicher; entfernen mit removeOldCert.ps1 als letztem Skript.
    Ein Neustart von IIS ist für den Zertifikatswechsel nicht nötig.

.EXAMPLE
    args: {CertThumbprint} {OldCertThumbprint} 'Default Web Site'
#>
param(
    [Parameter(Mandatory = $true, Position = 0)][string]$NewThumbprint,
    [Parameter(Position = 1)][string]$OldThumbprint = '',
    [Parameter(Position = 2)][string]$Sites = ''
)

$ErrorActionPreference = 'Stop'
$NewThumbprint = $NewThumbprint.Replace(' ', '').ToUpperInvariant()
$OldThumbprint = $OldThumbprint.Replace(' ', '').ToUpperInvariant()
$siteNames = @($Sites.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })

# Zertifikat suchen, Speicher My bevorzugen
$cert = Get-ChildItem -Path Cert:\LocalMachine -Recurse |
    Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509Certificate2] -and $_.Thumbprint -eq $NewThumbprint -and $_.HasPrivateKey } |
    Sort-Object { $_.PSParentPath -notlike '*\My' } |
    Select-Object -First 1
if (-not $cert) { Write-Output "Zertifikat $NewThumbprint mit privatem Schlüssel nicht im Zertifikatsspeicher des Computers"; exit 1 }
$storeName = ($cert.PSParentPath -split '\\')[-1]
$dnsNames = @($cert.DnsNameList | ForEach-Object { $_.Unicode })

Add-Type -Path (Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll')
$sm = New-Object Microsoft.Web.Administration.ServerManager

$targets = @()
foreach ($site in $sm.Sites) {
    foreach ($b in $site.Bindings) {
        if ($b.Protocol -ne 'https') { continue }
        $current = ''
        if ($b.CertificateHash) { $current = [BitConverter]::ToString($b.CertificateHash).Replace('-', '') }
        if ($current -eq $NewThumbprint) { continue }
        $match = ($OldThumbprint -and $current -eq $OldThumbprint) -or
                 ($b.Host -and $dnsNames -contains $b.Host) -or
                 ($siteNames -contains $site.Name)
        if ($match) { $targets += [pscustomobject]@{ Site = $site; Binding = $b; Current = $current } }
    }
}

foreach ($t in $targets) {
    $info = $t.Binding.BindingInformation
    $flagValue = $t.Binding.GetAttributeValue('sslFlags')
    if ($null -eq $flagValue) { $flagValue = 0 }
    # Bindung ersetzen: so wird auch die HTTP.sys-Zuordnung zuverlässig aktualisiert
    $t.Site.Bindings.Remove($t.Binding)
    [void]$t.Site.Bindings.Add($info, $cert.GetCertHash(), $storeName, [Microsoft.Web.Administration.SslFlags]$flagValue)
    Write-Output ("Site '{0}', Bindung {1}: {2} -> {3}" -f $t.Site.Name, $info, $(if ($t.Current) { $t.Current } else { '(keins)' }), $NewThumbprint)
}
if ($targets.Count) { $sm.CommitChanges() }
Write-Output ('{0} Bindung(en) umgestellt' -f $targets.Count)
exit 0

# SIG # Begin signature block
# MIIqIgYJKoZIhvcNAQcCoIIqEzCCKg8CAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDorKNvXkTcaOQY
# j9GxCscLHRUrIjlAKJ50zZVLYk8d6KCCDugwggboMIIE0KADAgECAhB3vQ4Ft1kL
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
# sZMxghqQMIIajAIBATBsMFwxCzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9iYWxT
# aWduIG52LXNhMTIwMAYDVQQDEylHbG9iYWxTaWduIEdDQyBSNDUgRVYgQ29kZVNp
# Z25pbmcgQ0EgMjAyMAIMSUNa4GrYuVtIunbCMA0GCWCGSAFlAwQCAQUAoHwwEAYK
# KwYBBAGCNwIBDDECMAAwGQYJKoZIhvcNAQkDMQwGCisGAQQBgjcCAQQwHAYKKwYB
# BAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIG3FbSrVR4Ja
# sqBA7cxGzUfiADQy/mKIrNly7uvvbQKrMA0GCSqGSIb3DQEBAQUABIICAMHTnwA/
# OS1tykAMzIUYIiwinbWJotALHaiV+fLrfwe+4kST8e3NsgyU1d/7AWT5R2feOfHT
# JcqJUlauoBxxPUNqWLzUglEu6T3TgGV/iWSHbnW9PtBccFH2Exxmo42wD004NZYq
# seLkfZ2+RexI+bzUNdv2ojkL/WdwfyV4V9pDZvchpAY8de2n5PhbymfBP63bv/5e
# LBYD5JpoKw12Krby5Cap33lwUQ75oFQyNOpoi72sO+UMHJVXyE86j/PXpQ/0osJp
# Z23SezNhfJhejjC4xd5sMoZYUBipvA6ooCvMgCwQ+Q332kVIGYdln9qhiDfbHuMg
# HcNX25PmubDR/rreEQDTzd76aqXgWizJlIm9LjDAtRFrbTLVDhegcbXRqqEFtqMS
# 0cCtqnENWOgEmhblX/jKhIAlgdtR261QfRHBIAfy8MaHnjWjFUvDyhrHg+vlLjGp
# yDJ8unSG8xcHvQuiKRqkTXSHqY2NXPt7qZt3mjOfa9V6ZBeERxij9foaiaQgChCL
# xqN8ozraVrwCmzYKidrg0PIVF8uvgsv03wnpetjimuNH23Um4Pr2gelvE3sPTrpc
# 6CjCFn0JjixzySFY5btIqaIDM0BnHkLuy4i3JAfKlAU3SrbYzOlu5MHPDmCoIRRR
# 9DNQoLSvjM0U/BZ4RhQrxJSiHzvlUaDARmEXoYIXdzCCF3MGCisGAQQBgjcDAwEx
# ghdjMIIXXwYJKoZIhvcNAQcCoIIXUDCCF0wCAQMxDzANBglghkgBZQMEAgEFADB4
# BgsqhkiG9w0BCRABBKBpBGcwZQIBAQYJYIZIAYb9bAcBMDEwDQYJYIZIAWUDBAIB
# BQAEIN/CK0qjaFNcptgJ1qhxHilDFbyHerN0FYEj5lU7z3nNAhEA9x2twSgxwGjt
# 9uX7XCvfPRgPMjAyNjEyMjgxMzUzMTdaoIITOjCCBu0wggTVoAMCAQICEAhP3DNP
# fkVO28MPj/mSGDUwDQYJKoZIhvcNAQELBQAwaTELMAkGA1UEBhMCVVMxFzAVBgNV
# BAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0
# IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMTAeFw0yNjA4MDUw
# MDAwMDBaFw0zNzExMDQyMzU5NTlaMGMxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5E
# aWdpQ2VydCwgSW5jLjE7MDkGA1UEAxMyRGlnaUNlcnQgU0hBMjU2IFJTQTQwOTYg
# VGltZXN0YW1wIFJlc3BvbmRlciAyMDI2IDEwggIiMA0GCSqGSIb3DQEBAQUAA4IC
# DwAwggIKAoICAQC2e6byyf7NSvjUm0xls/04xjD4fAkOkbnGQi7+Wpx81iYxfzVi
# axSIctuH3KSl5YEYpMuFgGsA31N2D9ATMbfZdw5uaAhuWevQKhDdZIB4Nnqcfpfp
# WQXJiQnDdAElETC+bhSEvNLGbA8DtwUpFMQ4yyYQSPqomT92osQAv6hBi47ATZS6
# JfVWe6XxhF4jJZ3iSAuf2Cros1czRSmWRHqMv9AfGZvp8ygYElhudpQjtcPpwoOl
# 6QrZJUyV3iINvN4cO05prGV0fkjG426xDr2d3z9lcSIHkdvGPdGUrXdxfVbgOUVc
# p2/8ISEzwKPW++Wa+E2ujI91EZtukGWDJ/xZ27k3oHKEXBRGfRTqjOU+jE3ba/5+
# +JSE/7oNHnjs5mekExYN96LV/mxUbCKJb8pBNY4r3uD7hEmk/M81XhVgwDA7aMzY
# C3LZBg9WY5BMmbSay5ecmtJuXaB/0nKWmQmVZeqTVDgsmzHP5MQuhAJkiWNuC9Mm
# Cg9TZHXbJ2/yLVSov9p16UDTLtT0+aa1vN71fHeu1qMLlLNB3WOB/ADCxr3S/1hx
# I92Z6jKgEED/btwIvbfuXkNNhg8MtDg43c4tMZae9FvqMOt/9PvmAxF9TNIsIFB8
# G6yb36ZJZGUL8N/pL971DyLXcK6HM5PYnH5X+eVtczhCgHCVQCF6XDAlPQIDAQAB
# o4IBlTCCAZEwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQUFMljijAu1Er7bpTz5uNA
# fvXszeIwHwYDVR0jBBgwFoAU729TSunkBnx6yuKQVvYv1Ensy04wDgYDVR0PAQH/
# BAQDAgeAMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMIMIGVBggrBgEFBQcBAQSBiDCB
# hTAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMF0GCCsGAQUF
# BzAChlFodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVk
# RzRUaW1lU3RhbXBpbmdSU0E0MDk2U0hBMjU2MjAyNUNBMS5jcnQwXwYDVR0fBFgw
# VjBUoFKgUIZOaHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3Rl
# ZEc0VGltZVN0YW1waW5nUlNBNDA5NlNIQTI1NjIwMjVDQTEuY3JsMCAGA1UdIAQZ
# MBcwCAYGZ4EMAQQCMAsGCWCGSAGG/WwHATANBgkqhkiG9w0BAQsFAAOCAgEAjcU6
# YR6dUgrfmawJgH59KECxa9Ji8sEi2g10CBDaMiqsaxWyW5cwlT/6ZF5sFznazqVs
# oC85U9dqLOYqQwst+UQQoNlDHgKRLa3xoc+OReFreFhnTXSG0Vrd2E2CZqUfm+5a
# +He1MJ/h+tNLuA+0Zzhn/Fo+FDYAHWZHx4R79ZsfRFYe9UiXpXBDf6DkUo183Y38
# NYmR/XfDYf7YZ+oR9t3flbDwK+hgGMs0gNNp1w9Z2CyOyI5or/sSwomAuNQ0hWC9
# xoU4stD8aWsD7RkcmgVRs6vlIk3zPKQ+ylcheWkMlj+CoVRlFE55pv0ZWCaFt04l
# wP/rdGHE9qEVQZtyRE42ox7oNgC/r+Y4bSlZ3dw9K2x1xLtu6PkPKeLBFjzKigwf
# qm3Hm+k/+lnME8F5kPZTgiy2HLEHklpryqs6QHnPXrRNeIzkAMyylnRN8P0wmirS
# 0WkU+ywpEWFZ4QNg+9xS43tTuW9x0eXh7NDc1P/sV+zWxHXKH8tFt1ncHdVzqrZa
# YPyYMLSn2TOXajveJW1L3joiQSPsWRGxkbDDW15jERFE4LvjnGu2O9zD1nLJSMdl
# YZEikl4w2w+q4IN/R+TIe0H4ngCI1moJCTbevGH4punIxM1Uoi0nmX3ZK+XbRT01
# uowE5ViXWHng0RgsmrX/EdYUo80r3TfMlkD0/YMwgga0MIIEnKADAgECAhANx6xX
# Bf8hmS5AQyIMOkmGMA0GCSqGSIb3DQEBCwUAMGIxCzAJBgNVBAYTAlVTMRUwEwYD
# VQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAf
# BgNVBAMTGERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBHNDAeFw0yNTA1MDcwMDAwMDBa
# Fw0zODAxMTQyMzU5NTlaMGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2Vy
# dCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3RhbXBp
# bmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTEwggIiMA0GCSqGSIb3DQEBAQUAA4IC
# DwAwggIKAoICAQC0eDHTCphBcr48RsAcrHXbo0ZodLRRF51NrY0NlLWZloMsVO1D
# ahGPNRcybEKq+RuwOnPhof6pvF4uGjwjqNjfEvUi6wuim5bap+0lgloM2zX4kftn
# 5B1IpYzTqpyFQ/4Bt0mAxAHeHYNnQxqXmRinvuNgxVBdJkf77S2uPoCj7GH8BLux
# BG5AvftBdsOECS1UkxBvMgEdgkFiDNYiOTx4OtiFcMSkqTtF2hfQz3zQSku2Ws3I
# fDReb6e3mmdglTcaarps0wjUjsZvkgFkriK9tUKJm/s80FiocSk1VYLZlDwFt+cV
# FBURJg6zMUjZa/zbCclF83bRVFLeGkuAhHiGPMvSGmhgaTzVyhYn4p0+8y9oHRaQ
# T/aofEnS5xLrfxnGpTXiUOeSLsJygoLPp66bkDX1ZlAeSpQl92QOMeRxykvq6gby
# lsXQskBBBnGy3tW/AMOMCZIVNSaz7BX8VtYGqLt9MmeOreGPRdtBx3yGOP+rx3rK
# WDEJlIqLXvJWnY0v5ydPpOjL6s36czwzsucuoKs7Yk/ehb//Wx+5kMqIMRvUBDx6
# z1ev+7psNOdgJMoiwOrUG2ZdSoQbU2rMkpLiQ6bGRinZbI4OLu9BMIFm1UUl9Vne
# Ps6BaaeEWvjJSjNm2qA+sdFUeEY0qVjPKOWug/G6X5uAiynM7Bu2ayBjUwIDAQAB
# o4IBXTCCAVkwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU729TSunkBnx6
# yuKQVvYv1Ensy04wHwYDVR0jBBgwFoAU7NfjgtJxXWRM3y5nP+e6mK4cD08wDgYD
# VR0PAQH/BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUFBwMIMHcGCCsGAQUFBwEBBGsw
# aTAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMEEGCCsGAQUF
# BzAChjVodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVk
# Um9vdEc0LmNydDBDBgNVHR8EPDA6MDigNqA0hjJodHRwOi8vY3JsMy5kaWdpY2Vy
# dC5jb20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNybDAgBgNVHSAEGTAXMAgGBmeB
# DAEEAjALBglghkgBhv1sBwEwDQYJKoZIhvcNAQELBQADggIBABfO+xaAHP4HPRF2
# cTC9vgvItTSmf83Qh8WIGjB/T8ObXAZz8OjuhUxjaaFdleMM0lBryPTQM2qEJPe3
# 6zwbSI/mS83afsl3YTj+IQhQE7jU/kXjjytJgnn0hvrV6hqWGd3rLAUt6vJy9lMD
# PjTLxLgXf9r5nWMQwr8Myb9rEVKChHyfpzee5kH0F8HABBgr0UdqirZ7bowe9Vj2
# AIMD8liyrukZ2iA/wdG2th9y1IsA0QF8dTXqvcnTmpfeQh35k5zOCPmSNq1UH410
# ANVko43+Cdmu4y81hjajV/gxdEkMx1NKU4uHQcKfZxAvBAKqMVuqte69M9J6A47O
# vgRaPs+2ykgcGV00TYr2Lr3ty9qIijanrUR3anzEwlvzZiiyfTPjLbnFRsjsYg39
# OlV8cipDoq7+qNNjqFzeGxcytL5TTLL4ZaoBdqbhOhZ3ZRDUphPvSRmMThi0vw9v
# ODRzW6AxnJll38F0cuJG7uEBYTptMSbhdhGQDpOXgpIUsWTjd6xpR6oaQf/DJbg3
# s6KCLPAlZ66RzIg9sC+NJpud/v4+7RWsWCiKi9EOLLHfMR2ZyJ/+xhCx9yHbxtl5
# TPau1j/1MIDpMPx0LckTetiSuEtQvLsNz3Qbp7wGWqbIiOWCnb5WqxL3/BAPvIXK
# UjPSxyZsq8WhbaM2tszWkPZPubdcMIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21Di
# CEAYWjANBgkqhkiG9w0BAQwFADBlMQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGln
# aUNlcnQgSW5jMRkwFwYDVQQLExB3d3cuZGlnaWNlcnQuY29tMSQwIgYDVQQDExtE
# aWdpQ2VydCBBc3N1cmVkIElEIFJvb3QgQ0EwHhcNMjIwODAxMDAwMDAwWhcNMzEx
# MTA5MjM1OTU5WjBiMQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5j
# MRkwFwYDVQQLExB3d3cuZGlnaWNlcnQuY29tMSEwHwYDVQQDExhEaWdpQ2VydCBU
# cnVzdGVkIFJvb3QgRzQwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQC/
# 5pBzaN675F1KPDAiMGkz7MKnJS7JIT3yithZwuEppz1Yq3aaza57G4QNxDAf8xuk
# OBbrVsaXbR2rsnnyyhHS5F/WBTxSD1Ifxp4VpX6+n6lXFllVcq9ok3DCsrp1mWpz
# MpTREEQQLt+C8weE5nQ7bXHiLQwb7iDVySAdYyktzuxeTsiT+CFhmzTrBcZe7Fsa
# vOvJz82sNEBfsXpm7nfISKhmV1efVFiODCu3T6cw2Vbuyntd463JT17lNecxy9qT
# XtyOj4DatpGYQJB5w3jHtrHEtWoYOAMQjdjUN6QuBX2I9YI+EJFwq1WCQTLX2wRz
# Km6RAXwhTNS8rhsDdV14Ztk6MUSaM0C/CNdaSaTC5qmgZ92kJ7yhTzm1EVgX9yRc
# Ro9k98FpiHaYdj1ZXUJ2h4mXaXpI8OCiEhtmmnTK3kse5w5jrubU75KSOp493ADk
# RSWJtppEGSt+wJS00mFt6zPZxd9LBADMfRyVw4/3IbKyEbe7f/LVjHAsQWCqsWMY
# RJUadmJ+9oCw++hkpjPRiQfhvbfmQ6QYuKZ3AeEPlAwhHbJUKSWJbOUOUlFHdL4m
# rLZBdd56rF+NP8m800ERElvlEFDrMcXKchYiCd98THU/Y+whX8QgUWtvsauGi0/C
# 1kVfnSD8oR7FwI+isX4KJpn15GkvmB0t9dmpsh3lGwIDAQABo4IBOjCCATYwDwYD
# VR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQU7NfjgtJxXWRM3y5nP+e6mK4cD08wHwYD
# VR0jBBgwFoAUReuir/SSy4IxLVGLp6chnfNtyA8wDgYDVR0PAQH/BAQDAgGGMHkG
# CCsGAQUFBwEBBG0wazAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQu
# Y29tMEMGCCsGAQUFBzAChjdodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGln
# aUNlcnRBc3N1cmVkSURSb290Q0EuY3J0MEUGA1UdHwQ+MDwwOqA4oDaGNGh0dHA6
# Ly9jcmwzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydEFzc3VyZWRJRFJvb3RDQS5jcmww
# EQYDVR0gBAowCDAGBgRVHSAAMA0GCSqGSIb3DQEBDAUAA4IBAQBwoL9DXFXnOF+g
# o3QbPbYW1/e/Vwe9mqyhhyzshV6pGrsi+IcaaVQi7aSId229GhT0E0p6Ly23OO/0
# /4C5+KH38nLeJLxSA8hO0Cre+i1Wz/n096wwepqLsl7Uz9FDRJtDIeuWcqFItJnL
# nU+nBgMTdydE1Od/6Fmo8L8vC6bp8jQ87PcDx4eo0kxAGTVGamlUsLihVo7spNU9
# 6LHc/RzY9HdaXFSMb++hUD38dglohJ9vytsgjTVgHAIDyyCwrFigDkBjxZgiwbJZ
# 9VVrzyerbHbObyMt9H5xaiNrIv8SuFQtJ37YOtnwtoeW/VvRXKwYw02fc7cBqZ9X
# ql4o4rmUMYIDfDCCA3gCAQEwfTBpMQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGln
# aUNlcnQsIEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGltZVN0
# YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExAhAIT9wzT35FTtvDD4/5khg1
# MA0GCWCGSAFlAwQCAQUAoIHRMBoGCSqGSIb3DQEJAzENBgsqhkiG9w0BCRABBDAc
# BgkqhkiG9w0BCQUxDxcNMjYxMjI4MTM1MzE3WjArBgsqhkiG9w0BCRACDDEcMBow
# GDAWBBRR2avaA0lz2E9CZqykgkjms2nEOTAvBgkqhkiG9w0BCQQxIgQgX/WTazv/
# 4nAwTrjzJSRqM87/23W/NkRhQUq1pX++G3UwNwYLKoZIhvcNAQkQAi8xKDAmMCQw
# IgQgLaCdp/QTH5/nLbbF5unJZWdVrwQ/HqdCzA0hIOFB6/wwDQYJKoZIhvcNAQEB
# BQAEggIAiSKg8bxZkhy6rSuBKEgX015d1c7qVpAXoWq2JV5y3823XS7ikvL5nQTE
# OOw59BfUstrBOEFnV2MLXoGFbvrtC92RKMmdjqePw99gqxr062Gq8sWbcJia83GU
# 9N9yiM+/dPGHCybohA9h5/Fdps6shn290YPU6hqMFFcMVL+7MUVfXtZoc1HJqj7p
# +XON8X1CZz1FUHn4vARXZuqmTr6BkVZEZNVtd7GW+TkfvlekhLMFBnpQRjxtSZ0U
# 2uZfdG9Xv3cpvOuuaxN2oDGPzF/WL+G1kL+vskvzdye2A6YgoG7iYP3bJ3p73KHL
# LFs6IqibDqhTxUmZTbz2jjjde9b/zSOvS0ijY5bigFD1FoqlasDDPtepsIRmwJia
# 5MZI8M63nq35k5FI15jQPe9Lejh8IcLzdt1qM9+8RXUG+sjt97CVWmNYAEv/I6An
# FOSUHpbXwycDCtCcVpsTGDz6AW670W+3CSSnH+OV0iZidMBW+JHhRoq/1ArnXlYj
# bGteu6sftGEuApZRxKCbXFIXMJfKMJytXquU3Euul30g9QVNE18EiZqSX7Y2qhuf
# LkmYZNOsxzBBjxBKJJNc/gzstMabiGHfAfm5yiLLMN2zp1maF2sBg65EDfpkKEMo
# 1I9YLj7FgRqAEOvFUpnQ8+w8oBnuEzzo6/2BH3su3d/SLJPQKDU=
# SIG # End signature block
