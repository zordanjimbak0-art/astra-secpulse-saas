<#
.SYNOPSIS
    ASTRA SecPulse CLI/TUI v1.0 (Native PowerShell Edition)
    Authorized Passive Domain Posture Grader, Windows Host Hardening Auditor,
    Offline Static Code/JWT Linter & Official CVSS v3.1 / 7-Gate Triage Tool.

.DESCRIPTION
    100% Native PowerShell 5.1 & 7+ Compatible | 0 MB VRAM | 60% Keyboard Friendly (1-5, Q).
    Strictly defensive, passive, and non-intrusive.

.EXAMPLE
    .\Astra-SecPulse.ps1
    (Membuka menu interaktif TUI berwarna)

.EXAMPLE
    .\Astra-SecPulse.ps1 -Action Domain -Target "cloudflare.com" -Authorized
    .\Astra-SecPulse.ps1 -Action LocalHost
    .\Astra-SecPulse.ps1 -Action Lint -Path ".\public\app.js"
    .\Astra-SecPulse.ps1 -Action Cvss -Vector "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
#>
[CmdletBinding()]
param(
    [ValidateSet("Menu", "Domain", "LocalHost", "Lint", "Cvss")]
    [string]$Action = "Menu",

    [string]$Target = "",
    [switch]$Authorized,
    [string]$Path = "",
    [string]$Jwt = "",
    [string]$Vector = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    [string]$ExportReport = ""
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
$Script:LogHistoryFile = Join-Path $PSScriptRoot "secpulse_ps_history.json"

function Write-Banner {
    Write-Host ""
    Write-Host "============================================================================" -ForegroundColor DarkCyan
    Write-Host "  ASTRA SECPULSE POWERSHELL EDITION v1.0  |  DEFENSIVE & TRIAGE ENGINE" -ForegroundColor Green
    Write-Host "  Kompatibel Keyboard 60% (Tombol 1-5 & Q) | 0 MB VRAM | Anti-SSRF Active" -ForegroundColor DarkGray
    Write-Host "============================================================================" -ForegroundColor DarkCyan
}

function Save-AuditRecord {
    param([string]$Mode, [string]$Subject, [string]$ResultLabel, [string]$Detail)
    $items = @()
    if (Test-Path -LiteralPath $Script:LogHistoryFile) {
        try {
            $raw = Get-Content -LiteralPath $Script:LogHistoryFile -Raw -ErrorAction SilentlyContinue
            if ($raw) {
                $parsed = ConvertFrom-Json $raw
                if ($parsed -is [System.Array]) { $items = @($parsed) } elseif ($parsed) { $items = @($parsed) }
            }
        } catch { $items = @() }
    }
    $entry = [PSCustomObject]@{
        Timestamp = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
        Mode      = $Mode
        Target    = $Subject
        Result    = $ResultLabel
        Detail    = $Detail
    }
    $items = @($entry) + $items
    if ($items.Count -gt 50) { $items = $items[0..49] }
    $items | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $Script:LogHistoryFile -Encoding UTF8
}

function Test-PrivateOrLoopbackIp {
    param([System.Net.IPAddress]$Ip)
    if ($Ip.IsIPv6Loopback -or $Ip.IsIPv6LinkLocal -or $Ip.IsIPv6SiteLocal -or $Ip.IsIPv6Multicast) { return $true }
    $bytes = $Ip.GetAddressBytes()
    if ($bytes.Length -eq 4) {
        if ($bytes[0] -eq 127) { return $true }                                       # 127.0.0.0/8 Loopback
        if ($bytes[0] -eq 10)  { return $true }                                       # 10.0.0.0/8 Private
        if ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) { return $true } # 172.16.0.0/12 Private
        if ($bytes[0] -eq 192 -and $bytes[1] -eq 168) { return $true }                # 192.168.0.0/16 Private
        if ($bytes[0] -eq 169 -and $bytes[1] -eq 254) { return $true }                # 169.254.0.0/16 Metadata/Link-local
        if ($bytes[0] -eq 0)   { return $true }
    }
    return $false
}

function Resolve-SafePublicDomain {
    param([string]$RawDomain)
    $clean = ($RawDomain -replace "^\s+|\s+$", "").ToLower()
    if (-not $clean) { throw "Masukkan nama domain publik terlebih dahulu (contoh: cloudflare.com)." }
    if ($clean -match "://") {
        $uri = [System.Uri]$clean
        $hostName = $uri.Host
    } else {
        $hostName = ($clean -split "/")[0] -replace ":\d+$", ""
    }
    $hostName = $hostName.Trim(".")
    if ($hostName -notmatch "^[a-z0-9.-]+\.[a-z]{2,}$") {
        throw "Format domain tidak valid: '$RawDomain'."
    }
    if ($hostName -in @("localhost", "localdomain") -or $hostName -match "\.(local|internal|lan)$") {
        throw "Anti-SSRF: Domain internal/lokal diblokir."
    }

    $ips = [System.Net.Dns]::GetHostAddresses($hostName)
    if (-not $ips -or $ips.Count -eq 0) {
        throw "Domain '$hostName' tidak dapat di-resolve di DNS publik."
    }
    foreach ($ip in $ips) {
        if (Test-PrivateOrLoopbackIp -Ip $ip) {
            throw "Anti-SSRF: Domain '$hostName' mengarah ke alamat privat/loopback ($($ip.IPAddressToString))."
        }
    }
    return $hostName
}

function Get-DohTxtRecords {
    param([string]$QueryName)
    try {
        $u = "https://cloudflare-dns.com/dns-query?name=$([uri]::EscapeDataString($QueryName))&type=TXT"
        $resp = Invoke-RestMethod -Uri $u -Headers @{ "Accept" = "application/dns-json"; "User-Agent" = "ASTRA-SecPulse-PS/1.0" } -TimeoutSec 5
        $out = @()
        if ($resp -and $resp.Answer) {
            foreach ($ans in $resp.Answer) {
                if ($ans.type -eq 16 -and $ans.data) {
                    $out += ($ans.data.ToString().Trim('"'))
                }
            }
        }
        return $out
    } catch {
        return @()
    }
}

function Invoke-DomainPostureAudit {
    param([string]$DomainInput, [bool]$IsAuthorized, [string]$OutFile = "")

    if (-not $IsAuthorized) {
        throw "Otorisasi belum dikonfirmasi. Gunakan -Authorized atau ketik Y saat diminta."
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $hostName = Resolve-SafePublicDomain -RawDomain $DomainInput
    Write-Host "[*] Memeriksa postur pertahanan pasif untuk: $hostName ..." -ForegroundColor Cyan

    # 1. Inspect TLS Handshake via .NET SslStream
    $tlsOk = $false
    $tlsProto = "FAILED"
    $tlsIssuer = "-"
    $tlsDaysLeft = 0
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $async = $tcp.BeginConnect($hostName, 443, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne(6000, $false)) {
            $tcp.Close()
            throw "TLS connection timeout"
        }
        $tcp.EndConnect($async)
        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false)
        $ssl.AuthenticateAsClient($hostName)
        $cert2 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
        $tlsProto = $ssl.SslProtocol.ToString()
        $tlsIssuer = $cert2.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $true)
        $tlsDaysLeft = [math]::Floor(($cert2.NotAfter.ToUniversalTime() - (Get-Date).ToUniversalTime()).TotalDays)
        $tlsOk = ($tlsDaysLeft -gt 14)
        $ssl.Close()
        $tcp.Close()
    } catch {
        $tlsOk = $false
    }

    # 2. Safe Anti-SSRF Redirect Loop (max 5 hops, validates every redirect target IP!)
    $headersMap = @{}
    $httpStatus = 0
    $currentUrl = "https://$hostName/"
    for ($hop = 0; $hop -le 5; $hop++) {
        $curUri = [System.Uri]$currentUrl
        if ($curUri.Scheme -notin @("https", "http")) {
            throw "Anti-SSRF: Skema redirect tidak diizinkan ($($curUri.Scheme))."
        }
        [void](Resolve-SafePublicDomain -RawDomain $curUri.Host)

        $req = [System.Net.HttpWebRequest]::Create($currentUrl)
        $req.Method = "GET"
        $req.Timeout = 8000
        $req.AllowAutoRedirect = $false
        $req.UserAgent = "ASTRA-SecPulse-PowerShell/1.1 (+Passive-Posture)"
        try {
            $resp = [System.Net.HttpWebResponse]$req.GetResponse()
            $httpStatus = [int]$resp.StatusCode
            $headersMap = @{}
            foreach ($k in $resp.Headers.AllKeys) { $headersMap[$k.ToLower()] = $resp.Headers[$k] }
            $loc = $resp.Headers["Location"]
            $resp.Close()
            if ($httpStatus -in @(301, 302, 303, 307, 308) -and $loc) {
                $nextUri = New-Object System.Uri($curUri, $loc)
                $currentUrl = $nextUri.AbsoluteUri
                continue
            }
            break
        } catch [System.Net.WebException] {
            if ($_.Exception.Response) {
                $errResp = [System.Net.HttpWebResponse]$_.Exception.Response
                $httpStatus = [int]$errResp.StatusCode
                $headersMap = @{}
                foreach ($k in $errResp.Headers.AllKeys) { $headersMap[$k.ToLower()] = $errResp.Headers[$k] }
                $loc = $errResp.Headers["Location"]
                $errResp.Close()
                if ($httpStatus -in @(301, 302, 303, 307, 308) -and $loc) {
                    $nextUri = New-Object System.Uri($curUri, $loc)
                    $currentUrl = $nextUri.AbsoluteUri
                    continue
                }
                break
            } else {
                throw "Gagal membaca header HTTPS dari ${hostName}: $($_.Exception.Message)"
            }
        }
    }

    # 3. Passive RFC 9116 security.txt check
    $hasSecTxt = $false
    try {
        $secReq = [System.Net.HttpWebRequest]::Create("https://$hostName/.well-known/security.txt")
        $secReq.Method = "GET"
        $secReq.Timeout = 4000
        $secReq.UserAgent = "ASTRA-SecPulse-PowerShell/1.0"
        $secResp = [System.Net.HttpWebResponse]$secReq.GetResponse()
        if ([int]$secResp.StatusCode -eq 200) {
            $sr = New-Object System.IO.StreamReader($secResp.GetResponseStream())
            $secBody = $sr.ReadToEnd()
            $sr.Close()
            if ($secBody -match "(?i)contact:") { $hasSecTxt = $true }
        }
        $secResp.Close()
    } catch { $hasSecTxt = $false }

    # 4. Passive DNS SPF & DMARC via DoH
    $spfTxt = @(Get-DohTxtRecords -QueryName $hostName | Where-Object { $_ -match "(?i)v=spf1" })
    $dmarcTxt = @(Get-DohTxtRecords -QueryName "_dmarc.$hostName" | Where-Object { $_ -match "(?i)v=dmarc1" })

    $score = 0
    $checks = @()

    function Add-Result($Id, $Control, $Passed, $Pts, $MaxPts, $Sev, $Info, $Fix) {
        $earned = if ($Passed) { $Pts } else { 0 }
        $script:TempScore += $earned
        $script:TempChecks += [PSCustomObject]@{
            ID       = $Id
            Status   = if ($Passed) { "PASS" } else { $Sev }
            Points   = "$earned/$MaxPts"
            Control  = $Control
            Detail   = $Info
            Fix      = $Fix
        }
    }
    $script:TempScore = 0
    $script:TempChecks = @()

    Add-Result "CHK-01" "SSL/TLS Handshake & Expiry" $tlsOk 15 15 "HIGH" `
        "Protocol: $tlsProto | Issuer: $tlsIssuer | Sisa: $tlsDaysLeft hari" `
        "Gunakan TLS 1.2/1.3 dan pastikan perpanjangan sertifikat otomatis."

    $hsts = [string]$headersMap["strict-transport-security"]
    $hstsOk = ($hsts -match "(?i)max-age=[1-9]")
    Add-Result "CHK-02" "Strict-Transport-Security (HSTS)" $hstsOk 15 15 "MEDIUM" `
        $(if ($hsts) { $hsts } else { "Header HSTS absen" }) `
        "Tambahkan Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"

    $csp = [string]$headersMap["content-security-policy"]
    $cspOk = ([bool]$csp -and ($csp -notmatch "(?i)unsafe-eval"))
    if ($csp -and -not $cspOk) {
        $script:TempScore += 8
        $script:TempChecks += [PSCustomObject]@{
            ID="CHK-03"; Status="LOW"; Points="8/15"; Control="Content-Security-Policy (CSP)";
            Detail="CSP ada tetapi masih memakai 'unsafe-eval'"; Fix="Hapus unsafe-eval dan gunakan nonce/hash."
        }
    } else {
        Add-Result "CHK-03" "Content-Security-Policy (CSP)" ([bool]$csp) 15 15 "MEDIUM" `
            $(if ($csp) { "CSP Aktif ($($csp.Length) chars)" } else { "CSP absen" }) `
            "Pasang Content-Security-Policy default-src 'self'; frame-ancestors 'self';"
    }

    $xfo = [string]$headersMap["x-frame-options"]
    $frameOk = ([bool]$xfo -or ($csp -match "(?i)frame-ancestors"))
    $frameDetail = ("$xfo $(if ($csp -match '(?i)frame-ancestors') {'CSP'})").Trim()
    Add-Result "CHK-04" "Anti-Clickjacking (XFO / frame-ancestors)" $frameOk 10 10 "MEDIUM" `
        $(if ($frameOk) { "Aktif ($frameDetail)" } else { "Rentan Iframe Clickjacking" }) `
        "Tambahkan X-Frame-Options: SAMEORIGIN"

    $xcto = [string]$headersMap["x-content-type-options"]
    Add-Result "CHK-05" "X-Content-Type-Options (nosniff)" ($xcto.Trim().ToLower() -eq "nosniff") 10 10 "LOW" `
        $(if ($xcto) { $xcto } else { "Header nosniff absen" }) `
        "Tambahkan X-Content-Type-Options: nosniff"

    $refp = [string]$headersMap["referrer-policy"]
    $permp = [string]$headersMap["permissions-policy"]
    $privBoth = ([bool]$refp -and [bool]$permp)
    if (($refp -or $permp) -and -not $privBoth) {
        $script:TempScore += 5
        $script:TempChecks += [PSCustomObject]@{
            ID="CHK-06"; Status="LOW"; Points="5/10"; Control="Referrer & Permissions Policy";
            Detail="Parsial (Referrer='$refp', Permissions='$permp')"; Fix="Lengkapi kedua header privasi browser."
        }
    } else {
        Add-Result "CHK-06" "Referrer & Permissions Policy" $privBoth 10 10 "LOW" `
            $(if ($privBoth) { "Lengkap" } else { "Belum dikonfigurasi" }) `
            "Pasang Referrer-Policy & Permissions-Policy"
    }

    $acao = [string]$headersMap["access-control-allow-origin"]
    $acac = ([string]$headersMap["access-control-allow-credentials"]).ToLower()
    $corsSafe = -not ($acao -eq "*" -and $acac -eq "true")
    Add-Result "CHK-07" "CORS Header Hygiene" $corsSafe 10 10 "HIGH" `
        "ACAO='$(if ($acao){$acao}else{'same-origin'})' | Credentials='$(if ($acac){$acac}else{'false'})'" `
        "Jangan gabungkan wildcard/reflected ACAO dengan Allow-Credentials: true"

    $setCookie = [string]$headersMap["set-cookie"]
    $cookieSafe = (-not $setCookie) -or ($setCookie -match "(?i)secure" -and $setCookie -match "(?i)httponly")
    Add-Result "CHK-08" "Atribut Cookie (Secure & HttpOnly)" $cookieSafe 5 5 "MEDIUM" `
        $(if (-not $setCookie) { "Bersih (tanpa session cookie publik)" } elseif ($cookieSafe) { "Secure & HttpOnly aktif" } else { "Cookie belum lengkap flag Secure/HttpOnly" }) `
        "Wajibkan flag Secure; HttpOnly; SameSite=Lax/Strict"

    $emailSafe = ($spfTxt.Count -gt 0 -and $dmarcTxt.Count -gt 0)
    Add-Result "CHK-09" "DNS Anti-Spoofing (SPF & DMARC)" $emailSafe 5 5 "MEDIUM" `
        "SPF: $(if ($spfTxt.Count -gt 0){'Ada'}else{'Absen'}) | DMARC: $(if ($dmarcTxt.Count -gt 0){'Ada'}else{'Absen'})" `
        "Tambahkan TXT record v=spf1 dan _dmarc (v=DMARC1)"

    $srv = [string]$headersMap["server"]
    $xpb = [string]$headersMap["x-powered-by"]
    $verLeak = (($srv + " " + $xpb) -match "\d+\.\d+")
    $metaOk = ((-not $verLeak) -and $hasSecTxt)
    Add-Result "CHK-10" "Server Banner & security.txt" $metaOk 5 5 "LOW" `
        "Server='$(if($srv){$srv}else{'-'})' | security.txt=$(if($hasSecTxt){'Ada'}else{'Tidak Ada'})" `
        "Matikan eksposur versi server & pasang /.well-known/security.txt"

    $score = [math]::Max(0, [math]::Min(100, $script:TempScore))
    $grade = if ($score -ge 92) { "A+" } elseif ($score -ge 82) { "A" } elseif ($score -ge 70) { "B" } elseif ($score -ge 55) { "C" } elseif ($score -ge 40) { "D" } else { "F" }
    $sw.Stop()

    $gradeColor = if ($score -ge 80) { "Green" } elseif ($score -ge 55) { "Yellow" } else { "Red" }
    Write-Host ""
    Write-Host "  HASIL POSTUR DOMAIN : $hostName (HTTP $httpStatus)" -ForegroundColor White
    Write-Host "  SKOR KEAMANAN PASIF : GRADE $grade ($score / 100)  [$($sw.ElapsedMilliseconds) ms]" -ForegroundColor $gradeColor
    Write-Host "  --------------------------------------------------------------------------" -ForegroundColor DarkGray

    foreach ($c in $script:TempChecks) {
        $col = if ($c.Status -eq "PASS") { "Green" } elseif ($c.Status -eq "HIGH") { "Red" } elseif ($c.Status -eq "MEDIUM") { "Yellow" } else { "Cyan" }
        Write-Host ("  [{0,-6}] ({1,5}) {2,-42} -> {3}" -f $c.Status, $c.Points, $c.Control, $c.Detail) -ForegroundColor $col
        if ($c.Status -ne "PASS") {
            Write-Host ("                   Fix: {0}" -f $c.Fix) -ForegroundColor DarkGray
        }
    }

    Save-AuditRecord -Mode "DOMAIN_POSTURE" -Subject $hostName -ResultLabel "Grade $grade ($score/100)" -Detail "HTTP $httpStatus | TLS $tlsProto"

    if ($OutFile) {
        $md = @(
            "# ASTRA SecPulse — Laporan Postur Keamanan Pasif: $hostName",
            "- **Tanggal:** $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')",
            "- **Skor:** **$grade ($score / 100)** | **HTTP:** $httpStatus | **TLS:** $tlsProto ($tlsDaysLeft hari tersisa)",
            "",
            "| ID | Status | Poin | Kontrol | Detail | Rekomendasi |",
            "|---|---|---|---|---|---|"
        )
        foreach ($c in $script:TempChecks) {
            $md += "| $($c.ID) | $($c.Status) | $($c.Points) | $($c.Control) | $($c.Detail) | $($c.Fix) |"
        }
        $md -join "`r`n" | Set-Content -LiteralPath $OutFile -Encoding UTF8
        Write-Host "`n[+] Laporan Markdown berhasil diekspor ke: $OutFile" -ForegroundColor Green
    }
}

function Invoke-LocalWindowsHardeningAudit {
    Write-Host "`n[*] Menjalankan Audit Hardening Pertahanan Windows Lokal (Read-Only Blue Team)..." -ForegroundColor Cyan
    $results = @()

    # 1. Windows Defender Real-Time Protection
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $rtOk = [bool]$mp.RealTimeProtectionEnabled
        $sigAge = $mp.AntivirusSignatureAge
        $results += [PSCustomObject]@{
            Status = if ($rtOk -and $sigAge -le 7) { "PASS" } else { "WARN" }
            Check  = "Windows Defender Real-Time & Signature"
            Detail = "RealTime=$rtOk | Umur Signature=$sigAge hari | TamperProtected=$($mp.IsTamperProtected)"
            Advice = "Pastikan Real-Time Protection aktif dan definisi virus terbarui otomatis."
        }
    } catch {
        $results += [PSCustomObject]@{ Status="INFO"; Check="Windows Defender"; Detail="Tidak terbaca / menggunakan AV pihak ketiga"; Advice="-" }
    }

    # 2. Windows Firewall Profiles
    try {
        $fw = Get-NetFirewallProfile -ErrorAction Stop
        $offProfiles = @($fw | Where-Object { -not $_.Enabled } | Select-Object -ExpandProperty Name)
        $results += [PSCustomObject]@{
            Status = if ($offProfiles.Count -eq 0) { "PASS" } else { "HIGH" }
            Check  = "Windows Firewall (Domain/Private/Public)"
            Detail = if ($offProfiles.Count -eq 0) { "Ketiga profil Firewall AKTIF" } else { "Profil MATI: $($offProfiles -join ', ')" }
            Advice = "Aktifkan seluruh profil firewall: Set-NetFirewallProfile -All -Enabled True"
        }
    } catch {
        $results += [PSCustomObject]@{ Status="INFO"; Check="Windows Firewall"; Detail="Membutuhkan hak baca NetSecurity"; Advice="-" }
    }

    # 3. UAC (EnableLUA)
    try {
        $uac = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -ErrorAction Stop).EnableLUA
        $results += [PSCustomObject]@{
            Status = if ($uac -eq 1) { "PASS" } else { "HIGH" }
            Check  = "User Account Control (UAC EnableLUA)"
            Detail = if ($uac -eq 1) { "UAC Aktif (EnableLUA=1)" } else { "UAC Nonaktif (Risiko eskalasi hak akses diam-diam)" }
            Advice = "Pertahankan EnableLUA = 1 di Registry System Policies."
        }
    } catch {}

    # 4. RDP Exposure & NLA
    try {
        $rdpDeny = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -ErrorAction Stop).fDenyTSConnections
        $nla = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "UserAuthentication" -ErrorAction SilentlyContinue).UserAuthentication
        $rdpSafe = ($rdpDeny -eq 1) -or ($nla -eq 1)
        $results += [PSCustomObject]@{
            Status = if ($rdpSafe) { "PASS" } else { "HIGH" }
            Check  = "Remote Desktop (RDP) & Network Level Auth"
            Detail = if ($rdpDeny -eq 1) { "RDP Nonaktif (Aman dari brute-force port 3389)" } else { "RDP Aktif | NLA=$nla" }
            Advice = "Matikan RDP jika tidak dipakai, atau wajibkan NLA=1 dan batasi via VPN."
        }
    } catch {}

    # 5. SMBv1 Legacy Protocol Check
    try {
        $smb1Reg = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "SMB1" -ErrorAction SilentlyContinue
        $smb1Off = ($null -eq $smb1Reg) -or ($smb1Reg.SMB1 -eq 0)
        $results += [PSCustomObject]@{
            Status = if ($smb1Off) { "PASS" } else { "HIGH" }
            Check  = "Protokol Lawas SMBv1 (Mitigasi EternalBlue)"
            Detail = if ($smb1Off) { "SMBv1 tidak diaktifkan secara eksplisit" } else { "SMBv1=1 (Rentan eksploitasi jaringan lokal)" }
            Advice = "Pastikan SMBv1 selalu nonaktif (Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol)."
        }
    } catch {}

    # 6. Non-Loopback Listening TCP Ports Inventory
    try {
        $listeners = Get-NetTCPConnection -State Listen -ErrorAction Stop |
            Where-Object { $_.LocalAddress -notin @("127.0.0.1", "::1") } |
            Select-Object -ExpandProperty LocalPort -Unique | Sort-Object
        $portList = ($listeners | Select-Object -First 15) -join ", "
        $results += [PSCustomObject]@{
            Status = "INFO"
            Check  = "Port TCP Terbuka ke Jaringan (0.0.0.0 / LAN)"
            Detail = "Total $($listeners.Count) port non-loopback: [$portList]"
            Advice = "Pastikan layanan pengembangan lokal hanya bind ke 127.0.0.1 (seperti SecPulse 127.0.0.1:47950)."
        }
    } catch {}

    Write-Host ""
    foreach ($r in $results) {
        $col = if ($r.Status -eq "PASS") { "Green" } elseif ($r.Status -eq "HIGH") { "Red" } elseif ($r.Status -eq "WARN") { "Yellow" } else { "Cyan" }
        Write-Host ("  [{0,-4}] {1,-43} -> {2}" -f $r.Status, $r.Check, $r.Detail) -ForegroundColor $col
        if ($r.Status -in @("HIGH", "WARN")) {
            Write-Host ("         Rekomendasi: {0}" -f $r.Advice) -ForegroundColor DarkGray
        }
    }
    $passCnt = @($results | Where-Object { $_.Status -eq "PASS" }).Count
    Save-AuditRecord -Mode "LOCAL_HARDENING" -Subject $env:COMPUTERNAME -ResultLabel "$passCnt Passed" -Detail "Read-only Windows Defender/Firewall/UAC/RDP/Ports check"
}

function ConvertFrom-Base64Url {
    param([string]$Segment)
    $s = $Segment.Replace("-", "+").Replace("_", "/")
    switch ($s.Length % 4) {
        2 { $s += "==" }
        3 { $s += "=" }
    }
    return [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($s))
}

function Invoke-StaticCodeAndJwtLint {
    param([string]$TargetPath, [string]$JwtString)

    Write-Host "`n[*] Menjalankan Offline Static Security Linter (0 Trafik Jaringan)..." -ForegroundColor Cyan
    $findings = @()

    if ($JwtString) {
        $parts = $JwtString.Trim().Split(".")
        if ($parts.Count -eq 3) {
            try {
                $hdr = ConvertFrom-Json (ConvertFrom-Base64Url $parts[0])
                $pay = ConvertFrom-Json (ConvertFrom-Base64Url $parts[1])
                $props = @($pay.PSObject.Properties | Select-Object -ExpandProperty Name)
                $ttlInfo = "Tanpa exp"
                if ($pay.iat -and $pay.exp) {
                    $hrs = [math]::Round(([double]$pay.exp - [double]$pay.iat) / 3600.0, 1)
                    $ttlInfo = "$hrs jam ($([math]::Round($hrs/24.0, 1)) hari)"
                    if ($hrs -gt 24) {
                        $findings += [PSCustomObject]@{ Severity="MEDIUM"; Rule="JWT-LONG-TTL"; File="JWT Input"; Detail="Masa aktif token terlalu panjang ($ttlInfo). Rekomendasi <= 24 jam." }
                    }
                }
                if ([string]$hdr.alg -match "(?i)^none$") {
                    $findings += [PSCustomObject]@{ Severity="CRITICAL"; Rule="JWT-ALG-NONE"; File="JWT Input"; Detail="Algoritma JWT 'none' rentan pemalsuan tanda tangan!" }
                }
                $piiProps = @($props | Where-Object { $_ -match "(?i)nik|nisn|pass|secret|pin|ktp" })
                if ($piiProps.Count -gt 0) {
                    $findings += [PSCustomObject]@{ Severity="HIGH"; Rule="JWT-PII-CLAIM"; File="JWT Input"; Detail="Klaim sensitif di dalam payload JWT tidak terenkripsi: $($piiProps -join ', ')" }
                }
                Write-Host "  [JWT] Alg=$($hdr.alg) | TTL=$ttlInfo | Claims=[$($props -join ', ')]" -ForegroundColor Yellow
            } catch {
                Write-Host "  [!] Format JWT tidak dapat didekode: $($_.Exception.Message)" -ForegroundColor Red
            }
        }
    }

    if ($TargetPath -and (Test-Path -LiteralPath $TargetPath)) {
        $files = if ((Get-Item -LiteralPath $TargetPath).PSIsContainer) {
            Get-ChildItem -LiteralPath $TargetPath -Recurse -File -Include "*.js","*.ts","*.vue","*.html","*.py","*.php","*.env*" | Select-Object -First 60
        } else {
            @(Get-Item -LiteralPath $TargetPath)
        }

        $rules = @(
            @{ Id="RECAPTCHA-TEST"; Sev="HIGH";     Rx="6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI"; Msg="Google Official Test reCAPTCHA Key terdeteksi (selalu lolos bot)." },
            @{ Id="EMPTY-CSRF";     Sev="HIGH";     Rx='name=["'']csrf[_-]?token["''][^>]*value=["'']\s*["'']'; Msg="Input hidden csrf_token bernilai kosong." },
            @{ Id="STORAGE-JWT";    Sev="MEDIUM";   Rx="(localStorage|sessionStorage)\.(getItem|setItem)\(\s*['""](token|jwt|access_token)"; Msg="Penyimpanan token sesi di localStorage/sessionStorage (rentan dicuri saat XSS)." },
            @{ Id="DOM-XSS-SINK";   Sev="MEDIUM";   Rx="(\.innerHTML\s*=|v-html\s*=|dangerouslySetInnerHTML|\beval\s*\()"; Msg="Sink DOM XSS terdeteksi — wajib sanitasi DOMPurify / gunakan textContent." },
            @{ Id="HARDCODED-KEY";  Sev="CRITICAL"; Rx="(BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|sk_live_[0-9a-zA-Z]{16,}|ghp_[0-9a-zA-Z]{30,})"; Msg="Indikasi kunci rahasia / private key tertanam di source code." },
            @{ Id="INTERNAL-URL";   Sev="LOW";      Rx="https?://(localhost|127\.0\.0\.1)(:\d+)?/[a-zA-Z0-9_/-]+"; Msg="URL layanan internal localhost terekspos pada kode." }
        )

        foreach ($f in $files) {
            $txt = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue
            if (-not $txt) { continue }
            foreach ($r in $rules) {
                if ($txt -match $r.Rx) {
                    $findings += [PSCustomObject]@{
                        Severity = $r.Sev
                        Rule     = $r.Id
                        File     = $f.Name
                        Detail   = $r.Msg
                    }
                }
            }
        }
    } elseif ($TargetPath) {
        Write-Host "  [!] Path tidak ditemukan: $TargetPath" -ForegroundColor Red
    }

    if ($findings.Count -eq 0) {
        Write-Host "  [PASS] 0 anti-pattern berbahaya ditemukan." -ForegroundColor Green
    } else {
        foreach ($fn in $findings) {
            $col = if ($fn.Severity -in @("CRITICAL", "HIGH")) { "Red" } elseif ($fn.Severity -eq "MEDIUM") { "Yellow" } else { "Cyan" }
            Write-Host ("  [{0,-8}] {1,-16} ({2}) -> {3}" -f $fn.Severity, $fn.Rule, $fn.File, $fn.Detail) -ForegroundColor $col
        }
    }
    Save-AuditRecord -Mode "STATIC_LINT" -Subject $(if ($TargetPath){$TargetPath}else{"JWT-Only"}) -ResultLabel "$($findings.Count) Temuan" -Detail "Offline static security scan"
}

function Invoke-Cvss31Calculator {
    param([string]$VectorString)

    # Parse AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
    $map = @{ AV="N"; AC="L"; PR="N"; UI="N"; S="U"; C="H"; I="N"; A="N" }
    foreach ($part in ($VectorString -replace "^CVSS:3\.[01]/", "") -split "/") {
        if ($part -match "^([A-Z]+):([A-Z])$") {
            $map[$Matches[1]] = $Matches[2]
        }
    }

    $avW = @{ N=0.85; A=0.62; L=0.55; P=0.20 }[$map.AV]
    $acW = @{ L=0.77; H=0.44 }[$map.AC]
    $uiW = @{ N=0.85; R=0.62 }[$map.UI]
    $cW  = @{ N=0.0;  L=0.22; H=0.56 }[$map.C]
    $iW  = @{ N=0.0;  L=0.22; H=0.56 }[$map.I]
    $aW  = @{ N=0.0;  L=0.22; H=0.56 }[$map.A]
    $prW = if ($map.S -eq "C") { @{ N=0.85; L=0.68; H=0.50 }[$map.PR] } else { @{ N=0.85; L=0.62; H=0.27 }[$map.PR] }

    $iss = 1.0 - ((1.0 - $cW) * (1.0 - $iW) * (1.0 - $aW))
    $impact = if ($map.S -eq "U") { 6.42 * $iss } else { 7.52 * ($iss - 0.029) - 3.25 * [math]::Pow(($iss - 0.02), 15) }
    $exploit = 8.22 * $avW * $acW * $prW * $uiW

    if ($impact -le 0) {
        $baseScore = 0.0
    } else {
        $raw = if ($map.S -eq "U") { $impact + $exploit } else { 1.08 * ($impact + $exploit) }
        $cap = [math]::Min($raw, 10.0)
        $baseScore = [math]::Ceiling([math]::Round($cap * 100000.0) / 10000.0) / 10.0
    }

    $sev = if ($baseScore -eq 0) { "NONE" } elseif ($baseScore -le 3.9) { "LOW" } elseif ($baseScore -le 6.9) { "MEDIUM" } elseif ($baseScore -le 8.9) { "HIGH" } else { "CRITICAL" }
    $fullVec = "CVSS:3.1/AV:$($map.AV)/AC:$($map.AC)/PR:$($map.PR)/UI:$($map.UI)/S:$($map.S)/C:$($map.C)/I:$($map.I)/A:$($map.A)"

    $col = if ($sev -in @("CRITICAL", "HIGH")) { "Red" } elseif ($sev -eq "MEDIUM") { "Yellow" } else { "Green" }
    Write-Host "`n  VEKTOR RESMI : $fullVec" -ForegroundColor Cyan
    Write-Host ("  SKOR CVSS 3.1: {0:N1} ({1})" -f $baseScore, $sev) -ForegroundColor $col
    Write-Host "  PENGINGAT ANTI-N/A BUG BOUNTY:" -ForegroundColor Yellow
    Write-Host "   - Jangan submit 'No Rate Limit' tanpa bukti ATO nyata." -ForegroundColor Gray
    Write-Host "   - Jangan submit 'CORS Reflection' tanpa Allow-Credentials: true." -ForegroundColor Gray
    Write-Host "   - Jangan submit flag debug lokal opt-in yang diaktifkan sendiri oleh pengguna." -ForegroundColor Gray
    Write-Host "   - Jangan submit pembacaan profil sendiri (/users/me) sebagai IDOR." -ForegroundColor Gray

    Save-AuditRecord -Mode "CVSS_CALC" -Subject $fullVec -ResultLabel "$baseScore ($sev)" -Detail "Official FIRST.org CVSS v3.1 calculation"
}

function Show-AuditHistory {
    Write-Host "`n[*] Riwayat Audit Lokal PowerShell ($Script:LogHistoryFile):" -ForegroundColor Cyan
    if (-not (Test-Path -LiteralPath $Script:LogHistoryFile)) {
        Write-Host "  Belum ada riwayat tersimpan." -ForegroundColor DarkGray
        return
    }
    $items = ConvertFrom-Json (Get-Content -LiteralPath $Script:LogHistoryFile -Raw)
    if (-not $items) {
        Write-Host "  Belum ada riwayat tersimpan." -ForegroundColor DarkGray
        return
    }
    foreach ($it in @($items)) {
        Write-Host ("  [{0}] [{1,-15}] {2,-28} -> {3}" -f $it.Timestamp, $it.Mode, $it.Target, $it.Result) -ForegroundColor White
    }
}

function Start-InteractiveMenu {
    while ($true) {
        Write-Banner
        Write-Host "  [1] Audit Postur Keamanan Domain Pasif (Grade A+ s.d. F + Export MD)" -ForegroundColor White
        Write-Host "  [2] Audit Hardening Pertahanan Windows Lokal (Defender/Firewall/UAC/Ports)" -ForegroundColor White
        Write-Host "  [3] Offline Static Code & JWT Security Linter (File/Folder/Token)" -ForegroundColor White
        Write-Host "  [4] Kalkulator Resmi CVSS v3.1 & Pengingat 7-Gate Anti-N/A" -ForegroundColor White
        Write-Host "  [5] Lihat Riwayat Audit Tersimpan" -ForegroundColor White
        Write-Host "  [Q] Keluar" -ForegroundColor Yellow
        Write-Host ""
        $choice = (Read-Host "  Pilih menu [1-5 / Q]").Trim().ToUpper()

        try {
            switch ($choice) {
                "1" {
                    $dom = Read-Host "  Masukkan domain publik (contoh: cloudflare.com)"
                    $ack = (Read-Host "  Konfirmasi otorisasi pemilik aset / cakupan VDP resmi? [Y/N]").Trim().ToUpper()
                    $exp = Read-Host "  Opsional - nama file laporan .md (kosongkan jika tidak perlu)"
                    Invoke-DomainPostureAudit -DomainInput $dom -IsAuthorized ($ack -eq "Y") -OutFile $exp
                }
                "2" {
                    Invoke-LocalWindowsHardeningAudit
                }
                "3" {
                    $p = Read-Host "  Masukkan path file/folder kode lokal (kosongkan jika hanya cek JWT)"
                    $j = Read-Host "  Opsional - tempel string JWT untuk cek TTL & klaim"
                    Invoke-StaticCodeAndJwtLint -TargetPath $p -JwtString $j
                }
                "4" {
                    $v = Read-Host "  Masukkan vektor CVSS 3.1 (Enter untuk default AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N)"
                    if (-not $v) { $v = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" }
                    Invoke-Cvss31Calculator -VectorString $v
                }
                "5" {
                    Show-AuditHistory
                }
                "Q" {
                    Write-Host "`n  Keluar dari ASTRA SecPulse PowerShell. Siap, Komandan!" -ForegroundColor Green
                    break
                }
                default {
                    Write-Host "  [!] Pilihan tidak dikenal. Ketik angka 1 sampai 5 atau Q." -ForegroundColor Yellow
                }
            }
        } catch {
            Write-Host "`n  [ERROR] $($_.Exception.Message)" -ForegroundColor Red
        }
        Write-Host ""
        [void](Read-Host "  Tekan [Enter] untuk kembali ke menu utama")
    }
}

# Entrypoint Dispatcher
switch ($Action) {
    "Domain"    { Write-Banner; Invoke-DomainPostureAudit -DomainInput $Target -IsAuthorized ([bool]$Authorized) -OutFile $ExportReport }
    "LocalHost" { Write-Banner; Invoke-LocalWindowsHardeningAudit }
    "Lint"      { Write-Banner; Invoke-StaticCodeAndJwtLint -TargetPath $Path -JwtString $Jwt }
    "Cvss"      { Write-Banner; Invoke-Cvss31Calculator -VectorString $Vector }
    default     { Start-InteractiveMenu }
}
