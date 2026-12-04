<#
.SYNOPSIS
  Start the scanner web GUI and choose where it can be opened from.

.EXAMPLE
  .\start.ps1                        # asks: this PC only, all addresses, or one address
  .\start.ps1 -Listen localhost      # https://localhost:8443 only
  .\start.ps1 -Listen all            # localhost + every network address of this PC
  .\start.ps1 -Listen 192.168.10.200 # localhost + that address
  .\start.ps1 -Listen all -Build     # rebuild the image first
  .\start.ps1 -TrustCert             # also trust the scanner's certificate for your Windows user

.NOTES
  The choice is saved in .env (BIND_ADDR, COMPOSE_FILE, PUBLISHED_URLS), so a later plain
  "docker compose up -d" keeps it. Opening the scanner to the network requires a sign-in:
  if SCANNER_PASSWORD is not set yet, a random one is generated, saved in .env and shown once.
  The same goes for SCANNER_API_TOKEN, the token for the JSON API (/api/v1, see scan-api.ps1).
  The scanner serves HTTPS with its own self-signed certificate (HTTPS=0 in .env for plain HTTP);
  the certificate is copied to certs\cvescanner.crt for importing on other PCs.
#>
[CmdletBinding()]
param(
    [string]$Listen,
    [switch]$Build,
    [switch]$TrustCert
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$envFile = Join-Path $PSScriptRoot ".env"
if (-not (Test-Path $envFile)) { New-Item -ItemType File $envFile | Out-Null }

function Get-EnvValue([string]$key) {
    $line = Get-Content $envFile | Where-Object { $_ -match "^\s*$key\s*=" } | Select-Object -Last 1
    if ($line) { ($line -split "=", 2)[1].Trim().Trim('"') } else { "" }
}

function Set-EnvValue([string]$key, [string]$value) {
    $lines = @(Get-Content $envFile)
    $found = $false
    $lines = $lines | ForEach-Object {
        if ($_ -match "^\s*$key\s*=") { $found = $true; "$key=$value" } else { $_ }
    }
    if (-not $found) { $lines += "$key=$value" }
    Set-Content $envFile $lines -Encoding utf8
}

# IPv4 addresses on this PC's real network: connected adapters that have a default gateway
# (skips loopback, VPN, VMware/Hyper-V host-only and Docker/WSL adapters)
$lanIfs = @(Get-NetIPConfiguration -ErrorAction SilentlyContinue |
        Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } |
        ForEach-Object { $_.InterfaceIndex })
$addrs = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
        $_.InterfaceIndex -in $lanIfs -and $_.IPAddress -notmatch '^(127\.|169\.254\.)'
    } | Sort-Object InterfaceAlias, IPAddress)

$port = Get-EnvValue "PORT"; if (-not $port) { $port = "8080" }
$https = (Get-EnvValue "HTTPS") -notin @("0", "false", "no", "off")
$httpsPort = Get-EnvValue "HTTPS_PORT"; if (-not $httpsPort) { $httpsPort = "8443" }
$scheme = if ($https) { "https" } else { "http" }
$webPort = if ($https) { $httpsPort } else { $port }
$current = Get-EnvValue "BIND_ADDR"; if (-not $current) { $current = "127.0.0.1" }

if (-not $Listen) {
    $choices = @(
        [pscustomobject]@{ Bind = "127.0.0.1"; Text = "This PC only        ${scheme}://localhost:$webPort" }
        [pscustomobject]@{ Bind = "0.0.0.0"; Text = "All addresses       localhost + " + (($addrs.IPAddress | ForEach-Object { "${_}:$webPort" }) -join ", ") }
    )
    foreach ($a in $addrs) {
        $choices += [pscustomobject]@{ Bind = $a.IPAddress; Text = ("One address         localhost + {0}:{1}  ({2})" -f $a.IPAddress, $webPort, $a.InterfaceAlias) }
    }
    Write-Host "`nWhere should the scanner be reachable?" -ForegroundColor Cyan
    for ($i = 0; $i -lt $choices.Count; $i++) {
        $mark = if ($choices[$i].Bind -eq $current) { " (current)" } else { "" }
        Write-Host ("  {0}) {1}{2}" -f ($i + 1), $choices[$i].Text, $mark)
    }
    $def = [Math]::Max(0, [array]::FindIndex([object[]]$choices, [Predicate[object]] { param($c) $c.Bind -eq $current })) + 1
    $ans = Read-Host "Choose 1-$($choices.Count) [$def]"
    if (-not $ans) { $ans = $def }
    if (-not ($ans -as [int]) -or [int]$ans -lt 1 -or [int]$ans -gt $choices.Count) { throw "Invalid choice: $ans" }
    $bind = $choices[[int]$ans - 1].Bind
} else {
    $bind = switch -Regex ($Listen) {
        '^(localhost|local|127\.0\.0\.1)$' { "127.0.0.1"; break }
        '^(all|any|lan|0\.0\.0\.0)$' { "0.0.0.0"; break }
        '^\d{1,3}(\.\d{1,3}){3}$' {
            if ($addrs.IPAddress -notcontains $Listen) {
                throw "$Listen is not an address of this PC. Available: $($addrs.IPAddress -join ', ')"
            }
            $Listen; break
        }
        default { throw "Use -Listen localhost, all, or one of: $($addrs.IPAddress -join ', ')" }
    }
}

# Compose files: the main one, the machine-specific override if present, and the localhost
# extra when listening on one specific address
$files = @("docker-compose.yml")
if (Test-Path "docker-compose.override.yml") { $files += "docker-compose.override.yml" }
if ($bind -notin @("127.0.0.1", "0.0.0.0")) { $files += "docker-compose.localhost.yml" }

$urls = @("${scheme}://localhost:$webPort")
if ($bind -eq "0.0.0.0") { $urls += $addrs.IPAddress | ForEach-Object { "${scheme}://${_}:$webPort" } }
elseif ($bind -ne "127.0.0.1") { $urls += "${scheme}://${bind}:$webPort" }

Set-EnvValue "BIND_ADDR" $bind
Set-EnvValue "COMPOSE_FILE" ($files -join ";")
Set-EnvValue "PUBLISHED_URLS" "`"$($urls -join ' ')`""

$newPassword = $null
if ($bind -ne "127.0.0.1" -and -not (Get-EnvValue "SCANNER_PASSWORD")) {
    $bytes = New-Object byte[] 18
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    $newPassword = [Convert]::ToBase64String($bytes).Replace("+", "-").Replace("/", "_")
    Set-EnvValue "SCANNER_PASSWORD" $newPassword
    if (-not (Get-EnvValue "SCANNER_USER")) { Set-EnvValue "SCANNER_USER" "admin" }
}

# Token for the JSON API (/api/v1), used by scan-api.ps1 and CI jobs
$newToken = $null
if (-not (Get-EnvValue "SCANNER_API_TOKEN")) {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    $newToken = [Convert]::ToBase64String($bytes).Replace("+", "-").Replace("/", "_").TrimEnd("=")
    Set-EnvValue "SCANNER_API_TOKEN" $newToken
}

Write-Host "`nStarting the scanner ($($files -join ', '))..." -ForegroundColor Cyan
$composeArgs = @("compose", "up", "-d")
if ($Build) { $composeArgs += "--build" }
& docker @composeArgs
if ($LASTEXITCODE -ne 0) { throw "docker compose failed (exit $LASTEXITCODE)" }

# Wait until it answers
$ok = $false
for ($i = 0; $i -lt 90 -and -not $ok; $i++) {
    try {
        Invoke-WebRequest "${scheme}://127.0.0.1:$webPort/login" -UseBasicParsing -TimeoutSec 2 -SkipCertificateCheck | Out-Null
        $ok = $true
    }
    catch { if ($_.Exception.Response) { $ok = $true } else { Start-Sleep 1 } }
}

Write-Host "`nScanner is $(if ($ok) { 'running' } else { 'starting (not answering yet)' }). Open it at:" -ForegroundColor Green
$urls | ForEach-Object { Write-Host "  $_" }
if ($bind -ne "127.0.0.1") {
    Write-Host "`nSign in as '$(Get-EnvValue 'SCANNER_USER')'." -NoNewline
    if ($newPassword) {
        Write-Host " New password (saved in .env as SCANNER_PASSWORD):" -ForegroundColor Yellow
        Write-Host "  $newPassword"
    } else { Write-Host " Password: SCANNER_PASSWORD in .env." }
}
if ($newToken) {
    Write-Host "`nNew API token (saved in .env as SCANNER_API_TOKEN; scan-api.ps1 reads it from there):" -ForegroundColor Yellow
    Write-Host "  $newToken"
} else { Write-Host "`nAPI: ${scheme}://localhost:$webPort/api (token: SCANNER_API_TOKEN in .env)." }

if ($https -and $ok) {
    New-Item -ItemType Directory -Force (Join-Path $PSScriptRoot "certs") | Out-Null
    $crt = Join-Path $PSScriptRoot "certs\cvescanner.crt"
    Invoke-WebRequest "https://127.0.0.1:$httpsPort/cert.pem" -SkipCertificateCheck -OutFile $crt
    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($crt)
    Write-Host "`nCertificate: certs\cvescanner.crt  (SHA-256 $($cert.GetCertHashString('SHA256')))"
    Write-Host "  Covers: $(($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }).Format($false))"
    $trusted = Get-ChildItem Cert:\CurrentUser\Root | Where-Object Thumbprint -eq $cert.Thumbprint
    if ($TrustCert -and -not $trusted) {
        Write-Host "Adding it to your trusted root certificates (Windows will ask you to confirm)..." -ForegroundColor Cyan
        Import-Certificate -FilePath $crt -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
        Write-Host "  Trusted. Restart the browser to stop the certificate warning."
    } elseif ($trusted) {
        Write-Host "  Already trusted for your Windows user."
    } else {
        Write-Host "  Browsers will warn until it is trusted: run .\start.ps1 -TrustCert, or import the .crt on each PC" -ForegroundColor Yellow
        Write-Host "  (Windows: double-click > Install Certificate > Current User > Trusted Root Certification Authorities)."
    }
}
