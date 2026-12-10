#Requires -Version 7
<#
.SYNOPSIS
  Scan a repo path with the scanner's API (/api/v1) and print the result. For scripts and CI.

.EXAMPLE
  .\scan-api.ps1 -Path C:\Code\myrepo
  .\scan-api.ps1 -Path C:\Code\myrepo -FailOn high, secrets      # exit 1 if any critical/high CVE or secret
  .\scan-api.ps1 -Path C:\Code -NoWait                            # start it, print the id, return
  .\scan-api.ps1 -RepoUrl https://github.com/org/repo.git -Url https://192.168.10.200:8443
  .\scan-api.ps1 -Path C:\Code\myrepo -OutFile report.json        # also save every finding
  .\scan-api.ps1 -Path C:\Code\infra -Misconfig -FailOn misconfig  # Trivy IaC check; exit 1 on critical/high

.NOTES
  The token is -Token, else $env:SCANNER_API_TOKEN, else SCANNER_API_TOKEN in .env next to this script.
  The scanner's own certificate (certs\cvescanner.crt, written by start.ps1) is trusted for these calls only;
  nothing is added to the Windows certificate store.
  Paths are the ones the scan page accepts: a folder inside a shared folder (see GET /api/v1/health).
  -Misconfig also runs Trivy's misconfiguration check (Dockerfile, Kubernetes, Terraform, Helm, CloudFormation ...).
  -FailOn misconfig turns -Misconfig on by itself.
  -FailOn: critical / high = critical (or high) dependency CVEs, kev = known exploited CVEs, secrets = any secret,
  misconfig = any critical/high misconfiguration, any = any vulnerability, secret or misconfiguration at all.
  Exit codes: 0 = done (and no -FailOn condition met), 1 = a -FailOn condition was met, 2 = error.
#>
[CmdletBinding()]
param(
    [string[]]$Path,
    [string[]]$RepoUrl,
    [string]$Url,
    [string]$Token,
    [ValidateSet("any", "critical", "high", "kev", "secrets", "misconfig")]
    [string[]]$FailOn,
    [switch]$NoWait,
    [int]$Timeout = 3600,            # seconds to wait for the scan
    [switch]$SkipOsv,
    [switch]$SkipSecrets,
    [switch]$Misconfig,              # also check IaC files for misconfigurations with Trivy
    [switch]$NoExpand,               # scan a plain folder as one target instead of the git repos inside it
    [string]$OutFile,                # save the full report (every finding) as JSON
    [string]$CertFile = (Join-Path $PSScriptRoot "certs\cvescanner.crt"),
    [switch]$Insecure,               # accept any certificate (not recommended)
    [switch]$PassThru                # also output the scan object
)

$ErrorActionPreference = "Stop"

function Get-DotEnv([string]$key) {
    $file = Join-Path $PSScriptRoot ".env"
    if (-not (Test-Path $file)) { return $null }
    foreach ($line in Get-Content $file) {
        if ($line -match "^\s*$([regex]::Escape($key))\s*=(.*)$") { return $Matches[1].Trim().Trim('"').Trim("'") }
    }
    return $null
}

function Fail([string]$msg) { Write-Host $msg -ForegroundColor Red; exit 2 }

if (-not $Path -and -not $RepoUrl) { Fail "Give -Path (a folder) and/or -RepoUrl (an https git URL)." }

if (-not $Url) {
    $https = (Get-DotEnv "HTTPS") -notin @("0", "false", "no", "off")
    $Url = if ($https) { "https://localhost:$((Get-DotEnv 'HTTPS_PORT') ?? '8443')" } else { "http://localhost:$((Get-DotEnv 'PORT') ?? '8080')" }
}
$Url = $Url.TrimEnd("/")
if (-not $Token) { $Token = $env:SCANNER_API_TOKEN }
if (-not $Token) { $Token = Get-DotEnv "SCANNER_API_TOKEN" }

# HttpClient that also trusts the scanner's own certificate (exact match), without touching the cert store
if (-not ("ScanApiHttp" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class ScanApiHttp {
    public static HttpClient Create(string pinnedSha256, bool insecure) {
        var h = new HttpClientHandler();
        if (insecure) {
            h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;
        } else if (!string.IsNullOrEmpty(pinnedSha256)) {
            h.ServerCertificateCustomValidationCallback = (m, c, ch, e) =>
                e == SslPolicyErrors.None ||
                (c != null && string.Equals(c.GetCertHashString(HashAlgorithmName.SHA256), pinnedSha256, StringComparison.OrdinalIgnoreCase));
        }
        return new HttpClient(h) { Timeout = TimeSpan.FromSeconds(120) };
    }
}
"@
}
$pin = $null
if ($Url.StartsWith("https://") -and -not $Insecure -and (Test-Path $CertFile)) {
    $pin = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path $CertFile).Path).GetCertHashString("SHA256")
}
$client = [ScanApiHttp]::Create($pin, [bool]$Insecure)
if ($Token) { $client.DefaultRequestHeaders.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new("Bearer", $Token) }

function Invoke-Api([string]$method, [string]$path, $body) {
    $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($method), "$Url$path")
    if ($null -ne $body) {
        $req.Content = [System.Net.Http.StringContent]::new(($body | ConvertTo-Json -Depth 5), [Text.Encoding]::UTF8, "application/json")
    }
    try { $resp = $client.SendAsync($req).GetAwaiter().GetResult() }
    catch {
        $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
        $hint = if ($e.Message -match "certificate|SSL") { " (run start.ps1 to write certs\cvescanner.crt, or pass -CertFile)" } else { "" }
        Fail "Cannot reach $Url$path : $($e.Message)$hint"
    }
    $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    $data = $null
    try { $data = $text | ConvertFrom-Json } catch { }
    if (-not $resp.IsSuccessStatusCode) {
        $msg = if ($data.error) { $data.error } else { $text }
        Fail "$method $path -> $([int]$resp.StatusCode): $msg"
    }
    return @{ data = $data; text = $text }
}

$localPaths = foreach ($p in $Path) {
    # A relative or local Windows path is made absolute; container paths (/repos/...) are sent as they are
    if (-not $p.StartsWith("/") -and (Test-Path -LiteralPath $p)) { (Resolve-Path -LiteralPath $p).Path } else { $p }
}
$body = @{
    paths     = @($localPaths)
    urls      = @($RepoUrl | Where-Object { $_ })
    osv       = -not $SkipOsv
    secrets   = -not $SkipSecrets
    misconfig = [bool]$Misconfig -or ($FailOn -contains "misconfig")
    expand    = -not $NoExpand
}
$scan = (Invoke-Api POST "/api/v1/scans" $body).data
Write-Host "Scan $($scan.id) started: $($scan.targets -join ', ')"

if ($NoWait) {
    Write-Host "Check it with: GET $Url/api/v1/scans/$($scan.id)"
    if ($PassThru) { $scan }
    exit 0
}

$sw = [Diagnostics.Stopwatch]::StartNew()
$last = ""
while ($scan.status -in @("queued", "running")) {
    if ($sw.Elapsed.TotalSeconds -gt $Timeout) { Fail "Gave up after $Timeout s; the scan goes on: $Url/api/v1/scans/$($scan.id)" }
    Start-Sleep -Seconds 3
    $scan = (Invoke-Api GET "/api/v1/scans/$($scan.id)").data
    $now = if ($scan.status -eq "queued") { "waiting for another scan to finish" } else { $scan.current }
    if ($now -and $now -ne $last) { Write-Host "  $now"; $last = $now }
}

if ($scan.status -ne "done" -or -not $scan.summary) {
    Fail "Scan $($scan.id) ended with status '$($scan.status)'. $($scan.error)`n$(($scan.log | Select-Object -Last 5) -join "`n")"
}

$s = $scan.summary
$mc = [int]($s.misconfigs ?? 0)
$mcHigh = [int]($s.misconfig_critical_high ?? 0)
$color = if ($s.critical_high -or $s.secrets -or $mcHigh) { "Yellow" } else { "Green" }
Write-Host ("Done in {0:n0} s: {1} repo(s), {2} vulnerabilities ({3} critical/high, {4} known exploited), {5} secret(s), {6} misconfiguration(s) ({7} critical/high)" -f `
        $sw.Elapsed.TotalSeconds, $s.repos, $s.vulns, $s.critical_high, $s.kev, $s.secrets, $mc, $mcHigh) -ForegroundColor $color
foreach ($r in $scan.repos) {
    if ($r.error) { Write-Host "  $($r.name): ERROR $($r.error)" -ForegroundColor Red; continue }
    $line = "  {0}: {1} vulns, {2} critical/high, {3} secrets" -f $r.name, $r.vulns, $r.critical_high, $r.secrets
    if ($r.misconfig_status -and $r.misconfig_status -ne "skipped") {
        $line += ", {0} misconfigs ({1} critical/high)" -f ($r.misconfigs ?? 0), ($r.misconfig_critical_high ?? 0)
        if ($r.misconfig_status -ne "ok") { $line += " [trivy: $($r.misconfig_status)]" }
    }
    Write-Host $line
}
Write-Host "Report: $($scan.links.view)"

if ($OutFile) {
    $full = Invoke-Api GET "/api/v1/scans/$($scan.id)/report"
    [IO.File]::WriteAllText([IO.Path]::GetFullPath($OutFile, (Get-Location).Path), $full.text)
    Write-Host "Saved the full report to $OutFile"
}
if ($PassThru) { $scan }

$crit = 0
if ($s.by_severity -and $s.by_severity.CRITICAL) { $crit = $s.by_severity.CRITICAL }
$hit = @()
foreach ($f in $FailOn) {
    switch ($f) {
        "any" { if ($s.vulns -or $s.secrets -or $mc) { $hit += "findings" } }
        "critical" { if ($crit) { $hit += "$crit critical" } }
        "high" { if ($s.critical_high) { $hit += "$($s.critical_high) critical/high" } }
        "kev" { if ($s.kev) { $hit += "$($s.kev) known exploited" } }
        "secrets" { if ($s.secrets) { $hit += "$($s.secrets) secret(s)" } }
        "misconfig" { if ($mcHigh) { $hit += "$mcHigh critical/high misconfiguration(s)" } }
    }
}
if ($hit) { Write-Host "Failing: $($hit -join ', ')" -ForegroundColor Red; exit 1 }
exit 0
