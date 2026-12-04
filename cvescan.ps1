<#
.SYNOPSIS
  Combined code scanner: OSV-Scanner (dependency CVEs + fixed versions) and
  Gitleaks (secrets in the full Git commit history).

.EXAMPLE
  .\cvescan.ps1 -Path C:\src\myrepo
  .\cvescan.ps1 -Path . -OutDir .\reports -Open
  .\cvescan.ps1 -Install            # installs osv-scanner + gitleaks via winget

.NOTES
  Exit codes: 0 = clean, 1 = findings, 2 = tool/setup error.
#>
[CmdletBinding()]
param(
    [string]$Path = ".",
    [string]$OutDir,
    [switch]$Install,
    [switch]$SkipOsv,
    [switch]$SkipSecrets,
    [switch]$ShowSecrets,   # by default Gitleaks output is redacted
    [switch]$Open           # open the HTML report when done
)

$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------- tools ----
$Tools = @{
    "osv-scanner" = "Google.OSVScanner"
    "gitleaks"    = "Gitleaks.Gitleaks"
}

function Refresh-Path {
    $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" +
                [Environment]::GetEnvironmentVariable("Path", "User")
}

if ($Install) {
    foreach ($t in $Tools.GetEnumerator()) {
        if (Get-Command $t.Key -ErrorAction SilentlyContinue) {
            Write-Host "[ok] $($t.Key) already installed" -ForegroundColor Green
            continue
        }
        Write-Host "Installing $($t.Key) ($($t.Value)) via winget..." -ForegroundColor Cyan
        winget install --id $t.Value -e --accept-source-agreements --accept-package-agreements
    }
    Refresh-Path
    Write-Host "Done. Open a new terminal if the tools are not found yet."
    exit 0
}

$missing = @()
if (-not $SkipOsv -and -not (Get-Command osv-scanner -ErrorAction SilentlyContinue)) { $missing += "osv-scanner" }
if (-not $SkipSecrets -and -not (Get-Command gitleaks -ErrorAction SilentlyContinue)) { $missing += "gitleaks" }
if ($missing) {
    Write-Host "Missing tools: $($missing -join ', ')" -ForegroundColor Red
    Write-Host "Run:  .\cvescan.ps1 -Install"
    $missing | ForEach-Object { Write-Host "  or: winget install --id $($Tools[$_]) -e" }
    exit 2
}

# ---------------------------------------------------------------- setup ----
$Target = (Resolve-Path $Path).Path
$stamp  = Get-Date -Format "yyyyMMdd-HHmmss"
if (-not $OutDir) { $OutDir = Join-Path (Get-Location) "scan-reports\$stamp" }
New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

$osvJson  = Join-Path $OutDir "osv-raw.json"
$leakJson = Join-Path $OutDir "gitleaks-raw.json"

$isGit = $false
try { git -C $Target rev-parse --is-inside-work-tree 2>$null | Out-Null; $isGit = ($LASTEXITCODE -eq 0) } catch {}

Write-Host ""
Write-Host "=== Code scan: $Target ===" -ForegroundColor Cyan
Write-Host "Reports -> $OutDir"

# ------------------------------------------------------------ OSV scan ----
function Get-FixedVersions($vuln, $pkg) {
    $fixed = @()
    foreach ($a in @($vuln.affected)) {
        if (-not $a.package) { continue }
        if ($a.package.name -ne $pkg.name) { continue }
        if ($pkg.ecosystem -and $a.package.ecosystem -and ($a.package.ecosystem -split ':')[0] -ne ($pkg.ecosystem -split ':')[0]) { continue }
        foreach ($r in @($a.ranges)) {
            foreach ($e in @($r.events)) { if ($e.fixed) { $fixed += $e.fixed } }
        }
    }
    $fixed | Select-Object -Unique
}

function Get-Severity($vuln, $groups) {
    $g = $groups | Where-Object { $_.ids -contains $vuln.id } | Select-Object -First 1
    $score = $null
    if ($g -and $g.max_severity) { [double]::TryParse($g.max_severity, [ref]$score) | Out-Null }
    $label = $vuln.database_specific.severity
    if (-not $label -and $null -ne $score) {
        $label = if ($score -ge 9) { "CRITICAL" } elseif ($score -ge 7) { "HIGH" } elseif ($score -ge 4) { "MODERATE" } elseif ($score -gt 0) { "LOW" } else { "UNKNOWN" }
    }
    if (-not $label) { $label = "UNKNOWN" }
    [pscustomobject]@{ Label = $label.ToUpper(); Score = $score }
}

$cves = @()
$osvStatus = "skipped"
if (-not $SkipOsv) {
    Write-Host "`n[1/2] OSV-Scanner: dependency vulnerabilities..." -ForegroundColor Cyan
    & osv-scanner scan source -r $Target --format json --output $osvJson 2>&1 |
        ForEach-Object { Write-Verbose "$_" }
    $code = $LASTEXITCODE
    # 0 = clean, 1 = vulns found, 128 = no lockfiles/packages found
    if ($code -eq 128) {
        $osvStatus = "no supported lockfiles/manifests found"
        Write-Host "  No supported lockfiles found." -ForegroundColor Yellow
    } elseif ($code -gt 1) {
        $osvStatus = "error (exit $code)"
        Write-Host "  osv-scanner failed (exit $code). Re-run with -Verbose." -ForegroundColor Red
    } else {
        $osvStatus = "ok"
        $osv = Get-Content $osvJson -Raw | ConvertFrom-Json
        foreach ($res in @($osv.results)) {
            $src = $res.source.path
            if ($src -and $src.StartsWith($Target)) { $src = $src.Substring($Target.Length).TrimStart('\','/') }
            foreach ($p in @($res.packages)) {
                foreach ($v in @($p.vulnerabilities)) {
                    if (-not $v) { continue }
                    $sev   = Get-Severity $v $p.groups
                    $fixed = @(Get-FixedVersions $v $p.package)
                    $cveIds = @(@($v.id) + @($v.aliases) | Where-Object { $_ -like "CVE-*" } | Select-Object -Unique)
                    $cves += [pscustomobject]@{
                        Severity   = $sev.Label
                        Score      = $sev.Score
                        Id         = $v.id
                        CVE        = ($cveIds -join ", ")
                        Package    = $p.package.name
                        Version    = $p.package.version
                        Ecosystem  = $p.package.ecosystem
                        FixedIn    = if ($fixed) { $fixed -join ", " } else { "no fix available" }
                        Summary    = $v.summary
                        Source     = $src
                        Url        = "https://osv.dev/vulnerability/$($v.id)"
                    }
                }
            }
        }
    }
}

# --------------------------------------------------------- Gitleaks scan ----
$secrets = @()
$leakStatus = "skipped"
if (-not $SkipSecrets) {
    $mode = if ($isGit) { "git" } else { "dir" }
    $what = if ($isGit) { "full Git commit history" } else { "files (not a Git repo)" }
    Write-Host "`n[2/2] Gitleaks: secrets in $what..." -ForegroundColor Cyan
    $glArgs = @($mode, $Target, "--report-format", "json", "--report-path", $leakJson, "--no-banner", "--exit-code", "0")
    if (-not $ShowSecrets) { $glArgs += "--redact" }
    & gitleaks @glArgs 2>&1 | ForEach-Object { Write-Verbose "$_" }
    if ($LASTEXITCODE -ne 0) {
        $leakStatus = "error (exit $LASTEXITCODE)"
        Write-Host "  gitleaks failed (exit $LASTEXITCODE). Re-run with -Verbose." -ForegroundColor Red
    } else {
        $leakStatus = "ok ($mode mode)"
        $raw = if (Test-Path $leakJson) { Get-Content $leakJson -Raw } else { "[]" }
        foreach ($l in @($raw | ConvertFrom-Json)) {
            if (-not $l) { continue }
            $secrets += [pscustomobject]@{
                Rule        = $l.RuleID
                Description = $l.Description
                File        = $l.File
                Line        = $l.StartLine
                Commit      = if ($l.Commit) { $l.Commit.Substring(0, [Math]::Min(10, $l.Commit.Length)) } else { "" }
                Author      = $l.Author
                Date        = $l.Date
                Secret      = $l.Secret
                StillInHead = $false
                Fingerprint = $l.Fingerprint
            }
        }
        # Flag secrets whose file still exists in the current checkout
        foreach ($s in $secrets) {
            if ($s.File -and (Test-Path (Join-Path $Target $s.File))) { $s.StillInHead = $true }
        }
    }
}

# ------------------------------------------------------------- summary ----
$sevOrder = @{ CRITICAL = 0; HIGH = 1; MODERATE = 2; MEDIUM = 2; LOW = 3; UNKNOWN = 4 }
$cves = @($cves | Sort-Object @{ e = { $sevOrder[$_.Severity] } }, Package, Id)

Write-Host "`n=== Dependency vulnerabilities ($($cves.Count)) ===" -ForegroundColor Cyan
if ($cves) {
    $cves | Format-Table Severity, Id, CVE, Package, Version, FixedIn -AutoSize -Wrap | Out-String -Width 220 | Write-Host
    # Upgrade plan: highest fixed version per package
    Write-Host "Upgrade plan (minimum version that fixes all known vulns):" -ForegroundColor Yellow
    $cves | Group-Object Ecosystem, Package, Version | ForEach-Object {
        $f = $_.Group | Where-Object { $_.FixedIn -ne "no fix available" } |
             ForEach-Object { $_.FixedIn -split ", " } | Select-Object -Unique
        $best = $f | Sort-Object { try { [version](($_ -replace '[^0-9.]', '') -replace '\.$', '') } catch { [version]"0.0" } } | Select-Object -Last 1
        $first = $_.Group[0]
        $tgt = if ($best) { "-> $best" } else { "-> no fix yet" }
        Write-Host ("  {0,-10} {1}@{2} {3}  ({4} vulns)" -f $first.Ecosystem, $first.Package, $first.Version, $tgt, $_.Count)
    }
} else { Write-Host "  None found ($osvStatus)." -ForegroundColor Green }

Write-Host "`n=== Secrets in history ($($secrets.Count)) ===" -ForegroundColor Cyan
if ($secrets) {
    $secrets | Format-Table Rule, File, Line, Commit, Author, Date, StillInHead -AutoSize | Out-String -Width 220 | Write-Host
    Write-Host "  Rotate every secret listed - removing it from HEAD does not remove it from history." -ForegroundColor Yellow
} else { Write-Host "  None found ($leakStatus)." -ForegroundColor Green }

# ------------------------------------------------------------- reports ----
$combined = [pscustomobject]@{
    target    = $Target
    scannedAt = (Get-Date).ToString("o")
    osv       = @{ status = $osvStatus; findings = $cves }
    gitleaks  = @{ status = $leakStatus; findings = $secrets }
}
$combined | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $OutDir "report.json") -Encoding utf8
$cves    | Export-Csv (Join-Path $OutDir "vulnerabilities.csv") -NoTypeInformation -Encoding utf8
$secrets | Export-Csv (Join-Path $OutDir "secrets.csv") -NoTypeInformation -Encoding utf8

function H($s) { [System.Net.WebUtility]::HtmlEncode([string]$s) }
$sevColor = @{ CRITICAL = "#b91c1c"; HIGH = "#ea580c"; MODERATE = "#ca8a04"; MEDIUM = "#ca8a04"; LOW = "#2563eb"; UNKNOWN = "#6b7280" }
$cveRows = ($cves | ForEach-Object {
    "<tr><td><span class='sev' style='background:$($sevColor[$_.Severity])'>$(H $_.Severity)</span></td>" +
    "<td><a href='$(H $_.Url)'>$(H $_.Id)</a></td><td>$(H $_.CVE)</td><td>$(H $_.Package)</td><td>$(H $_.Version)</td>" +
    "<td class='fix'>$(H $_.FixedIn)</td><td>$(H $_.Ecosystem)</td><td>$(H $_.Source)</td><td>$(H $_.Summary)</td></tr>"
}) -join "`n"
$secRows = ($secrets | ForEach-Object {
    $head = if ($_.StillInHead) { "<b style='color:#b91c1c'>yes</b>" } else { "no" }
    "<tr><td>$(H $_.Rule)</td><td>$(H $_.File)</td><td>$(H $_.Line)</td><td><code>$(H $_.Commit)</code></td>" +
    "<td>$(H $_.Author)</td><td>$(H $_.Date)</td><td>$head</td><td><code>$(H $_.Secret)</code></td></tr>"
}) -join "`n"
$counts = ($cves | Group-Object Severity | ForEach-Object { "<span class='sev' style='background:$($sevColor[$_.Name])'>$($_.Name): $($_.Count)</span>" }) -join " "

$html = @"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>Code scan - $(H (Split-Path $Target -Leaf))</title>
<style>
body{font-family:Segoe UI,system-ui,sans-serif;margin:2rem;color:#111;background:#fafafa}
h1{margin:0 0 .25rem}.meta{color:#555;margin-bottom:1.5rem}
table{border-collapse:collapse;width:100%;background:#fff;margin-bottom:2rem;font-size:.9rem}
th,td{border:1px solid #e5e7eb;padding:.4rem .6rem;text-align:left;vertical-align:top}
th{background:#f3f4f6}.sev{color:#fff;padding:.1rem .45rem;border-radius:4px;font-size:.8rem;font-weight:600}
.fix{color:#047857;font-weight:600}.ok{color:#047857}
</style></head><body>
<h1>Code scan report</h1>
<div class="meta">$(H $Target) &middot; $(Get-Date -Format "yyyy-MM-dd HH:mm")<br>OSV-Scanner: $(H $osvStatus) &middot; Gitleaks: $(H $leakStatus)</div>
<h2>Dependency vulnerabilities ($($cves.Count))</h2><p>$counts</p>
$(if ($cves) { "<table><tr><th>Severity</th><th>ID</th><th>CVE</th><th>Package</th><th>Version</th><th>Fixed in</th><th>Ecosystem</th><th>Lockfile</th><th>Summary</th></tr>$cveRows</table>" } else { "<p class='ok'>None found.</p>" })
<h2>Secrets in Git history ($($secrets.Count))</h2>
$(if ($secrets) { "<p>Rotate every secret below &mdash; deleting it from the current code does not remove it from history.</p><table><tr><th>Rule</th><th>File</th><th>Line</th><th>Commit</th><th>Author</th><th>Date</th><th>File still in HEAD</th><th>Secret</th></tr>$secRows</table>" } else { "<p class='ok'>None found.</p>" })
</body></html>
"@
$htmlPath = Join-Path $OutDir "report.html"
$html | Set-Content $htmlPath -Encoding utf8

Write-Host "`nReports: $OutDir" -ForegroundColor Cyan
Write-Host "  report.html, report.json, vulnerabilities.csv, secrets.csv, osv-raw.json, gitleaks-raw.json"
if ($Open) { Start-Process $htmlPath }

if ($osvStatus -like "error*" -or $leakStatus -like "error*") { exit 2 }
if ($cves.Count -or $secrets.Count) { exit 1 }
exit 0
