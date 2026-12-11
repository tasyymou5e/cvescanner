# CVE & Secrets Scanner

One Docker container with a web GUI that runs:

- **OSV-Scanner** – dependency CVEs, with the fixed version and a per-package upgrade plan
- **Gitleaks** – secrets anywhere in the Git commit history (redacted by default)
- **Trivy** – misconfiguration (IaC) checks for Dockerfile, Kubernetes, Terraform, Helm, CloudFormation and more

## Install with Claude Code

Needs Windows with [Docker Desktop](https://www.docker.com/products/docker-desktop/) running, Git, PowerShell 7 and
[Claude Code](https://claude.com/claude-code). Open Claude Code in the folder you want the scanner in and paste:

```text
Clone https://github.com/tasyymou5e/cvescanner.git into a "cvescanner" folder here and install it:
1. Check that Docker Desktop is running, and that git and PowerShell 7 (pwsh) are installed. Stop and tell me if not.
2. Ask me which folder holds the Git repos I want to scan, and set REPOS_DIR to it in cvescanner\.env.
3. In cvescanner, run: pwsh -File .\start.ps1 -Listen localhost -Build
4. When it is up, check https://localhost:8443/api/v1/health answers (401 is fine: it means the API needs its token).
Do not print SCANNER_PASSWORD or SCANNER_API_TOKEN from .env, and ask me before trusting the certificate
(.\start.ps1 -TrustCert). Then tell me how to open the scanner and how to run .\scan-api.ps1 on a repo.
```

Or from a terminal in one line:

```powershell
claude "Clone https://github.com/tasyymou5e/cvescanner.git and install it as its README's 'Install with Claude Code' section describes"
```

Without Claude Code:

```powershell
git clone https://github.com/tasyymou5e/cvescanner.git; cd cvescanner; .\start.ps1 -Listen localhost -Build
```

`-Listen localhost` keeps it on this PC only; leave it out to choose from a menu (see below).

## Run

1. Set `REPOS_DIR` in `.env` to the folder holding your repos (mounted read-only at `/repos`).
2. `docker compose up -d --build`
3. Open https://localhost:8443, tick local repos and/or paste https Git URLs, click **Scan selected**.

Reports (HTML + JSON) are kept in the `cvescanner_reports` volume and listed on the home page;
each has **Export PDF** (A4 landscape, every finding expanded with its full CVE record; built on first request and cached) and **Download HTML** for a self-contained file.

### Opening it from other PCs (sign-in)

By default the scanner only answers on https://localhost:8443. Run `.\start.ps1` to choose where it can be opened from:

- **This PC only:** `https://localhost:8443`, no sign-in needed.
- **All addresses:** localhost plus every address this PC has on its network (adapters with a default gateway).
- **One address:** localhost plus one address you pick, e.g. `192.168.10.200`.

Or skip the menu: `.\start.ps1 -Listen localhost`, `-Listen all`, or `-Listen 192.168.10.200` (add `-Build` to rebuild).
The script saves the choice in `.env` (`BIND_ADDR`, `COMPOSE_FILE`, `PUBLISHED_URLS`), so a later `docker compose up -d`
keeps it, then prints the addresses, which also appear at the top of the home page.

Anything other than _This PC only_ requires a sign-in. If `SCANNER_PASSWORD` is not set, `start.ps1` generates one,
saves it in `.env` and shows it once; the user name is `SCANNER_USER` (default `admin`). With no password the scanner refuses
to serve pages on the network. Sessions last `SESSION_HOURS` (default 12); failed sign-ins are slowed to about 30 a minute.
The containers run inside Docker Desktop's VM, so they cannot get their own DHCP address; they use this PC's addresses.

### HTTPS

The GUI is served over HTTPS on port 8443 (`HTTPS_PORT`); plain http on port 8080 (`PORT`) only redirects to it.
On first start the scanner creates its own self-signed certificate (EC P-256, valid 825 days) in the `cvescanner_vulndata`
volume, covering `localhost`, `127.0.0.1` and the addresses in `PUBLISHED_URLS` (add more names, e.g. a DNS name, with
`TLS_HOSTNAMES`). It is re-created when a new address is needed or it is within 30 days of expiry, and kept otherwise,
so a rebuild does not change it. The sign-in cookie is marked `Secure`; TLS 1.2 is the minimum.

Browsers warn about a self-signed certificate until it is trusted. `start.ps1` saves it as `certs\cvescanner.crt` and
prints its SHA-256 fingerprint (also shown on the sign-in page, which has a download link at `/cert.pem`):

- **This PC:** `.\start.ps1 -TrustCert` adds it to your Windows user's trusted root certificates (Windows asks to confirm).
- **Other PCs:** copy or download the `.crt`, double-click it > **Install Certificate** > **Current User** >
  **Trusted Root Certification Authorities**. Firefox uses its own store: Settings > Certificates > View Certificates >
  Authorities > Import. Check the fingerprint before trusting it.

To use a real certificate instead, mount it and set `TLS_CERT` and `TLS_KEY` to the PEM files' paths in the container.
`HTTPS=0` in `.env` turns HTTPS off and serves plain http on port 8080 (only sensible for _This PC only_).

### Choosing local folders

- Tick folders in the list, type a full path (e.g. `C:\Projects\api` or `//server/share/repo`) and press **Add**, or click
  **Browse…**. Added folders appear in a list underneath; the × removes a folder.
- **A plain folder is expanded into the Git repositories inside it** (up to `EXPAND_DEPTH` levels deep, default 4, 500 repos max),
  shown as a checklist so you can untick or × individual repos. Untick **Expand plain folders…** under Options to scan
  the folder as one project instead. Uploaded folders are expanded the same way.
- **Browse…** starts at _Shared folders_: `REPOS_DIR` and the whole `C:` drive, which is mounted read-only at `/host/drive`.
  Set `HOST_DRIVE` in `.env` to share a different drive or folder instead.
- **Network shares and other drives:** copy `docker-compose.share.example.yml` to `docker-compose.override.yml`, set
  `NET_SHARE`, `NET_USER`, `NET_PASSWORD` and `EXTRA_ROOTS` in `.env`, then `docker compose up -d`. The share is mounted
  read-only over SMB and shows up in Browse; typed `\\server\share\...` paths map to it.
- **Upload a folder…** works for any folder Windows can open (other drives, mapped drives, UNC shares) with no setup: the
  browser copies it into the container for that scan only and it is deleted afterwards. Dependency and build folders
  (`node_modules`, `venv`, `dist`, ...) are skipped; `.git` is kept so history is still scanned for secrets. Files over
  `UPLOAD_FILE_MAX_MB` (default 100, e.g. disk images) are skipped, and Gitleaks skips them in local folders too. Limit
  `UPLOAD_MAX_MB` (default 4096).

### Scan options

- **Dependency CVEs (OSV-Scanner)**, **Secrets (Gitleaks)** and **Misconfigurations (Trivy)** can each be turned off
  under Options.
- **Misconfigurations (Trivy)** is ticked by default in the GUI. Untick it to skip the IaC checks for that scan.
- In the API, the `misconfig` option is `false` by default (so existing scripts behave as before); send
  `"misconfig": true` to turn it on. `scan-api.ps1 -Misconfig` does that for you.

### Remote repositories

- **Sign in to a Git host** (GitHub, GitHub Enterprise, GitLab, Gitea/Forgejo, or any https host) with your username and a
  personal access token. The token is checked against the host's API, then your repositories are listed to tick for scanning.
  Tokens stay in memory unless you tick **Remember**, which saves them to `git-accounts.json` (mode 0600) in the
  `cvescanner_vulndata` volume. Sign out removes them.
- Repos are cloned once into a cache (`/data/mirrors`). Each later scan runs `git fetch` and resets to the remote's default
  branch, so scans are always on the latest commit; the report shows branch, commit and how many new commits arrived.
  **Fetch updates now** refreshes every cached clone; the × deletes one.
- **Add by URL** still accepts https URLs and a one-off token. A signed-in account is used automatically for matching hosts.
  Tokens are passed to git as a per-command header and never written into `.git/config` or reports.

## Vulnerability data feeds

The container keeps a local SQLite copy (volume `cvescanner_vulndata`) of:

| Source                                                                           | What                                                     | Download                                       | Refresh                                                     |
| -------------------------------------------------------------------------------- | -------------------------------------------------------- | ---------------------------------------------- | ----------------------------------------------------------- |
| [NVD](https://nvd.nist.gov/vuln/data-feeds) JSON 2.0 feeds                       | CVSS, CWE, CISA KEV dates/actions                        | ~250 MB (full), then the small `modified` feed | daily; full re-import weekly                                |
| [CVE.org](https://www.cve.org/downloads) CVE List V5                             | record state, CNA, CISA-ADP CVSS, SSVC                   | ~650 MB                                        | weekly                                                      |
| [DISA STIG compilation](https://www.cyber.mil/stigs/compilations)                | SRG-STIG library (all benchmarks) and the ASD STIG rules | ~375 MB                                        | daily check; downloads only when a newer month is published |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog | actively exploited CVEs, ransomware use, due dates       | ~1 MB                                          | every 6 hours (`KEV_UPDATE_HOURS`)                          |

The first start downloads everything in the background (a few minutes). Use the **Vulnerability data**
card on the home page for status, **Update now** or **Force full re-download**.
Settings in `.env`: `FEED_UPDATE_HOURS` (0 = manual only), `FEED_SOURCES`, and `STIG_URL` to pin a specific compilation.

Each report then shows, per finding: where it is in the code (lockfile, package, version), affected
and fixed versions, the full CVE record (description, NVD and CNA CVSS vectors, CWE, CISA KEV with ransomware use, and SSVC),
the advisory text and its references, plus ASD STIG checks APSC-DV-002630 (patching) and APSC-DV-003110
(embedded credentials). `/cve?id=CVE-…` looks up any CVE in the local data.

## Reports

With Trivy on, the report summary has a **Misconfigs (crit / high)** tile that counts
the findings (critical/high shown separately) and each repo gets a **Misconfigurations (Trivy)** section: check ID and title,
severity, file and line, the message, how to fix it and a link to the check's documentation. Trivy's `MEDIUM` is shown as
`MODERATE` to match the CVE severities. Misconfigurations are counted on their own and never added to the CVE totals.

- A critical or high misconfiguration raises the repo's risk in the executive summary to at least **HIGH**; any other
  misconfiguration keeps it from showing **PASS**.
- **Export CSV** on the Reports page has **Misconfigs** and **Misconfigs Critical/High** columns.
- The report shows how many inline `trivy:ignore` comments were found in the scanned files (see [Trivy](#trivy)).
- Reports from before Trivy was added still open; they simply have no misconfiguration data.

## Trivy

The image installs **Trivy v0.77.0** for misconfiguration scanning only (no Trivy vulnerability, licence, secret or SBOM
scanning: OSV-Scanner covers dependencies and Gitleaks stays the only secret scanner).

### Why this version

- In March 2026 Trivy's release pipeline was compromised: v0.69.4, v0.69.5 and v0.69.6 were malicious, and the
  `aquasecurity/trivy-action` and `aquasecurity/setup-trivy` tags were repointed. Those releases must never be used.
- 0.71.0, 0.71.1 and 0.72.0 fixed path-traversal bugs, so nothing older than 0.72.0 is accepted.
- 0.77.0 is a release made after both; verify any release's signature before pinning it (see below).

The `Dockerfile` pins the release by SHA-256 per architecture and the build fails on any mismatch:

| Arch    | `trivy_0.77.0_Linux-*.tar.gz` SHA-256                              |
| ------- | ------------------------------------------------------------------ |
| `amd64` | `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6` |
| `arm64` | `fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595` |

It also refuses to build with 0.69.4–0.69.6 or anything below 0.72.0. Never install `latest`, the `install.sh` script,
or the GitHub Action by tag.

### Bumping Trivy

1. Download the release archives and their `.sigstore.json` bundles from the
   [Trivy releases](https://github.com/aquasecurity/trivy/releases) page and verify each signature:

   ```powershell
   cosign verify-blob trivy_<VER>_Linux-64bit.tar.gz `
     --bundle trivy_<VER>_Linux-64bit.tar.gz.sigstore.json `
     --certificate-oidc-issuer https://token.actions.githubusercontent.com `
     --certificate-identity "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v<VER>"
   ```

   and check the asset against GitHub's release attestation:

   ```powershell
   gh release verify-asset v<VER> trivy_<VER>_Linux-64bit.tar.gz -R aquasecurity/trivy
   ```

   Repeat for `trivy_<VER>_Linux-ARM64.tar.gz`.

2. Update the three `ARG`s in the `Dockerfile`: `TRIVY_VERSION`, `TRIVY_SHA256_AMD64` and `TRIVY_SHA256_ARM64`
   (`Get-FileHash -Algorithm SHA256 <file>`).
3. Rebuild: `.\start.ps1 -Build` (or `docker compose up -d --build`). The version appears in `/api/v1/health` and in reports.

### How scans run

- **Offline:** only the checks embedded in the signed binary are used. No checks bundle is downloaded, and any cached
  policy folder is deleted before each scan.
- **No secrets in its environment:** Trivy runs with an allowlisted environment, so the scanner's tokens and passwords
  are not visible to it.
- **No remote fetches:** it runs behind a dead proxy, so Terraform remote modules are not downloaded.
- **No repo config:** it runs from an empty working folder, so a `trivy.yaml` or `.trivyignore` in the scanned repo is
  not read.
- **No code in reports:** code snippets are never copied into reports, and are removed from the raw Trivy output when
  secrets are redacted.
- **Known gap:** inline `#trivy:ignore:<id>` comments in scanned files suppress findings and cannot be turned off. The
  report shows how many were found so they can be reviewed.

## API

A JSON API at `/api/v1` starts scans from scripts and CI; the **API** page in the GUI has the details and examples, and
`/api/v1/openapi.json` describes it (OpenAPI 3.1). Calls send `Authorization: Bearer <SCANNER_API_TOKEN>`; `start.ps1`
creates the token in `.env` if it is missing and shows it once. Scans take the same paths as the scan page and appear under Reports.

| Call                            | Does                                                                                                      |
| ------------------------------- | --------------------------------------------------------------------------------------------------------- |
| `POST /api/v1/scans`            | `{"path": "C:/Code/myrepo"}` (or `paths`, `url`, `urls`; `osv`, `secrets`, `misconfig`, `expand`, `wait`) |
| `GET /api/v1/scans/<id>`        | Status, totals, counts per severity, a line per repo, report links                                        |
| `GET /api/v1/scans/<id>/report` | Every finding (`report.json`)                                                                             |
| `GET /api/v1/scans`             | All scans, newest first                                                                                   |
| `DELETE /api/v1/scans/<id>`     | Delete a finished scan                                                                                    |
| `GET /api/v1/health`            | Tool versions, queue, folders that can be scanned                                                         |

`misconfig` (Trivy) defaults to `false` in the API; the totals then include `misconfigs` and `misconfig_critical_high`.

`scan-api.ps1` wraps it: `.\scan-api.ps1 -Path C:\Code\myrepo -FailOn high, secrets` waits for the scan, prints the
summary and exits 1 if a critical/high CVE or a secret was found (`-NoWait`, `-OutFile report.json`, `-Url` for another PC).
Add `-Misconfig` to run Trivy too, and `-FailOn misconfig` to exit 1 on any critical/high misconfiguration
(e.g. `-Misconfig -FailOn high, secrets, misconfig`). It trusts `certs\cvescanner.crt` for its own calls only.

## CLI (no Docker)

`cvescan.ps1` does the same from PowerShell on Windows: `.\cvescan.ps1 -Install`, then `.\cvescan.ps1 -Path C:\src\repo -Open`.

## Formatting

Prettier is installed as a dev dependency: `npm install`, then `npm run format` (or `npm run format:check` in CI).
The Jinja2 templates in `app/templates` are excluded (Prettier cannot parse Jinja tags).

Python is formatted and linted with [Ruff](https://docs.astral.sh/ruff/) (settings in `pyproject.toml`):
`pip install ruff`, then `ruff format app` and `ruff check app` (add `--fix` for safe auto-fixes).

## Need help with this in production?

Built and maintained by **Eric Orr** at [WCC Group](https://wccgroup.net), an independent consultancy for VDI (Omnissa Horizon, Citrix, Azure Virtual Desktop), hybrid cloud, infrastructure and Zero Trust security.

Want a second set of eyes on your environment, or help rolling this out? Get in touch at [wccgroup.net](https://wccgroup.net) or follow [WCC Group on LinkedIn](https://www.linkedin.com/company/wcc-group-llc/).
