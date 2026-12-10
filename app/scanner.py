"""Runs OSV-Scanner, Gitleaks and Trivy (misconfig only) against one repo and normalises the results."""

import json
import os
import re
import shutil
import subprocess
import tempfile

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


def _run(cmd, cwd=None, timeout=1800, env=None):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def is_git_repo(path):
    code, out = _run(["git", "-C", path, "rev-parse", "--is-inside-work-tree"], timeout=30)
    return code == 0 and out.strip().endswith("true")


def _score_label(score):
    if score is None:
        return "UNKNOWN"
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MODERATE"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def _fixed_versions(vuln, pkg):
    fixed = []
    eco = (pkg.get("ecosystem") or "").split(":")[0]
    for a in vuln.get("affected") or []:
        ap = a.get("package") or {}
        if ap.get("name") != pkg.get("name"):
            continue
        if eco and ap.get("ecosystem") and ap["ecosystem"].split(":")[0] != eco:
            continue
        for r in a.get("ranges") or []:
            if r.get("type") == "GIT":  # commit hashes, not package versions
                continue
            for e in r.get("events") or []:
                if e.get("fixed") and e["fixed"] not in fixed:
                    fixed.append(e["fixed"])
    return fixed


def _affected_ranges(vuln, pkg):
    """Human-readable affected version ranges for this package, e.g. '>= 2.0.0, < 2.15.0'."""
    out = []
    for a in vuln.get("affected") or []:
        if (a.get("package") or {}).get("name") != pkg.get("name"):
            continue
        for r in a.get("ranges") or []:
            if r.get("type") == "GIT":
                continue
            lo = None
            for e in r.get("events") or []:
                if "introduced" in e:
                    lo = e["introduced"]
                elif "fixed" in e or "last_affected" in e:
                    hi = f"< {e['fixed']}" if "fixed" in e else f"<= {e['last_affected']}"
                    out.append(hi if lo in (None, "0") else f">= {lo}, {hi}")
                    lo = None
            if lo is not None:
                out.append("all versions" if lo == "0" else f">= {lo}")
    return list(dict.fromkeys(out))[:10]


def version_key(v):
    parts = re.findall(r"\d+", v or "")
    return tuple(int(x) for x in parts) or (0,)


def scan_osv(path, out_file):
    code, log = _run(["osv-scanner", "scan", "source", "-r", path, "--format", "json", "--output", out_file])
    # 0 = clean, 1 = vulns found, 128 = no lockfiles/packages found
    if code == 128:
        return "no supported lockfiles found", [], log
    if code not in (0, 1):
        return f"error (exit {code})", [], log
    with open(out_file, encoding="utf-8") as f:
        data = json.load(f)

    findings = []
    for res in data.get("results") or []:
        src = (res.get("source") or {}).get("path", "")
        if src.startswith(path):
            src = src[len(path) :].lstrip("/")
        for p in res.get("packages") or []:
            pkg = p.get("package") or {}
            groups = p.get("groups") or []
            for v in p.get("vulnerabilities") or []:
                score = None
                for g in groups:
                    if v.get("id") in (g.get("ids") or []):
                        try:
                            score = float(g.get("max_severity"))
                        except (TypeError, ValueError):
                            pass
                        break
                label = ((v.get("database_specific") or {}).get("severity") or "").upper()
                if label not in SEV_ORDER:
                    label = _score_label(score)
                ids = [v.get("id")] + (v.get("aliases") or [])
                cves = sorted({i for i in ids if i and i.startswith("CVE-")})
                fixed = _fixed_versions(v, pkg)
                findings.append(
                    {
                        "severity": label,
                        "score": score,
                        "id": v.get("id"),
                        "cve": ", ".join(cves),
                        "package": pkg.get("name"),
                        "version": pkg.get("version"),
                        "ecosystem": pkg.get("ecosystem"),
                        "fixed": fixed,
                        "summary": v.get("summary") or "",
                        "details": v.get("details") or "",
                        "aliases": [a for a in (v.get("aliases") or []) if a],
                        "references": [
                            {"type": r.get("type") or "WEB", "url": r.get("url")}
                            for r in (v.get("references") or [])
                            if r.get("url")
                        ][:40],
                        "osv_published": v.get("published"),
                        "osv_modified": v.get("modified"),
                        "affected_ranges": _affected_ranges(v, pkg),
                        "source": src,
                        "url": f"https://osv.dev/vulnerability/{v.get('id')}",
                    }
                )
    findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["package"] or "", f["id"] or ""))
    return "ok", findings, log


def upgrade_plan(findings):
    plan = {}
    for f in findings:
        key = (f["ecosystem"], f["package"], f["version"])
        e = plan.setdefault(
            key,
            {
                "ecosystem": key[0],
                "package": key[1],
                "version": key[2],
                "count": 0,
                "fixes": set(),
                "worst": "UNKNOWN",
            },
        )
        e["count"] += 1
        e["fixes"].update(f["fixed"])
        if SEV_ORDER.get(f["severity"], 9) < SEV_ORDER.get(e["worst"], 9):
            e["worst"] = f["severity"]
    out = []
    for e in plan.values():
        e["target"] = max(e["fixes"], key=version_key) if e["fixes"] else None
        e.pop("fixes")
        out.append(e)
    out.sort(key=lambda e: (SEV_ORDER.get(e["worst"], 9), e["package"] or ""))
    return out


def scan_secrets(path, out_file, redact=True):
    git = is_git_repo(path)
    mode = "git" if git else "dir"
    cmd = [
        "gitleaks",
        mode,
        path,
        "--report-format",
        "json",
        "--report-path",
        out_file,
        "--no-banner",
        "--exit-code",
        "0",
        "--max-target-megabytes",
        os.environ.get("UPLOAD_FILE_MAX_MB", "100"),
    ]
    if redact:
        cmd.append("--redact")
    code, log = _run(cmd)
    if code != 0:
        return f"error (exit {code})", [], log, mode
    try:
        with open(out_file, encoding="utf-8") as f:
            raw = json.load(f) or []
    except (FileNotFoundError, json.JSONDecodeError):
        raw = []
    findings = []
    for leak in raw:
        file = leak.get("File") or ""
        rel = file[len(path) :].lstrip("/") if file.startswith(path) else file
        findings.append(
            {
                "rule": leak.get("RuleID"),
                "description": leak.get("Description"),
                "file": rel,
                "line": leak.get("StartLine"),
                "commit": (leak.get("Commit") or "")[:10],
                "author": leak.get("Author") or "",
                "date": leak.get("Date") or "",
                "secret": leak.get("Secret") or "",
                "in_head": bool(rel) and os.path.exists(os.path.join(path, rel)),
            }
        )
    findings.sort(key=lambda s: (not s["in_head"], s["date"]), reverse=False)
    return "ok", findings, log, mode


_DEAD_PROXY = "http://127.0.0.1:9"
_IGNORE_SKIP_DIRS = {".git", "node_modules", ".terraform", "vendor", "__pycache__", ".venv", "venv"}
_IGNORE_MAX_FILES = 20000
_IGNORE_MAX_BYTES = 1024 * 1024


def _count_trivy_ignores(path):
    """Count inline 'trivy:ignore' comments; Trivy always honours them, so the report shows how many."""
    total = files = 0
    try:
        for root, dirs, names in os.walk(path):
            dirs[:] = [
                d for d in dirs if d not in _IGNORE_SKIP_DIRS and not os.path.islink(os.path.join(root, d))
            ]
            for n in names:
                files += 1
                if files > _IGNORE_MAX_FILES:
                    return total
                fp = os.path.join(root, n)
                try:
                    if os.path.islink(fp) or os.path.getsize(fp) > _IGNORE_MAX_BYTES:
                        continue
                    with open(fp, "rb") as f:
                        data = f.read()
                except OSError:
                    continue
                if b"\0" in data[:8192]:  # binary
                    continue
                total += data.count(b"trivy:ignore")
    except OSError:
        pass
    return total


def _misconfig_severity(sev):
    sev = (sev or "").upper()
    if sev == "MEDIUM":
        return "MODERATE"
    return sev if sev in SEV_ORDER else "UNKNOWN"


def scan_misconfig(path, out_file, redact=True):
    """Trivy IaC misconfiguration scan (Dockerfile, Kubernetes, Terraform, Helm, CloudFormation...).

    Returns (status, findings, log, trivy_ignores)."""
    cache = os.environ.get("TRIVY_CACHE_DIR", "/data/trivy")
    # With --skip-check-update a cached, unsigned checks bundle would replace the signed embedded checks
    policy = os.path.join(cache, "policy")
    if os.path.isdir(policy):
        shutil.rmtree(policy, ignore_errors=True)
    # Allowlist only: os.environ holds SCANNER_PASSWORD / SCANNER_API_TOKEN
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", "/tmp"),
        "TRIVY_CACHE_DIR": cache,
        "TRIVY_NO_PROGRESS": "true",
        "TRIVY_DISABLE_TELEMETRY": "true",
        "TRIVY_SKIP_CHECK_UPDATE": "true",
        # --offline-scan does not stop Terraform remote module downloads; a dead proxy does
        "HTTP_PROXY": _DEAD_PROXY,
        "HTTPS_PROXY": _DEAD_PROXY,
        "ALL_PROXY": _DEAD_PROXY,
        "http_proxy": _DEAD_PROXY,
        "https_proxy": _DEAD_PROXY,
        "all_proxy": _DEAD_PROXY,
        "NO_PROXY": "",
        "no_proxy": "",
        "GIT_ALLOW_PROTOCOL": "file",
        "GIT_TERMINAL_PROMPT": "0",
    }
    # Empty cwd so no trivy.yaml / .trivyignore is picked up from it
    tmp = tempfile.mkdtemp(prefix="trivy-")
    # Explicit empty config and ignore files (Trivy refuses a missing --config file)
    for empty in ("none.yaml", "none.ignore"):
        open(os.path.join(tmp, empty), "w").close()
    cmd = [
        "trivy",
        "fs",
        "--format",
        "json",
        "--output",
        out_file,
        "--scanners",
        "misconfig",
        "--cache-dir",
        cache,
        "--cache-backend",
        "memory",
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",
        "--skip-version-check",
        "--disable-telemetry",
        "--offline-scan",
        "--config",
        os.path.join(tmp, "none.yaml"),
        "--ignorefile",
        os.path.join(tmp, "none.ignore"),
        "--timeout",
        "15m",
        path,
    ]
    try:
        try:
            if os.path.exists(out_file):
                os.remove(out_file)
            code, log = _run(cmd, cwd=tmp, timeout=960, env=env)
        except subprocess.TimeoutExpired:
            return "error: timed out", [], "trivy timed out after 960s", 0
        except FileNotFoundError:
            return "error: trivy not installed", [], "trivy binary not found on PATH", 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    data = None
    if code == 0:
        try:
            with open(out_file, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            data = None
    if not isinstance(data, dict):
        if redact and os.path.exists(out_file):  # never leave an unredacted partial report behind
            os.remove(out_file)
        return "error", [], log, 0

    findings = []
    for res in data.get("Results") or []:
        target = (res.get("Target") or "").replace("\\", "/")
        if target.startswith(path):
            target = target[len(path) :]
        target = target.lstrip("/")
        for m in res.get("Misconfigurations") or []:
            cause = m.get("CauseMetadata") or {}
            if redact:
                # Code snippets can contain credentials; the raw JSON is downloadable from the report
                cause.pop("Code", None)
                cause.pop("RenderedCause", None)
            if m.get("Status") != "FAIL":
                continue
            refs = [r for r in (m.get("References") or []) if r]
            findings.append(
                {
                    "id": m.get("ID") or m.get("AVDID") or m.get("LongID") or "",
                    "title": m.get("Title") or "",
                    "severity": _misconfig_severity(m.get("Severity")),
                    "message": m.get("Message") or "",
                    "resolution": m.get("Resolution") or "",
                    "type": res.get("Type") or "",
                    "file": target,
                    "line": cause.get("StartLine") or None,
                    "end_line": cause.get("EndLine") or None,
                    "url": m.get("PrimaryURL") or (refs[0] if refs else ""),
                }
            )
    if redact:
        try:
            with open(out_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except OSError:
            pass
    findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["file"], f["line"] or 0))
    return "ok", findings, log, _count_trivy_ignores(path)


def scan_repo(name, path, work_dir, redact=True, do_osv=True, do_secrets=True, do_misconfig=False):
    os.makedirs(work_dir, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", name)
    result = {"name": name, "path": path, "git": is_git_repo(path)}
    if do_osv:
        st, f, log = scan_osv(path, os.path.join(work_dir, f"{safe}-osv.json"))
        result.update(osv_status=st, vulns=f, plan=upgrade_plan(f), osv_log=log[-4000:])
    else:
        result.update(osv_status="skipped", vulns=[], plan=[], osv_log="")
    if do_secrets:
        st, f, log, mode = scan_secrets(path, os.path.join(work_dir, f"{safe}-gitleaks.json"), redact)
        result.update(
            secrets_status=f"{st} ({mode} mode)" if st == "ok" else st, secrets=f, secrets_log=log[-4000:]
        )
    else:
        result.update(secrets_status="skipped", secrets=[], secrets_log="")
    if do_misconfig:
        st, f, log, ignores = scan_misconfig(path, os.path.join(work_dir, f"{safe}-trivy.json"), redact)
        mcounts = {}
        for m in f:
            mcounts[m["severity"]] = mcounts.get(m["severity"], 0) + 1
        result.update(
            misconfig_status=st,
            misconfigs=f,
            misconfig_log=log[-4000:],
            misconfig_counts=dict(sorted(mcounts.items(), key=lambda kv: SEV_ORDER.get(kv[0], 9))),
            trivy_ignores=ignores,
        )
    else:
        result.update(
            misconfig_status="skipped", misconfigs=[], misconfig_log="", misconfig_counts={}, trivy_ignores=0
        )
    counts = {}
    for v in result["vulns"]:
        counts[v["severity"]] = counts.get(v["severity"], 0) + 1
    result["sev_counts"] = dict(sorted(counts.items(), key=lambda kv: SEV_ORDER.get(kv[0], 9)))
    return result


def enrich(result, info, stig):
    """Add NVD / CVE.org / CISA KEV details and ASD STIG mapping to one repo result."""
    for v in result.get("vulns", []):
        ids = [c.strip() for c in (v.get("cve") or "").split(",") if c.strip()]
        v.update(
            nvd_score=None,
            nvd_severity=None,
            nvd_vector=None,
            cwe="",
            kev=None,
            kev_due=None,
            kev_ransomware=False,
            cve_state=None,
            exploitation=None,
            automatable=None,
            published=None,
            cve_records=[],
        )
        for cid in ids:
            d = info.get(cid) or {}
            n, c, k = d.get("nvd") or {}, d.get("cveorg") or {}, d.get("kev") or {}
            # The CISA KEV catalog itself comes first; NVD and CVE.org copies of it can lag behind
            kev_added = k.get("date_added") or n.get("kev_added") or c.get("kev_added")
            kev_due = k.get("due_date") or n.get("kev_due")
            # full CVE record for the per-finding detail section
            v["cve_records"].append(
                {
                    "id": cid,
                    "in_db": bool(n or c or k),
                    "state": c.get("state") or (n.get("status") and "PUBLISHED"),
                    "nvd_status": n.get("status"),
                    "cna": c.get("cna"),
                    "title": c.get("title"),
                    "description": n.get("description") or c.get("description") or k.get("description") or "",
                    "published": (n.get("published") or c.get("published") or "")[:10],
                    "modified": (n.get("modified") or c.get("updated") or "")[:10],
                    "nvd_score": n.get("cvss_score"),
                    "nvd_severity": n.get("cvss_severity"),
                    "nvd_version": n.get("cvss_version"),
                    "nvd_vector": n.get("cvss_vector"),
                    "cna_score": c.get("score"),
                    "cna_severity": c.get("severity"),
                    "cna_vector": c.get("vector"),
                    "cna_source": c.get("score_source"),
                    "cwe": [w.strip() for w in (n.get("cwe") or "").split(",") if w.strip()],
                    "kev_added": kev_added,
                    "kev_due": kev_due,
                    "kev_action": k.get("action") or n.get("kev_action"),
                    "kev_name": k.get("name") or n.get("kev_name"),
                    "kev_ransomware": k.get("ransomware") == "Known",
                    "kev_notes": k.get("notes"),
                    "kev_product": " ".join(x for x in (k.get("vendor"), k.get("product")) if x),
                    "ssvc_exploitation": c.get("ssvc_exploitation"),
                    "ssvc_automatable": c.get("ssvc_automatable"),
                    "ssvc_impact": c.get("ssvc_impact"),
                }
            )
            if n.get("cvss_score") is not None and v["nvd_score"] is None:
                v.update(
                    nvd_score=n["cvss_score"],
                    nvd_severity=n["cvss_severity"],
                    nvd_vector=f"CVSS {n['cvss_version']}: {n['cvss_vector']}",
                )
            elif c.get("score") is not None and v["nvd_score"] is None:
                v.update(
                    nvd_score=c["score"],
                    nvd_severity=c["severity"],
                    nvd_vector=f"{c['score_source']}: {c['vector']}",
                )
            v["cwe"] = v["cwe"] or n.get("cwe") or ""
            v["kev"] = v["kev"] or kev_added
            v["kev_due"] = v["kev_due"] or kev_due
            v["kev_ransomware"] = v["kev_ransomware"] or k.get("ransomware") == "Known"
            v["cve_state"] = v["cve_state"] or c.get("state") or (n.get("status") and "PUBLISHED")
            v["exploitation"] = v["exploitation"] or c.get("ssvc_exploitation")
            v["automatable"] = v["automatable"] or c.get("ssvc_automatable")
            v["published"] = v["published"] or n.get("published") or c.get("published")
            if not v["summary"]:
                v["summary"] = (
                    n.get("description")
                    or c.get("title")
                    or c.get("description")
                    or k.get("description")
                    or ""
                )
        if v["severity"] == "UNKNOWN" and v["nvd_severity"] in SEV_ORDER:
            v["severity"] = v["nvd_severity"]
        if v["kev"]:
            v["exploitation"] = v["exploitation"] or "active"
    vulns = result.get("vulns", [])
    vulns.sort(key=lambda f: (not f.get("kev"), SEV_ORDER.get(f["severity"], 9), -(f.get("nvd_score") or 0)))
    result["plan"] = upgrade_plan(vulns)
    kev_pkgs = {(f["ecosystem"], f["package"], f["version"]) for f in vulns if f.get("kev")}
    for p in result["plan"]:
        p["kev"] = (p["ecosystem"], p["package"], p["version"]) in kev_pkgs
    counts = {}
    for f in vulns:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    result["sev_counts"] = dict(sorted(counts.items(), key=lambda kv: SEV_ORDER.get(kv[0], 9)))
    result["kev_count"] = sum(1 for f in vulns if f.get("kev"))
    result["ransomware_count"] = sum(1 for f in vulns if f.get("kev_ransomware"))

    checks = []
    for rule in stig:
        if rule["category"] == "secrets":
            ran = result.get("secrets_status", "").startswith("ok")
            hit = len(result.get("secrets", []))
            evidence = f"{hit} secret(s) found by Gitleaks" if hit else "No secrets found by Gitleaks"
        else:
            ran = result.get("osv_status") == "ok" or result.get("osv_status", "").startswith("no supported")
            hit = len(vulns)
            evidence = (
                f"{hit} known vulnerabilities in dependencies" if hit else "No known vulnerable dependencies"
            )
        status = "Not Reviewed" if not ran else ("Open" if hit else "Not a Finding")
        checks.append({**rule, "status": status, "evidence": evidence})
    result["stig"] = checks
    return result


def clone_repo(url, dest, token=None):
    """Full clone (history is needed for Gitleaks)."""
    clone_url = url
    if token and url.startswith("https://"):
        clone_url = "https://x-access-token:" + token + "@" + url[len("https://") :]
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    p = subprocess.run(
        ["git", "clone", "--quiet", "--", clone_url, dest],
        capture_output=True,
        text=True,
        timeout=1800,
        env=env,
    )
    msg = (p.stderr or "").replace(token, "***") if token else (p.stderr or "")
    return p.returncode == 0, msg
