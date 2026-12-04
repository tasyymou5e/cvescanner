"""Web GUI for OSV-Scanner + Gitleaks."""

import json
import os
import re
import shutil
import subprocess
import threading
import uuid
from datetime import datetime

from flask import Flask, abort, jsonify, redirect, render_template, request, send_from_directory, url_for

import feeds
import gitrepos
import scanner

REPOS_ROOT = os.environ.get("REPOS_ROOT", "/repos")
# Host folder mounted at REPOS_ROOT, so Windows paths typed in the GUI can be mapped
REPOS_HOST_DIR = os.environ.get("REPOS_HOST_DIR", "")
REPORTS_DIR = os.environ.get("REPORTS_DIR", "/reports")
WORK_DIR = os.environ.get("WORK_DIR", "/work")
MAX_DEPTH = int(os.environ.get("REPO_SEARCH_DEPTH", "3"))
SKIP_DIRS = {"node_modules", ".git", "vendor", ".venv", "venv", "__pycache__", "dist", "build", "target"}

app = Flask(__name__)
JOBS = {}
LOCK = threading.Lock()
SCAN_SEMAPHORE = threading.Semaphore(1)  # one scan job at a time


def tool_versions():
    out = {}
    for t, args in (("osv-scanner", ["--version"]), ("gitleaks", ["version"]), ("git", ["--version"])):
        try:
            p = subprocess.run([t] + args, capture_output=True, text=True, timeout=10)
            line = (p.stdout or p.stderr).strip().splitlines()
            out[t] = line[0] if line else "?"
        except Exception:
            out[t] = "not found"
    return out


TOOL_VERSIONS = tool_versions()


def find_repos():
    """Git repos under REPOS_ROOT (up to MAX_DEPTH), plus plain top-level folders."""
    repos = []
    if not os.path.isdir(REPOS_ROOT):
        return repos
    seen = set()

    def walk(d, depth):
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name.lower())
        except OSError:
            return
        for e in entries:
            if not e.is_dir(follow_symlinks=False) or e.name in SKIP_DIRS or e.name.startswith("."):
                continue
            rel = os.path.relpath(e.path, REPOS_ROOT).replace("\\", "/")
            is_git = os.path.exists(os.path.join(e.path, ".git"))
            if is_git or depth == 1:
                repos.append({"rel": rel, "git": is_git})
                seen.add(rel)
            if not is_git and depth < MAX_DEPTH:
                walk(e.path, depth + 1)

    walk(REPOS_ROOT, 1)
    repos.sort(key=lambda r: (not r["git"], r["rel"].lower()))
    return repos


def safe_local_path(rel):
    root = os.path.realpath(REPOS_ROOT)
    p = os.path.realpath(os.path.join(root, rel))
    if p != root and not p.startswith(root + os.sep):
        return None
    return p if os.path.isdir(p) else None


def resolve_user_path(text):
    """Map a typed path to a folder under REPOS_ROOT.

    Accepts a path relative to REPOS_ROOT, a container path (/repos/...), or a host path
    inside REPOS_HOST_DIR (e.g. C:/Users/me/Code/proj). Returns (rel, abs_path) or (None, error).
    """
    t = (text or "").strip().strip('"').strip("'").replace("\\", "/").rstrip("/")
    if not t:
        return None, "empty path"
    root = REPOS_ROOT.rstrip("/")
    host = REPOS_HOST_DIR.replace("\\", "/").rstrip("/")
    if t == root or t.startswith(root + "/"):
        rel = t[len(root) :].lstrip("/")
    elif host and (t.lower() == host.lower() or t.lower().startswith(host.lower() + "/")):
        rel = t[len(host) :].lstrip("/")
    elif re.match(r"^[A-Za-z]:/|^/", t):
        where = host or root
        return None, f"{text} is outside the shared folder {where}. Change REPOS_DIR in .env to widen it."
    else:
        rel = t
    p = safe_local_path(rel)
    if not p:
        return None, f"{text}: folder not found under {host or root}"
    rel = os.path.relpath(p, os.path.realpath(REPOS_ROOT)).replace("\\", "/")
    return (os.path.basename(host or root) if rel == "." else rel), p


def list_reports():
    items = []
    if not os.path.isdir(REPORTS_DIR):
        return items
    for d in os.listdir(REPORTS_DIR):
        meta = os.path.join(REPORTS_DIR, d, "meta.json")
        if os.path.exists(meta):
            try:
                with open(meta, encoding="utf-8") as f:
                    items.append(json.load(f))
            except Exception:
                pass
    items.sort(key=lambda m: m.get("started", ""), reverse=True)
    return items


def run_job(job_id, targets, opts):
    job = JOBS[job_id]
    out_dir = os.path.join(REPORTS_DIR, job_id)
    raw_dir = os.path.join(out_dir, "raw")
    clone_root = os.path.join(WORK_DIR, job_id)
    os.makedirs(raw_dir, exist_ok=True)

    def log(msg):
        with LOCK:
            job["log"].append(f"[{datetime.now():%H:%M:%S}] {msg}")

    try:
        _run_job(job, job_id, targets, opts, out_dir, raw_dir, clone_root, log)
    except Exception as e:
        log(f"Report failed: {e}")
        job["status"] = "error"


def _run_job(job, job_id, targets, opts, out_dir, raw_dir, clone_root, log):
    with SCAN_SEMAPHORE:
        job["status"] = "running"
        results = []
        try:
            for i, t in enumerate(targets, 1):
                job["current"] = f"{i}/{len(targets)}: {t['name']}"
                path = t.get("path")
                head = None
                if t["kind"] == "url":
                    acc = gitrepos.get(t["account"]) if t.get("account") else None
                    path, head, err = gitrepos.sync(
                        t["url"], t["name"], acc=acc, token=opts.get("token"), log=log
                    )
                    if err:
                        log(err[:500])
                        results.append({"name": t["name"], "path": t["url"], "error": err[:500]})
                        continue
                    if "new_commits" in head:
                        n, sha = head["new_commits"], head["short"]
                        log(f"{t['name']}: {n} new commit(s) since last scan, now at {sha}")
                else:
                    head = gitrepos.head_info(path)
                log(f"Scanning {t['name']} ...")
                r = scanner.scan_repo(
                    t["name"],
                    path,
                    raw_dir,
                    redact=opts["redact"],
                    do_osv=opts["osv"],
                    do_secrets=opts["secrets"],
                )
                if t["kind"] == "url":
                    r["path"] = t["url"]
                if head:
                    r["head"] = head
                log(f"{t['name']}: {len(r['vulns'])} vulnerabilities, {len(r['secrets'])} secrets")
                results.append(r)
        except Exception as e:  # keep the job record useful
            log(f"Error: {e}")
            job["error"] = str(e)
        finally:
            shutil.rmtree(clone_root, ignore_errors=True)  # legacy temp clones

        log("Enriching with NVD / CVE.org / CISA KEV / DISA STIG data ...")
        all_cves = [
            c.strip() for r in results for v in r.get("vulns", []) for c in (v.get("cve") or "").split(",")
        ]
        info = feeds.lookup(all_cves)
        stig = feeds.stig_rules()
        for r in results:
            if not r.get("error"):
                scanner.enrich(r, info, stig)
        fs = feeds.feed_status()

        totals = {
            "kev": sum(r.get("kev_count", 0) for r in results),
            "repos": len(results),
            "vulns": sum(len(r.get("vulns", [])) for r in results),
            "secrets": sum(len(r.get("secrets", [])) for r in results),
            "critical_high": sum(
                1 for r in results for v in r.get("vulns", []) if v["severity"] in ("CRITICAL", "HIGH")
            ),
        }
        ctx = dict(
            job_id=job_id,
            started=job["started"],
            finished=datetime.now().isoformat(timespec="seconds"),
            results=results,
            totals=totals,
            tools=TOOL_VERSIONS,
            feeds=fs,
            opts={k: v for k, v in opts.items() if k != "token"},
        )
        with app.app_context():
            html = render_template("report.html", **ctx)
        with open(os.path.join(out_dir, "report.html"), "w", encoding="utf-8") as f:
            f.write(html)
        with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as f:
            json.dump(ctx, f, indent=2, default=str)
        meta = {
            "id": job_id,
            "started": job["started"],
            "finished": ctx["finished"],
            "targets": [t["name"] for t in targets],
            **totals,
        }
        with open(os.path.join(out_dir, "meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f)
        job["totals"] = totals
        job["status"] = "done"
        job["current"] = ""
        log("Finished.")


@app.route("/")
def index():
    reports = list_reports()
    return render_template(
        "index.html",
        repos=find_repos(),
        repos_root=REPOS_ROOT,
        repos_host=REPOS_HOST_DIR,
        reports=reports[:10],
        more_reports=len(reports) if len(reports) > 10 else 0,
        tools=TOOL_VERSIONS,
        feeds=feeds.feed_status(),
        feed_state=feeds.STATE,
    )


@app.route("/reports")
def reports_page():
    return render_template("reports.html", reports=list_reports())


@app.post("/feeds/update")
def feeds_update():
    sources = [s for s in ("nvd", "cveorg", "stig") if s in request.form]
    if sources:
        feeds.run_update(sources, force="force" in request.form)
    return redirect(url_for("index") + "#feeds")


@app.route("/api/browse")
def browse_api():
    """Subfolders of a folder under REPOS_ROOT, for the folder picker."""
    rel = request.args.get("path", "")
    if rel:
        r, p = resolve_user_path(rel)
        if not r:
            return jsonify({"error": p}), 400
        rel = os.path.relpath(p, os.path.realpath(REPOS_ROOT)).replace("\\", "/")
        rel = "" if rel == "." else rel
    else:
        p = os.path.realpath(REPOS_ROOT)
        if not os.path.isdir(p):
            return jsonify({"error": f"{REPOS_ROOT} is not mounted"}), 400
    dirs = []
    try:
        for e in sorted(os.scandir(p), key=lambda e: e.name.lower()):
            if e.is_dir() and not e.name.startswith(".") and e.name not in SKIP_DIRS:
                sub = f"{rel}/{e.name}" if rel else e.name
                dirs.append({"name": e.name, "rel": sub, "git": os.path.exists(os.path.join(e.path, ".git"))})
    except OSError as e:
        return jsonify({"error": str(e)}), 400
    host = REPOS_HOST_DIR.replace("\\", "/").rstrip("/")
    return jsonify(
        {
            "rel": rel,
            "parent": None if not rel else (rel.rsplit("/", 1)[0] if "/" in rel else ""),
            "git": os.path.exists(os.path.join(p, ".git")),
            "display": (host or REPOS_ROOT) + ("/" + rel if rel else ""),
            "root": host or REPOS_ROOT,
            "dirs": dirs,
        }
    )


def _json_body():
    # JSON only: a cross-site form post cannot send application/json without a CORS preflight
    if not request.is_json:
        abort(415)
    return request.get_json(silent=True) or {}


@app.route("/api/git/accounts")
def git_accounts():
    return jsonify({"accounts": gitrepos.list_accounts(), "providers": gitrepos.PROVIDERS})


@app.post("/api/git/login")
def git_login():
    b = _json_body()
    acc, err = gitrepos.login(
        b.get("provider"), b.get("host"), b.get("username"), b.get("token"), b.get("remember")
    )
    if err:
        return jsonify({"error": err}), 400
    return jsonify({"account": acc})


@app.post("/api/git/logout/<acc_id>")
def git_logout(acc_id):
    _json_body()
    gitrepos.logout(acc_id)
    return jsonify({"ok": True})


@app.route("/api/git/repos/<acc_id>")
def git_repos(acc_id):
    repos, err = gitrepos.list_repos(acc_id, request.args.get("q", ""))
    if err:
        return jsonify({"error": err}), 400
    return jsonify({"repos": repos})


@app.route("/api/git/mirrors")
def git_mirrors():
    return jsonify({"mirrors": gitrepos.list_mirrors(), "update": gitrepos.UPDATE_STATE})


@app.post("/api/git/mirrors/update")
def git_mirrors_update():
    _json_body()
    return jsonify({"started": gitrepos.update_all()})


@app.post("/api/git/mirrors/<mid>/delete")
def git_mirror_delete(mid):
    _json_body()
    gitrepos.delete_mirror(mid)
    return jsonify({"ok": True})


@app.route("/api/feeds")
def feeds_api():
    return jsonify({"state": feeds.STATE, "status": feeds.feed_status()})


@app.route("/cve")
def cve_lookup():
    cid = (request.args.get("id") or "").strip().upper()
    data = feeds.lookup([cid]).get(cid) if re.fullmatch(r"CVE-\d{4}-\d{4,}", cid) else None
    return render_template("cve.html", cid=cid, data=data, feeds=feeds.feed_status())


URL_RE = re.compile(r"^https://[\w.-]+(:\d+)?/[\w./~%-]+$")


@app.post("/scan")
def start_scan():
    targets, seen = [], set()

    def add(t):
        key = t.get("path") or t["url"].lower().removesuffix(".git")
        if key not in seen:
            seen.add(key)
            targets.append(t)

    for rel in request.form.getlist("repo"):
        p = safe_local_path(rel)
        if p:
            add({"kind": "local", "name": rel, "path": p})
    for line in (request.form.get("paths") or "").splitlines():
        if line.strip():
            rel, p = resolve_user_path(line)
            if not rel:
                abort(400, p)
            add({"kind": "local", "name": rel, "path": p})
    for line in (request.form.get("urls") or "").splitlines():
        url = line.strip()
        if not url:
            continue
        if not URL_RE.match(url):
            abort(400, f"Only https:// git URLs are supported: {url}")
        name = url.rstrip("/").removesuffix(".git").split("/")[-1] or "repo"
        acc = gitrepos.for_url(url)
        add({"kind": "url", "name": name, "url": url, "account": acc["id"] if acc else None})
    for val in request.form.getlist("remote"):  # "<account id>|<clone url>|<full name>"
        acc_id, url, name = (val.split("|", 2) + ["", ""])[:3]
        if URL_RE.match(url) and gitrepos.get(acc_id):
            add({"kind": "url", "name": name or url, "url": url, "account": acc_id})
    for mid in request.form.getlist("mirror"):
        m = gitrepos.get_mirror(mid)
        if m:
            add({"kind": "url", "name": m["name"], "url": m["url"], "account": m.get("account")})
    if not targets:
        return redirect(url_for("index"))

    opts = {
        "osv": "osv" in request.form,
        "secrets": "secrets" in request.form,
        "redact": "show_secrets" not in request.form,
        "token": (request.form.get("token") or "").strip() or None,
    }
    job_id = datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
    JOBS[job_id] = {
        "id": job_id,
        "status": "queued",
        "log": [],
        "current": "",
        "started": datetime.now().isoformat(timespec="seconds"),
        "targets": [t["name"] for t in targets],
    }
    threading.Thread(target=run_job, args=(job_id, targets, opts), daemon=True).start()
    return redirect(url_for("job_page", job_id=job_id))


@app.route("/job/<job_id>")
def job_page(job_id):
    if job_id not in JOBS:
        if os.path.exists(os.path.join(REPORTS_DIR, job_id, "report.html")):
            return redirect(url_for("report", job_id=job_id))
        abort(404)
    return render_template("job.html", job=JOBS[job_id])


@app.route("/api/job/<job_id>")
def job_api(job_id):
    job = JOBS.get(job_id) or abort(404)
    with LOCK:
        return jsonify({k: job[k] for k in ("status", "current", "log")})


@app.route("/report/<job_id>")
def report(job_id):
    if not re.fullmatch(r"[\w-]+", job_id):
        abort(404)
    out_dir = os.path.join(REPORTS_DIR, job_id)
    src = os.path.join(out_dir, "report.json")
    if os.path.exists(src):  # re-render so older reports get the current layout and menu
        with open(src, encoding="utf-8") as f:
            ctx = json.load(f)
        ctx.setdefault("feeds", {})
        return render_template("report.html", **ctx)
    return send_from_directory(out_dir, "report.html")


PDF_LOCK = threading.Lock()


@app.route("/report/<job_id>/report.pdf")
def report_pdf(job_id):
    """Render the saved report as a PDF (all findings expanded); cached next to the HTML."""
    if not re.fullmatch(r"[\w-]+", job_id):
        abort(404)
    out_dir = os.path.join(REPORTS_DIR, job_id)
    src, pdf = os.path.join(out_dir, "report.json"), os.path.join(out_dir, "report.pdf")
    if not os.path.exists(src):
        abort(404)
    with PDF_LOCK:
        tpl = os.path.join(app.root_path, "templates", "report.html")
        if not os.path.exists(pdf) or os.path.getmtime(pdf) < max(
            os.path.getmtime(src), os.path.getmtime(tpl)
        ):
            from weasyprint import HTML  # imported lazily: slow first import

            with open(src, encoding="utf-8") as f:
                ctx = json.load(f)
            ctx.setdefault("feeds", {})
            html = render_template("report.html", pdf=True, **ctx)
            tmp = pdf + ".tmp"
            HTML(string=html, base_url=request.host_url).write_pdf(tmp)
            os.replace(tmp, pdf)
    return send_from_directory(
        out_dir, "report.pdf", as_attachment=True, download_name=f"scan-report-{job_id}.pdf"
    )


@app.route("/report/<job_id>/<path:fname>")
def report_file(job_id, fname):
    if not re.fullmatch(r"[\w-]+", job_id):
        abort(404)
    return send_from_directory(os.path.join(REPORTS_DIR, job_id), fname, as_attachment=True)


@app.post("/report/<job_id>/delete")
def delete_report(job_id):
    if re.fullmatch(r"[\w-]+", job_id):
        shutil.rmtree(os.path.join(REPORTS_DIR, job_id), ignore_errors=True)
        JOBS.pop(job_id, None)
    return redirect("/reports" if request.form.get("next") == "/reports" else url_for("index") + "#reports")


if __name__ == "__main__":
    from waitress import serve

    os.makedirs(REPORTS_DIR, exist_ok=True)
    os.makedirs(WORK_DIR, exist_ok=True)
    feeds.init_db()
    feeds.start_scheduler(
        float(os.environ.get("FEED_UPDATE_HOURS", "24")),
        [s.strip() for s in os.environ.get("FEED_SOURCES", "nvd,cveorg,stig").split(",") if s.strip()],
    )
    print(f"cvescanner GUI on http://0.0.0.0:8080  (repos: {REPOS_ROOT})", flush=True)
    serve(app, host="0.0.0.0", port=8080, threads=8)
