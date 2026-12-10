"""Web GUI for OSV-Scanner + Gitleaks + Trivy (misconfiguration)."""

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import uuid
from datetime import datetime

from flask import Flask, abort, jsonify, redirect, render_template, request, send_from_directory, url_for

import api
import auth
import feeds
import gitrepos
import scanner
import tls

REPOS_ROOT = os.environ.get("REPOS_ROOT", "/repos")
# Host folder mounted at REPOS_ROOT, so Windows paths typed in the GUI can be mapped
REPOS_HOST_DIR = os.environ.get("REPOS_HOST_DIR", "")
REPORTS_DIR = os.environ.get("REPORTS_DIR", "/reports")
WORK_DIR = os.environ.get("WORK_DIR", "/work")
MAX_DEPTH = int(os.environ.get("REPO_SEARCH_DEPTH", "3"))
SKIP_DIRS = {"node_modules", ".git", "vendor", ".venv", "venv", "__pycache__", "dist", "build", "target"}

app = Flask(__name__)
auth.init_app(app, os.environ.get("DATA_DIR", "/data"))
JOBS = {}
LOCK = threading.Lock()
SCAN_SEMAPHORE = threading.Semaphore(1)  # one scan job at a time
PUBLISHED_URLS = [u for u in os.environ.get("PUBLISHED_URLS", "").split() if u.startswith("http")]


@app.context_processor
def _published_urls():
    return {"published_urls": PUBLISHED_URLS}


def tool_versions():
    out = {}
    tools = (
        ("osv-scanner", ["--version"]),
        ("gitleaks", ["version"]),
        ("trivy", ["--version"]),
        ("git", ["--version"]),
    )
    for t, args in tools:
        try:
            p = subprocess.run([t] + args, capture_output=True, text=True, timeout=10)
            line = (p.stdout or p.stderr).strip().splitlines()
            v = line[0].strip() if line else "?"
            if t == "trivy":  # first line is "Version: 0.77.0"
                v = re.sub(r"^version:\s*", "", v, flags=re.I)
            out[t] = v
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


def _norm(path):
    return (path or "").strip().strip('"').strip("'").replace("\\", "/").rstrip("/")


def _load_roots():
    """Folders the GUI may browse: REPOS_ROOT plus EXTRA_ROOTS ("<host path>=<container path>;...")."""
    roots = [{"host": _norm(REPOS_HOST_DIR), "path": REPOS_ROOT.rstrip("/") or "/"}]
    for item in os.environ.get("EXTRA_ROOTS", "").split(";"):
        host, sep, path = item.strip().rpartition("=")
        if sep and path.startswith("/"):
            roots.append({"host": _norm(host), "path": path.rstrip("/")})
    for r in roots:
        if r["host"] in ("", ".", "./repos"):
            r["host"] = ""
        if re.fullmatch(r"[A-Za-z]:", r["host"]):  # bare drive letter
            r["host"] = r["host"].upper() + "/"
        r["label"] = r["host"] or r["path"]
    return roots


ROOTS = _load_roots()


def _under(t, prefix):
    """Remainder of t below prefix (case-insensitive for host paths), or None."""
    pre = prefix.rstrip("/")
    tl, pl = t.lower(), pre.lower()
    if tl == pl:
        return ""
    if tl.startswith(pl + "/"):
        return t[len(pre) + 1 :]
    return None


def _safe_in(root, rel):
    base = os.path.realpath(root["path"])
    p = os.path.realpath(os.path.join(base, rel))
    if p != base and not p.startswith(base + os.sep):
        return None
    return p if os.path.isdir(p) else None


def _display(root, p):
    rel = os.path.relpath(p, os.path.realpath(root["path"])).replace("\\", "/")
    rel = "" if rel == "." else rel
    if not rel:
        return root["label"]
    return (root["label"].rstrip("/") + "/" + rel) if root["label"] != "/" else "/" + rel


def resolve_user_path(text):
    """Map a typed path to a mounted folder.

    Accepts a host path inside a shared folder (e.g. C:/Users/me/Code/proj or //server/share/x),
    a container path (/repos/..., /host/c/...), or a path relative to REPOS_ROOT.
    Returns (root, abs_path) or (None, error message).
    """
    t = _norm(text)
    if not t:
        return None, "empty path"
    hits = []
    for r in ROOTS:
        for prefix in (r["host"], r["path"]):
            rest = _under(t, prefix) if prefix else None
            if rest is not None:
                hits.append((len(prefix), r, rest))
    if hits:
        _, root, rel = max(hits, key=lambda h: h[0])
    elif t.startswith("//"):
        return None, (
            f"{text}: this network share is not mounted. Use Upload folder, "
            "or mount the share (see docker-compose.share.example.yml)."
        )
    elif re.match(r"^[A-Za-z]:/|^/", t):
        shared = ", ".join(r["label"] for r in ROOTS)
        return None, f"{text} is outside the shared folders ({shared}). Add it with EXTRA_ROOTS (see README)."
    else:
        root, rel = ROOTS[0], t
    p = _safe_in(root, rel)
    if not p:
        return None, f"{text}: folder not found"
    return root, p


EXPAND_DEPTH = int(os.environ.get("EXPAND_DEPTH", "4"))
EXPAND_MAX = 500


def find_git_repos(top, depth=EXPAND_DEPTH):
    """Git repos inside a plain folder (not descending into a repo), up to depth levels down."""
    found = []

    def walk(d, level):
        if len(found) >= EXPAND_MAX:
            return
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name.lower())
        except OSError:
            return
        for e in entries:
            try:
                if (
                    not e.is_dir(follow_symlinks=False)
                    or e.name.startswith((".", "$"))
                    or e.name in SKIP_DIRS
                ):
                    continue
                if os.path.exists(os.path.join(e.path, ".git")):
                    found.append(e.path)
                elif level < depth:
                    walk(e.path, level + 1)
            except OSError:
                continue

    walk(top, 1)
    return found


def is_git_dir(p):
    return os.path.exists(os.path.join(p, ".git"))


def path_name(root, p):
    """Short name for a scanned folder: relative to REPOS_ROOT, else its host path."""
    if root is ROOTS[0]:
        rel = os.path.relpath(p, os.path.realpath(root["path"])).replace("\\", "/")
        return os.path.basename(root["label"].rstrip("/")) if rel == "." else rel
    return _display(root, p)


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
                    do_misconfig=opts.get("misconfig", False),
                )
                if t["kind"] == "url":
                    r["path"] = t["url"]
                if head:
                    r["head"] = head
                log(
                    f"{t['name']}: {len(r['vulns'])} vulnerabilities, {len(r['secrets'])} secrets, "
                    f"{len(r.get('misconfigs') or [])} misconfigurations"
                )
                results.append(r)
        except Exception as e:  # keep the job record useful
            log(f"Error: {e}")
            job["error"] = str(e)
        finally:
            shutil.rmtree(clone_root, ignore_errors=True)  # legacy temp clones
            for t in targets:
                if t.get("cleanup"):
                    shutil.rmtree(t["cleanup"], ignore_errors=True)
                    UPLOADS.pop(os.path.basename(t["cleanup"]), None)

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
            "misconfigs": sum(len(r.get("misconfigs") or []) for r in results),
            "misconfig_critical_high": sum(
                1
                for r in results
                for m in r.get("misconfigs") or []
                if m.get("severity") in ("CRITICAL", "HIGH")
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
        roots=ROOTS,
        reports=reports[:10],
        more_reports=len(reports) if len(reports) > 10 else 0,
        total_reports=len(reports),
        tools=TOOL_VERSIONS,
        feeds=feeds.feed_status(),
        feed_state=feeds.STATE,
        upload_file_max_mb=UPLOAD_FILE_MAX_MB,
        api_token_set=api_token_set(),
    )


@app.route("/reports")
def reports_page():
    return render_template("reports.html", reports=list_reports())


@app.post("/feeds/update")
def feeds_update():
    sources = [s for s in ("nvd", "cveorg", "stig", "kev") if s in request.form]
    if sources:
        feeds.run_update(sources, force="force" in request.form)
    return redirect(url_for("index") + "#feeds")


@app.route("/api/browse")
def browse_api():
    """Subfolders of a mounted folder, for the folder picker. No path = list of shared roots."""
    text = request.args.get("path", "")
    if not text:
        tops = []
        for r in ROOTS:
            ok = os.path.isdir(r["path"])
            tops.append(
                {"name": r["label"], "path": r["label"], "git": False, "root": True, "missing": not ok}
            )
        return jsonify({"path": "", "display": "Shared folders", "parent": None, "git": False, "dirs": tops})
    root, p = resolve_user_path(text)
    if not root:
        return jsonify({"error": p}), 400
    here = _display(root, p)
    dirs = []
    try:
        for e in sorted(os.scandir(p), key=lambda e: e.name.lower()):
            try:
                if not e.is_dir() or e.name.startswith((".", "$")) or e.name in SKIP_DIRS:
                    continue
                git = os.path.exists(os.path.join(e.path, ".git"))
            except OSError:
                continue
            dirs.append({"name": e.name, "path": here.rstrip("/") + "/" + e.name, "git": git})
    except OSError as e:
        return jsonify({"error": f"Cannot open {here}: {e.strerror or e}"}), 400
    at_top = os.path.realpath(p) == os.path.realpath(root["path"])
    return jsonify(
        {
            "path": here,
            "display": here,
            "parent": "" if at_top else here.rsplit("/", 1)[0] or "/",
            "git": os.path.exists(os.path.join(p, ".git")),
            "dirs": dirs,
        }
    )


# ---- folder upload (for folders on drives or network shares the container cannot see)
UPLOAD_DIR = os.path.join(WORK_DIR, "uploads")
UPLOAD_MAX = int(os.environ.get("UPLOAD_MAX_MB", "4096")) * 1024 * 1024
# Larger files (disk images, archives, videos) are skipped: the scanners get nothing from them
UPLOAD_FILE_MAX_MB = int(os.environ.get("UPLOAD_FILE_MAX_MB", "100"))
UPLOADS = {}  # id -> bytes received
app.config["MAX_CONTENT_LENGTH"] = (UPLOAD_FILE_MAX_MB + 160) * 1024 * 1024  # per batch request


@app.errorhandler(413)
def too_large(_e):
    msg = f"Upload batch too large (files over {UPLOAD_FILE_MAX_MB} MB are skipped)"
    return (jsonify({"error": msg}), 413) if request.path.startswith("/api/") else (msg, 413)


def upload_dir(uid):
    if not re.fullmatch(r"[0-9a-f]{16}", uid or ""):
        return None
    d = os.path.join(UPLOAD_DIR, uid)
    return d if os.path.isdir(d) else None


def purge_uploads(max_age=86400):
    if os.path.isdir(UPLOAD_DIR):
        now = datetime.now().timestamp()
        for e in os.scandir(UPLOAD_DIR):
            if now - e.stat().st_mtime > max_age:
                shutil.rmtree(e.path, ignore_errors=True)


@app.post("/api/upload/start")
def upload_start():
    _json_body()
    purge_uploads()
    uid = uuid.uuid4().hex[:16]
    os.makedirs(os.path.join(UPLOAD_DIR, uid))
    UPLOADS[uid] = 0
    return jsonify({"id": uid})


@app.post("/api/upload/<uid>")
def upload_files(uid):
    d = upload_dir(uid)
    if not d or uid not in UPLOADS:
        return jsonify({"error": "unknown upload"}), 404
    saved = 0
    for f in request.files.getlist("files"):
        parts = (f.filename or "").replace("\\", "/").split("/")
        if not parts or any(x in ("", ".", "..") or ":" in x or "\0" in x for x in parts):
            continue
        dest = os.path.join(d, *parts)
        if not os.path.realpath(dest).startswith(os.path.realpath(d) + os.sep):
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        f.save(dest)
        if os.path.getsize(dest) > UPLOAD_FILE_MAX_MB * 1048576:
            os.remove(dest)
            continue
        UPLOADS[uid] += os.path.getsize(dest)
        if UPLOADS[uid] > UPLOAD_MAX:
            shutil.rmtree(d, ignore_errors=True)
            UPLOADS.pop(uid, None)
            return jsonify({"error": f"Folder is larger than {UPLOAD_MAX // 1048576} MB"}), 413
        saved += 1
    return jsonify({"saved": saved, "bytes": UPLOADS[uid]})


@app.post("/api/upload/<uid>/delete")
def upload_delete(uid):
    _json_body()
    d = upload_dir(uid)
    if d:
        shutil.rmtree(d, ignore_errors=True)
    UPLOADS.pop(uid, None)
    return jsonify({"ok": True})


@app.route("/api/expand")
def expand_api():
    """What a folder turns into when added: itself if it is a git repo, else the git repos inside it."""
    root, p = resolve_user_path(request.args.get("path", ""))
    if not root:
        return jsonify({"error": p}), 400
    here = _display(root, p)
    if is_git_dir(p):
        return jsonify({"path": here, "git": True, "repos": []})
    repos = [
        {"path": _display(root, rp), "name": os.path.relpath(rp, p).replace("\\", "/")}
        for rp in find_git_repos(p)
    ]
    return jsonify({"path": here, "git": False, "repos": repos, "capped": len(repos) >= EXPAND_MAX})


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


class Targets(list):
    """Scan targets, without duplicates (same folder, or same URL with or without .git)."""

    def __init__(self):
        super().__init__()
        self.seen = set()

    def add(self, t):
        key = t.get("path") or t["url"].lower().removesuffix(".git")
        if key not in self.seen:
            self.seen.add(key)
            self.append(t)

    def add_path(self, text, expand=True):
        """A typed folder path; a plain folder holding git repos becomes those repos when expand is on.
        Raises ValueError with a message for the user if the path cannot be scanned."""
        root, p = resolve_user_path(text)
        if not root:
            raise ValueError(p)
        repos = find_git_repos(p) if expand and not is_git_dir(p) else []
        for rp in repos or [p]:
            self.add({"kind": "local", "name": path_name(root, rp), "path": rp})

    def add_url(self, url):
        if not URL_RE.match(url):
            raise ValueError(f"Only https:// git URLs are supported: {url}")
        name = url.rstrip("/").removesuffix(".git").split("/")[-1] or "repo"
        acc = gitrepos.for_url(url)
        self.add({"kind": "url", "name": name, "url": url, "account": acc["id"] if acc else None})


def start_job(targets, opts):
    """Queue a scan of targets in the background; returns the job (and later report) id."""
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
    return job_id


@app.post("/scan")
def start_scan():
    targets = Targets()
    add = targets.add

    for rel in request.form.getlist("repo"):
        p = safe_local_path(rel)
        if p:
            add({"kind": "local", "name": rel, "path": p})
    expand = "expand" in request.form or "expand_set" not in request.form  # default on
    typed = (request.form.get("paths") or "").splitlines() + request.form.getlist("path")
    for line in typed:
        if not line.strip():
            continue
        try:
            targets.add_path(line, expand)
        except ValueError as e:
            abort(400, str(e))
    for uid in request.form.getlist("upload"):
        d = upload_dir(uid)
        tops = [e for e in os.scandir(d) if e.is_dir()] if d else []
        if len(tops) == 1:
            top = tops[0]
            repos = find_git_repos(top.path) if expand and not is_git_dir(top.path) else []
            for rp in repos or [top.path]:
                rel = os.path.relpath(rp, top.path).replace("\\", "/")
                name = top.name + ("" if rel == "." else "/" + rel) + " (uploaded)"
                add({"kind": "local", "name": name, "path": rp, "cleanup": d})
    for line in (request.form.get("urls") or "").splitlines():
        url = line.strip()
        if not url:
            continue
        try:
            targets.add_url(url)
        except ValueError as e:
            abort(400, str(e))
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
        "misconfig": "misconfig" in request.form,
        "redact": "show_secrets" not in request.form,
        "token": (request.form.get("token") or "").strip() or None,
    }
    job_id = start_job(targets, opts)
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
        tpl_dir = os.path.join(app.root_path, "templates")
        tpls = [os.path.join(tpl_dir, n) for n in ("report.html", "_exec_summary.html", "_style.html")]
        newest = max([os.path.getmtime(src)] + [os.path.getmtime(t) for t in tpls if os.path.exists(t)])
        if not os.path.exists(pdf) or os.path.getmtime(pdf) < newest:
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


def _delete_report(job_id):
    if not re.fullmatch(r"[\w-]+", job_id):
        return False
    if JOBS.get(job_id, {}).get("status") in ("queued", "running"):
        return False  # still being written
    shutil.rmtree(os.path.join(REPORTS_DIR, job_id), ignore_errors=True)
    JOBS.pop(job_id, None)
    return True


def _back_to_reports():
    return redirect("/reports" if request.form.get("next") == "/reports" else url_for("index") + "#reports")


@app.post("/report/<job_id>/delete")
def delete_report(job_id):
    _delete_report(job_id)
    return _back_to_reports()


@app.post("/reports/delete")
def delete_reports():
    """One report (row button), the ticked ones, or all of them."""
    if request.form.get("one"):
        ids = [request.form["one"]]
    elif request.form.get("all"):
        ids = [r.get("id", "") for r in list_reports()]
    else:
        ids = request.form.getlist("ids")
    for job_id in ids:
        _delete_report(job_id)
    return _back_to_reports()


# JSON API for scripts and CI (api.py), and its help page
app.register_blueprint(api.make_blueprint(sys.modules[__name__]))


@app.route("/api")
def api_docs():
    return render_template(
        "api.html",
        roots=ROOTS,
        token_set=api_token_set(),
        example_root=ROOTS[0]["label"],
        wait_max=api.WAIT_MAX,
    )


def api_token_set():
    return bool(os.environ.get("SCANNER_API_TOKEN", "").strip())


HTTPS = os.environ.get("HTTPS", "1").strip().lower() not in ("0", "false", "no", "off", "")
HTTPS_PORT = os.environ.get("HTTPS_PORT", "8443").strip()  # port published on the host
TLS_INFO = {}
_HOST_RE = re.compile(r"\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+")
if HTTPS:
    app.config["SESSION_COOKIE_SECURE"] = True


@app.context_processor
def _tls_ctx():
    return {"tls": TLS_INFO}


@app.route("/cert.pem")
def tls_cert():
    """The scanner's public certificate, to import as trusted on client PCs."""
    if not TLS_INFO.get("cert"):
        abort(404)
    return send_from_directory(
        os.path.dirname(TLS_INFO["cert"]),
        os.path.basename(TLS_INFO["cert"]),
        mimetype="application/x-pem-file",
        as_attachment=True,
        download_name="cvescanner.crt",
    )


def redirect_to_https(environ, start_response):
    """Plain-HTTP listener: send every request to the same host on the HTTPS port."""
    m = _HOST_RE.match(environ.get("HTTP_HOST") or "")
    host = m.group(0) if m else "localhost"
    port = "" if HTTPS_PORT == "443" else ":" + HTTPS_PORT
    path = environ.get("PATH_INFO") or "/"
    qs = environ.get("QUERY_STRING")
    location = f"https://{host}{port}{path}" + (f"?{qs}" if qs else "")
    start_response("308 Permanent Redirect", [("Location", location), ("Content-Length", "0")])
    return [b""]


def serve_forever():
    import ssl

    from cheroot import wsgi
    from cheroot.ssl.builtin import BuiltinSSLAdapter

    servers = []
    if HTTPS:
        cert, key, info = tls.ensure_cert(os.environ.get("DATA_DIR", "/data"))
        TLS_INFO.update(info, cert=cert, fingerprint=tls.fingerprint(cert))
        main = wsgi.Server(("0.0.0.0", 8443), app, numthreads=8, server_name="cvescanner")
        main.ssl_adapter = BuiltinSSLAdapter(cert, key)
        main.ssl_adapter.context.minimum_version = ssl.TLSVersion.TLSv1_2
        servers += [main, wsgi.Server(("0.0.0.0", 8080), redirect_to_https, numthreads=2)]
        print(f"GUI on https :8443, http :8080 redirects  (repos: {REPOS_ROOT})", flush=True)
        print(f"TLS certificate SHA-256 {TLS_INFO['fingerprint']}", flush=True)
    else:
        servers.append(wsgi.Server(("0.0.0.0", 8080), app, numthreads=8, server_name="cvescanner"))
        print(f"cvescanner GUI on http://0.0.0.0:8080  (repos: {REPOS_ROOT})", flush=True)
    for srv in servers[1:]:
        threading.Thread(target=srv.safe_start, daemon=True).start()
    try:
        servers[0].safe_start()
    finally:
        for srv in servers:
            srv.stop()


if __name__ == "__main__":
    os.makedirs(REPORTS_DIR, exist_ok=True)
    os.makedirs(WORK_DIR, exist_ok=True)
    feeds.init_db()
    feeds.start_scheduler(
        float(os.environ.get("FEED_UPDATE_HOURS", "24")),
        [s.strip() for s in os.environ.get("FEED_SOURCES", "nvd,cveorg,stig,kev").split(",") if s.strip()],
    )
    serve_forever()
