"""Git hosting accounts (token login, repo listing) and a local mirror cache of remote repos.

Tokens are kept in memory. An account saved with remember=True is written to
DATA_DIR/git-accounts.json (mode 0600) so it survives a container restart.
Tokens are never written into a mirror's .git/config: they are passed per command
as an HTTP Authorization header.
"""

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import UTC, datetime

DATA_DIR = os.environ.get("DATA_DIR", "/data")
ACCOUNTS_FILE = os.path.join(DATA_DIR, "git-accounts.json")
MIRROR_DIR = os.path.join(DATA_DIR, "mirrors")

PROVIDERS = {
    "github": {"label": "GitHub", "host": "github.com", "user": "x-access-token"},
    "gitlab": {"label": "GitLab", "host": "gitlab.com", "user": "oauth2"},
    "gitea": {"label": "Gitea / Forgejo", "host": "", "user": None},
    "other": {"label": "Other (credentials only)", "host": "", "user": None},
}

ACCOUNTS = {}
LOCK = threading.Lock()
MIRROR_LOCKS = {}
UPDATE_STATE = {"running": False, "log": []}


def _now():
    return datetime.now(UTC).isoformat(timespec="seconds")


# ---------------------------------------------------------------- accounts


def _load():
    try:
        with open(ACCOUNTS_FILE, encoding="utf-8") as f:
            for a in json.load(f):
                ACCOUNTS[a["id"]] = a
    except (OSError, ValueError):
        pass


def _save():
    keep = [a for a in ACCOUNTS.values() if a.get("remember")]
    os.makedirs(DATA_DIR, exist_ok=True)
    if not keep:
        if os.path.exists(ACCOUNTS_FILE):
            os.remove(ACCOUNTS_FILE)
        return
    tmp = ACCOUNTS_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(keep, f)
    os.replace(tmp, ACCOUNTS_FILE)


def public(a):
    return {k: a[k] for k in ("id", "provider", "host", "username", "name", "remember", "added")} | {
        "label": PROVIDERS[a["provider"]]["label"]
    }


def list_accounts():
    with LOCK:
        return [public(a) for a in ACCOUNTS.values()]


def _api_base(provider, host):
    if provider == "github":
        return "https://api.github.com" if host == "github.com" else f"https://{host}/api/v3"
    if provider == "gitlab":
        return f"https://{host}/api/v4"
    if provider == "gitea":
        return f"https://{host}/api/v1"
    return None


def _auth_header(provider, token):
    return {"github": f"Bearer {token}", "gitlab": f"Bearer {token}", "gitea": f"token {token}"}[provider]


def _get(url, provider, token):
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": _auth_header(provider, token),
            "Accept": "application/json",
            "User-Agent": "cvescanner",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r), r.headers


def login(provider, host, username, token, remember=False):
    """Check the token against the provider's API and store the account. Returns (account, error)."""
    if provider not in PROVIDERS:
        return None, "Unknown provider"
    host = (host or PROVIDERS[provider]["host"]).strip().lower()
    host = re.sub(r"^https?://", "", host).strip("/")
    if not re.fullmatch(r"[a-z0-9.-]+(:\d+)?", host):
        return None, "Enter a host name such as github.com or git.example.org"
    token = (token or "").strip()
    if not token:
        return None, "A personal access token is required"
    name = username = (username or "").strip()
    api = _api_base(provider, host)
    if api:
        try:
            me, _ = _get(api + "/user", provider, token)
        except urllib.error.HTTPError as e:
            return None, f"{host} rejected the token (HTTP {e.code})"
        except (urllib.error.URLError, OSError) as e:
            return None, f"Could not reach {host}: {getattr(e, 'reason', e)}"
        username = me.get("login") or me.get("username") or username
        name = me.get("name") or username
    elif not username:
        return None, "Enter the username for this host"
    acc = {
        "id": uuid.uuid4().hex[:10],
        "provider": provider,
        "host": host,
        "username": username,
        "name": name,
        "token": token,
        "remember": bool(remember),
        "added": _now(),
    }
    with LOCK:
        for k, a in list(ACCOUNTS.items()):  # one account per user and host
            if a["host"] == host and a["username"] == username:
                del ACCOUNTS[k]
        ACCOUNTS[acc["id"]] = acc
        _save()
    return public(acc), None


def logout(acc_id):
    with LOCK:
        ACCOUNTS.pop(acc_id, None)
        _save()


def get(acc_id):
    with LOCK:
        return ACCOUNTS.get(acc_id)


def for_url(url):
    """The account whose host matches an https clone URL, if any."""
    host = urllib.parse.urlsplit(url).netloc.lower().rsplit("@", 1)[-1]
    with LOCK:
        return next((a for a in ACCOUNTS.values() if a["host"] == host), None)


def list_repos(acc_id, query=""):
    a = get(acc_id)
    if not a:
        return None, "Not signed in"
    api = _api_base(a["provider"], a["host"])
    if not api:
        return [], None
    repos, q = [], query.strip().lower()
    try:
        for page in range(1, 11):  # up to 1000 repos
            if a["provider"] == "github":
                url = f"{api}/user/repos?per_page=100&page={page}&sort=pushed"
            elif a["provider"] == "gitlab":
                url = (
                    f"{api}/projects?membership=true&simple=true&per_page=100"
                    f"&page={page}&order_by=last_activity_at"
                )
            else:
                url = f"{api}/user/repos?limit=50&page={page}"
            data, _ = _get(url, a["provider"], a["token"])
            if not data:
                break
            for r in data:
                if a["provider"] == "gitlab":
                    item = {
                        "name": r["path_with_namespace"],
                        "url": r["http_url_to_repo"],
                        "private": r.get("visibility") != "public",
                        "branch": r.get("default_branch"),
                        "updated": r.get("last_activity_at"),
                        "description": r.get("description") or "",
                    }
                else:
                    item = {
                        "name": r["full_name"],
                        "url": r["clone_url"],
                        "private": r.get("private", False),
                        "branch": r.get("default_branch"),
                        "updated": r.get("pushed_at") or r.get("updated_at"),
                        "description": r.get("description") or "",
                    }
                if not q or q in item["name"].lower():
                    repos.append(item)
            if len(data) < (50 if a["provider"] == "gitea" else 100):
                break
    except urllib.error.HTTPError as e:
        return None, f"{a['host']} returned HTTP {e.code}"
    except (urllib.error.URLError, OSError) as e:
        return None, f"Could not reach {a['host']}: {getattr(e, 'reason', e)}"
    return repos, None


# ---------------------------------------------------------------- mirrors


def _git(args, cwd=None, cred=None, timeout=1800):
    """Run git; cred = (user, token) is sent as a Basic auth header, never stored."""
    cmd = ["git"]
    if cred:
        basic = base64.b64encode(f"{cred[0]}:{cred[1]}".encode()).decode()
        cmd += ["-c", f"http.extraHeader=Authorization: Basic {basic}"]
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="true")
    p = subprocess.run(cmd + args, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
    err = p.stderr or ""
    if cred:
        err = err.replace(cred[1], "***")
    return p.returncode, (p.stdout or "").strip(), err.strip()


def _cred_for(url, acc=None, token=None):
    if token:
        return ("x-access-token", token)
    acc = acc or for_url(url)
    if not acc:
        return None
    return (PROVIDERS[acc["provider"]]["user"] or acc["username"], acc["token"])


def mirror_id(url):
    clean = url.strip().removesuffix("/").removesuffix(".git").lower()
    name = re.sub(r"[^A-Za-z0-9._-]", "_", clean.rsplit("/", 1)[-1]) or "repo"
    return f"{name}-{hashlib.sha1(clean.encode()).hexdigest()[:8]}"


def _meta_path(mid):
    return os.path.join(MIRROR_DIR, mid + ".json")


def _read_meta(mid):
    try:
        with open(_meta_path(mid), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def head_info(path):
    """Branch, commit and date of a checkout's HEAD (None if not a git repo)."""
    code, out, _ = _git(["log", "-1", "--format=%H%x1f%cI%x1f%an%x1f%s"], cwd=path, timeout=30)
    if code or not out:
        return None
    sha, date, author, subject = (out.split("\x1f") + ["", "", "", ""])[:4]
    _, branch, _ = _git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=path, timeout=30)
    return {
        "commit": sha,
        "short": sha[:10],
        "date": date,
        "author": author,
        "subject": subject,
        "branch": branch,
    }


def sync(url, name=None, acc=None, token=None, log=print):
    """Clone the repo into the mirror cache, or fetch new commits if it is already there.

    Returns (path, info, error). The working tree is reset to the remote's default branch.
    """
    os.makedirs(MIRROR_DIR, exist_ok=True)
    mid = mirror_id(url)
    path = os.path.join(MIRROR_DIR, mid)
    cred = _cred_for(url, acc, token)
    with LOCK:
        lock = MIRROR_LOCKS.setdefault(mid, threading.Lock())
    with lock:
        before = None
        if os.path.isdir(os.path.join(path, ".git")):
            before = (head_info(path) or {}).get("commit")
            log(f"Fetching new commits for {name or url} ...")
            code, _, err = _git(["fetch", "--prune", "--tags", "--force", "origin"], cwd=path, cred=cred)
            if code:
                return None, None, "git fetch failed: " + err[:500]
            _git(["remote", "set-head", "origin", "--auto"], cwd=path, cred=cred, timeout=120)
            code, ref, _ = _git(["symbolic-ref", "--short", "refs/remotes/origin/HEAD"], cwd=path)
            ref = ref if not code and ref else "origin/HEAD"
            branch = ref.split("/", 1)[-1]
            code, _, err = _git(["checkout", "--force", "-B", branch, ref], cwd=path)
            if code:
                return None, None, "git checkout failed: " + err[:500]
            _git(["clean", "-ffdx", "--quiet"], cwd=path)
        else:
            shutil.rmtree(path, ignore_errors=True)
            log(f"Cloning {name or url} (first time; later scans only fetch new commits) ...")
            code, _, err = _git(["clone", "--quiet", "--", url, path], cred=cred)
            if code:
                shutil.rmtree(path, ignore_errors=True)
                return None, None, "Clone failed: " + err[:500]
        info = head_info(path) or {}
        if before:
            code, n, _ = _git(["rev-list", "--count", f"{before}..HEAD"], cwd=path, timeout=60)
            info["new_commits"] = int(n) if not code and n.isdigit() else 0
            info["previous"] = before[:10]
        meta = _read_meta(mid) or {"id": mid, "url": url, "first_cloned": _now()}
        meta.update(
            name=name or meta.get("name") or url.rstrip("/").removesuffix(".git").split("/")[-1],
            url=url,
            account=acc["id"] if acc else meta.get("account"),
            synced=_now(),
            head=info,
        )
        with open(_meta_path(mid), "w", encoding="utf-8") as f:
            json.dump(meta, f)
        return path, info, None


def list_mirrors():
    out = []
    if os.path.isdir(MIRROR_DIR):
        for fn in sorted(os.listdir(MIRROR_DIR)):
            if fn.endswith(".json"):
                m = _read_meta(fn[:-5])
                if m and os.path.isdir(os.path.join(MIRROR_DIR, m["id"])):
                    out.append(m)
    out.sort(key=lambda m: m.get("name", "").lower())
    return out


def get_mirror(mid):
    if not re.fullmatch(r"[A-Za-z0-9._-]+", mid or ""):
        return None
    return _read_meta(mid)


def delete_mirror(mid):
    m = get_mirror(mid)
    if m:
        shutil.rmtree(os.path.join(MIRROR_DIR, mid), ignore_errors=True)
        os.remove(_meta_path(mid))


def update_all():
    """Fetch new commits for every cached mirror in the background."""
    if UPDATE_STATE["running"]:
        return False

    def run():
        UPDATE_STATE.update(running=True, log=[], started=_now())
        try:
            for m in list_mirrors():
                acc = get(m.get("account")) if m.get("account") else None
                _, info, err = sync(m["url"], m["name"], acc=acc, log=lambda s: None)
                if err:
                    UPDATE_STATE["log"].append(f"{m['name']}: {err}")
                else:
                    n = info.get("new_commits", 0)
                    UPDATE_STATE["log"].append(f"{m['name']}: {n} new commit{'s' if n != 1 else ''}")
        finally:
            UPDATE_STATE.update(running=False, finished=_now())

    threading.Thread(target=run, daemon=True).start()
    return True


_load()
