"""JSON API for scripts and CI: start a scan of a repo path, follow it, fetch the results.

Mounted at /api/v1. Calls authenticate with "Authorization: Bearer <SCANNER_API_TOKEN>" (see auth.py);
a browser that is signed in to the GUI can call it too. Scans use the same path rules, queue and
reports as the GUI, so an API scan also shows up on the Reports page.
"""

import json
import os
import re
import time

from flask import Blueprint, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

WAIT_MAX = 3600  # longest a POST /scans call may block for its result, in seconds
LOG_TAIL = 20
ID_RE = re.compile(r"[\w-]+")
SUMMARY_KEYS = ("repos", "vulns", "critical_high", "kev", "secrets", "misconfigs", "misconfig_critical_high")
SEVERITIES = ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW", "UNKNOWN")


class ApiError(Exception):
    def __init__(self, code, message, **extra):
        super().__init__(message)
        self.code, self.message, self.extra = code, message, extra


def make_blueprint(core):
    """core is the app module (passed in, not imported: app.py runs as __main__)."""
    bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")

    @bp.errorhandler(ApiError)
    def _api_error(e):
        return jsonify(error=e.message, **e.extra), e.code

    @bp.app_errorhandler(HTTPException)
    def _http_error(e):
        # Unknown /api/v1 URLs, wrong methods, bad JSON: answer in JSON. Everything else is unchanged.
        if request.path.startswith("/api/v1/"):
            return jsonify(error=e.description or e.name), e.code
        return e

    def base_url():
        return request.host_url.rstrip("/")

    def links(job_id):
        b = base_url()
        return {
            "self": f"{b}/api/v1/scans/{job_id}",
            "report": f"{b}/api/v1/scans/{job_id}/report",
            "view": f"{b}/report/{job_id}",
            "html": f"{b}/report/{job_id}/report.html",
            "pdf": f"{b}/report/{job_id}/report.pdf",
            "json": f"{b}/report/{job_id}/report.json",
        }

    def read_json(job_id, name):
        try:
            with open(os.path.join(core.REPORTS_DIR, job_id, name), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def scan_info(job_id, detail=False):
        """Status and summary of one scan, or None if there is no such scan."""
        if not ID_RE.fullmatch(job_id or ""):
            return None
        job = core.JOBS.get(job_id)
        meta = read_json(job_id, "meta.json")
        if not job and not meta:
            return None
        src = meta or job
        out = {
            "id": job_id,
            "status": job["status"] if job else "done",
            "started": src.get("started"),
            "finished": meta.get("finished") if meta else None,
            "targets": src.get("targets", []),
        }
        if job:
            with core.LOCK:
                out["current"] = job.get("current", "")
                if detail:
                    out["log"] = job["log"][-LOG_TAIL:]
            if job.get("error"):
                out["error"] = job["error"]
        if meta:
            out["summary"] = {k: meta.get(k, 0) for k in SUMMARY_KEYS}
            out["links"] = links(job_id)
            if detail:
                add_detail(out, job_id)
        else:
            out["links"] = {"self": f"{base_url()}/api/v1/scans/{job_id}"}
        return out

    def add_detail(out, job_id):
        """Per-severity counts and a line per scanned repo, from report.json."""
        rep = read_json(job_id, "report.json") or {}
        by_sev = dict.fromkeys(SEVERITIES, 0)
        mc_sev = dict.fromkeys(SEVERITIES, 0)
        repos = []
        for r in rep.get("results", []):
            vulns = r.get("vulns", [])
            for v in vulns:
                sev = v.get("severity") or "UNKNOWN"
                by_sev[sev] = by_sev.get(sev, 0) + 1
            misconfigs = r.get("misconfigs") or []
            for m in misconfigs:
                sev = m.get("severity") or "UNKNOWN"
                mc_sev[sev] = mc_sev.get(sev, 0) + 1
            row = {
                "name": r.get("name"),
                "path": r.get("path"),
                "vulns": len(vulns),
                "critical_high": sum(1 for v in vulns if v.get("severity") in ("CRITICAL", "HIGH")),
                "kev": r.get("kev_count", 0),
                "secrets": len(r.get("secrets", [])),
                "misconfigs": len(misconfigs),
                "misconfig_critical_high": sum(
                    1 for m in misconfigs if m.get("severity") in ("CRITICAL", "HIGH")
                ),
                "misconfig_status": r.get("misconfig_status", "skipped"),
            }
            if r.get("error"):
                row["error"] = r["error"]
            if r.get("head"):
                row["commit"] = r["head"].get("short") or r["head"].get("sha")
            repos.append(row)
        out["summary"]["by_severity"] = {k: n for k, n in by_sev.items() if n}
        out["summary"]["misconfig_by_severity"] = {k: n for k, n in mc_sev.items() if n}
        out["repos"] = repos
        out["options"] = rep.get("opts", {})

    def flag(body, key, default):
        v = body.get(key, default)
        if not isinstance(v, bool):
            raise ApiError(400, f"'{key}' must be true or false")
        return v

    def str_list(body, key, single=None):
        items = body.get(key, [])
        if single and body.get(single) is not None:
            items = [body[single]] + (items if isinstance(items, list) else [items])
        if isinstance(items, str):
            items = [items]
        if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
            raise ApiError(400, f"'{key}' must be a list of strings")
        return [x.strip() for x in items if x.strip()]

    # ------------------------------------------------------------------ routes ----

    @bp.get("/health")
    def health():
        with core.LOCK:
            states = [j["status"] for j in core.JOBS.values()]
        return jsonify(
            status="ok",
            api="v1",
            tools=core.TOOL_VERSIONS,
            scans={"running": states.count("running"), "queued": states.count("queued")},
            roots=[r["label"] for r in core.ROOTS],
        )

    @bp.post("/scans")
    def create_scan():
        # Content-Type must be application/json: a cross-site HTML form cannot send that
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            if request.is_json and body is None and request.get_data(cache=True).strip():
                raise ApiError(
                    400,
                    "The body is not valid JSON (in a Windows path write each \\ as \\\\, or use / instead)",
                )
            raise ApiError(400, 'Send a JSON object, e.g. {"path": "C:/Code/myrepo"}')
        paths = str_list(body, "paths", single="path")
        urls = str_list(body, "urls", single="url")
        if not paths and not urls:
            raise ApiError(400, "Give at least one 'path' / 'paths' entry or 'url' / 'urls' entry")
        opts = {
            "osv": flag(body, "osv", True),
            "secrets": flag(body, "secrets", True),
            "misconfig": flag(body, "misconfig", False),
            "redact": not flag(body, "show_secrets", False),
            "token": None,
        }
        if not (opts["osv"] or opts["secrets"] or opts["misconfig"]):
            raise ApiError(400, "'osv', 'secrets' and 'misconfig' are all false: nothing to scan for")
        git_token = body.get("git_token")
        if git_token is not None:
            if not isinstance(git_token, str):
                raise ApiError(400, "'git_token' must be a string")
            opts["token"] = git_token.strip() or None
        expand = flag(body, "expand", True)
        wait = body.get("wait", 0)
        if isinstance(wait, bool) or not isinstance(wait, (int, float)) or not 0 <= wait <= WAIT_MAX:
            raise ApiError(400, f"'wait' must be a number of seconds from 0 to {WAIT_MAX}")

        targets = core.Targets()
        try:
            for p in paths:
                targets.add_path(p, expand)
            for u in urls:
                targets.add_url(u)
        except ValueError as e:
            raise ApiError(400, str(e)) from None

        job_id = core.start_job(targets, opts)
        job = core.JOBS[job_id]
        deadline = time.monotonic() + wait
        while job["status"] in ("queued", "running") and time.monotonic() < deadline:
            time.sleep(1)
        finished = job["status"] not in ("queued", "running")
        info = scan_info(job_id, detail=finished)
        resp = jsonify(info)
        resp.status_code = 200 if finished else 202
        resp.headers["Location"] = info["links"]["self"]
        return resp

    @bp.get("/scans")
    def list_scans():
        try:
            limit = int(request.args.get("limit", 0))
        except ValueError:
            raise ApiError(400, "'limit' must be a whole number") from None
        ids = [m.get("id", "") for m in core.list_reports()]
        with core.LOCK:
            live = sorted(
                (j for j in core.JOBS.values() if j["id"] not in ids),
                key=lambda j: j["started"],
                reverse=True,
            )
        items = [scan_info(j["id"]) for j in live] + [scan_info(i) for i in ids]
        items = [i for i in items if i]
        total = len(items)
        if limit > 0:
            items = items[:limit]
        return jsonify(total=total, scans=items)

    @bp.get("/scans/<job_id>")
    def get_scan(job_id):
        info = scan_info(job_id, detail=True)
        if not info:
            raise ApiError(404, f"No scan with id {job_id}")
        return jsonify(info)

    @bp.get("/scans/<job_id>/report")
    def get_report(job_id):
        info = scan_info(job_id)
        if not info:
            raise ApiError(404, f"No scan with id {job_id}")
        if info["status"] in ("queued", "running"):
            raise ApiError(409, "The scan has not finished yet", status=info["status"])
        if not os.path.exists(os.path.join(core.REPORTS_DIR, job_id, "report.json")):
            raise ApiError(404, "This scan has no report (it failed)", status=info["status"])
        return send_from_directory(
            os.path.join(core.REPORTS_DIR, job_id), "report.json", mimetype="application/json"
        )

    @bp.delete("/scans/<job_id>")
    def delete_scan(job_id):
        info = scan_info(job_id)
        if not info:
            raise ApiError(404, f"No scan with id {job_id}")
        if not core._delete_report(job_id):
            raise ApiError(
                409, "The scan is still running; delete it when it has finished", status=info["status"]
            )
        return jsonify(deleted=job_id)

    @bp.get("/openapi.json")
    def openapi():
        return jsonify(openapi_spec(base_url()))

    return bp


def openapi_spec(server):
    ref = {"$ref": "#/components/schemas/Scan"}
    err = {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}}
    id_param = {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}
    summary_schema = {
        "type": "object",
        "properties": {
            **{k: {"type": "integer"} for k in SUMMARY_KEYS},
            "by_severity": {
                "type": "object",
                "additionalProperties": {"type": "integer"},
                "description": "Dependency vulnerabilities per severity",
            },
            "misconfig_by_severity": {
                "type": "object",
                "additionalProperties": {"type": "integer"},
                "description": "Trivy misconfigurations per severity (not counted in vulns or by_severity)",
            },
        },
    }
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "CVE & Secrets Scanner API",
            "version": "1.0.0",
            "description": "Scan local repo folders or https git URLs with OSV-Scanner (dependency CVEs), "
            "Gitleaks (secrets) and, on request, Trivy (misconfigurations in Dockerfile, Kubernetes, "
            "Terraform, Helm, CloudFormation and other IaC files). "
            "Paths take the same forms as the GUI: a host path inside a shared folder (see /health 'roots'), "
            "a container path such as /repos/x, or a path relative to the repos folder.",
        },
        "servers": [{"url": server}],
        "security": [{"bearer": []}],
        "components": {
            "securitySchemes": {
                "bearer": {"type": "http", "scheme": "bearer", "description": "SCANNER_API_TOKEN"}
            },
            "schemas": {
                "Error": {"type": "object", "properties": {"error": {"type": "string"}}},
                "ScanRequest": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "example": "C:/Code/myrepo"},
                        "paths": {"type": "array", "items": {"type": "string"}},
                        "url": {"type": "string", "example": "https://github.com/org/repo.git"},
                        "urls": {"type": "array", "items": {"type": "string"}},
                        "osv": {"type": "boolean", "default": True, "description": "Dependency CVEs"},
                        "secrets": {
                            "type": "boolean",
                            "default": True,
                            "description": "Secrets in git history",
                        },
                        "misconfig": {
                            "type": "boolean",
                            "default": False,
                            "description": "IaC misconfigurations with Trivy (Dockerfile, Kubernetes, "
                            "Terraform, Helm, CloudFormation ...)",
                        },
                        "expand": {
                            "type": "boolean",
                            "default": True,
                            "description": "A plain folder holding git repos is scanned as those repos",
                        },
                        "show_secrets": {"type": "boolean", "default": False, "description": "Do not redact"},
                        "git_token": {
                            "type": "string",
                            "description": "Access token for private https repos",
                        },
                        "wait": {
                            "type": "number",
                            "default": 0,
                            "maximum": WAIT_MAX,
                            "description": "Seconds to wait for the result before returning 202",
                        },
                    },
                },
                "Scan": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "status": {"type": "string", "enum": ["queued", "running", "done", "error"]},
                        "started": {"type": "string"},
                        "finished": {"type": ["string", "null"]},
                        "targets": {"type": "array", "items": {"type": "string"}},
                        "current": {"type": "string"},
                        "error": {"type": "string"},
                        "log": {"type": "array", "items": {"type": "string"}},
                        "summary": summary_schema,
                        "repos": {"type": "array", "items": {"type": "object"}},
                        "links": {"type": "object", "additionalProperties": {"type": "string"}},
                    },
                },
            },
        },
        "paths": {
            "/api/v1/health": {
                "get": {"summary": "Scanner status, tool versions, folders that can be scanned"}
            },
            "/api/v1/scans": {
                "get": {
                    "summary": "List scans, newest first",
                    "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer"}}],
                },
                "post": {
                    "summary": "Start a scan",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/ScanRequest"}}
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Finished within 'wait'",
                            "content": {"application/json": {"schema": ref}},
                        },
                        "202": {"description": "Started", "content": {"application/json": {"schema": ref}}},
                        "400": {"description": "Bad request or path", **err},
                        "401": {"description": "Missing or wrong token", **err},
                    },
                },
            },
            "/api/v1/scans/{id}": {
                "get": {
                    "summary": "Status, summary and per-repo counts of one scan",
                    "parameters": [id_param],
                    "responses": {
                        "200": {"description": "The scan", "content": {"application/json": {"schema": ref}}},
                        "404": {"description": "No such scan", **err},
                    },
                },
                "delete": {
                    "summary": "Delete a finished scan and its report",
                    "parameters": [id_param],
                    "responses": {
                        "200": {"description": "Deleted"},
                        "404": {"description": "No such scan", **err},
                        "409": {"description": "Still running", **err},
                    },
                },
            },
            "/api/v1/scans/{id}/report": {
                "get": {
                    "summary": "The full report (every finding) as JSON",
                    "parameters": [id_param],
                    "responses": {
                        "200": {"description": "report.json"},
                        "404": {"description": "No such scan or report", **err},
                        "409": {"description": "Not finished yet", **err},
                    },
                },
            },
        },
    }
