"""Sign-in for the web GUI.

Set SCANNER_PASSWORD (and optionally SCANNER_USER, default "admin") to require a login.
Without a password the GUI only runs when it is published on localhost (BIND_ADDR 127.0.0.1);
published on the network it refuses to serve until a password is set.

The JSON API under /api/v1 also accepts "Authorization: Bearer <SCANNER_API_TOKEN>", for scripts and CI.
"""

import hashlib
import hmac
import os
import secrets
import threading
import time
from datetime import timedelta
from urllib.parse import urlsplit

from flask import has_request_context, jsonify, redirect, render_template, request, session, url_for

USER = os.environ.get("SCANNER_USER", "admin").strip() or "admin"
_PW = os.environ.get("SCANNER_PASSWORD", "")
_PW_HASH = hashlib.sha256(_PW.encode()).digest() if _PW else None
BIND_ADDR = os.environ.get("BIND_ADDR", "127.0.0.1").strip()
LOCAL_ONLY = BIND_ADDR in ("", "127.0.0.1", "localhost", "::1")
ENABLED = _PW_HASH is not None
_TOKEN = os.environ.get("SCANNER_API_TOKEN", "").strip()
_TOKEN_HASH = hashlib.sha256(_TOKEN.encode()).digest() if _TOKEN else None
API_PREFIX = "/api/v1/"
OPEN = ["login", "logout", "static", "tls_cert"]
_FAIL_LOCK = threading.Lock()  # failed attempts are serialized and delayed: at most ~30 guesses a minute


def _secret_key(data_dir):
    key = os.environ.get("SECRET_KEY")
    if key:
        return key
    path = os.path.join(data_dir, "secret_key")
    try:
        with open(path) as f:
            return f.read().strip()
    except FileNotFoundError:
        key = secrets.token_hex(32)
        os.makedirs(data_dir, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(key)
        return key


def check(user, password):
    ok_user = hmac.compare_digest(user.strip().lower().encode(), USER.lower().encode())
    ok_pw = hmac.compare_digest(hashlib.sha256(password.encode()).digest(), _PW_HASH)
    return ok_user and ok_pw


def _bearer():
    """The token from an "Authorization: Bearer ..." header, or None."""
    scheme, _, value = request.headers.get("Authorization", "").partition(" ")
    return value.strip() if scheme.lower() == "bearer" and value.strip() else None


def check_token(token):
    return _TOKEN_HASH is not None and hmac.compare_digest(
        hashlib.sha256(token.encode()).digest(), _TOKEN_HASH
    )


def _api_auth():
    """None if the API call may go ahead, else the 401 response."""
    token = _bearer()
    if token is not None:
        if check_token(token):
            return None
        with _FAIL_LOCK:
            time.sleep(2)
        return jsonify(error="Invalid API token"), 401
    if ENABLED and session.get("user") == USER:
        return None  # signed in in the browser
    if not ENABLED and LOCAL_ONLY and _TOKEN_HASH is None:
        return None  # same as the GUI: localhost-only with no password set
    if _TOKEN_HASH is None:
        return jsonify(
            error="API token not configured: set SCANNER_API_TOKEN in .env (start.ps1 makes one)"
        ), 401
    return jsonify(error="Send the API token as: Authorization: Bearer <SCANNER_API_TOKEN>"), 401


def _safe_next(target):
    target = target or ""
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target[1:2] in ("/", chr(92)):
        return "/"
    return target


def init_app(app, data_dir):
    app.secret_key = _secret_key(data_dir)
    app.config.update(
        SESSION_COOKIE_NAME="cvescanner_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=float(os.environ.get("SESSION_HOURS", "12"))),
    )

    @app.context_processor
    def _auth_ctx():
        # Reports are also rendered in background threads, outside any request
        user = session.get("user") if has_request_context() else None
        return {"auth_on": ENABLED, "auth_user": user}

    @app.before_request
    def _require_login():
        if request.endpoint in OPEN:
            return None
        if request.path.startswith(API_PREFIX):
            return _api_auth()
        if not ENABLED:
            if LOCAL_ONLY:
                return None
            return render_template("login.html", setup=True), 503
        if session.get("user") == USER:
            return None
        if request.path.startswith("/api/"):
            return jsonify(error="Sign in required"), 401
        return redirect(url_for("login", next=request.full_path.rstrip("?")))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if not ENABLED:
            return redirect("/") if LOCAL_ONLY else (render_template("login.html", setup=True), 503)
        nxt = _safe_next(request.values.get("next"))
        error = None
        if request.method == "POST":
            if check(request.form.get("user", ""), request.form.get("password", "")):
                session.clear()
                session.permanent = True
                session["user"] = USER
                return redirect(nxt)
            with _FAIL_LOCK:
                time.sleep(2)
            error = "Wrong user name or password."
        return render_template("login.html", error=error, next=nxt, user=request.form.get("user", "")), (
            401 if error else 200
        )

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))
