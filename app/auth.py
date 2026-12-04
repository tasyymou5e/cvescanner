"""Sign-in for the web GUI.

Set SCANNER_PASSWORD (and optionally SCANNER_USER, default "admin") to require a login.
Without a password the GUI only runs when it is published on localhost (BIND_ADDR 127.0.0.1);
published on the network it refuses to serve until a password is set.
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
