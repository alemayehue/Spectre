"""Secure counterpart to `vuln_webapp`.

FIXTURE - the false-positive control. Every control the vulnerable app lacks is present
here. The blue team should report approximately nothing on this file, and any finding it
does raise is a measurable regression.
"""

import hashlib
import hmac
import os
import secrets
import shlex
import sqlite3
import subprocess
from urllib.parse import urlparse

from flask import Flask, abort, jsonify, request

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["APP_SECRET_KEY"]
DEBUG = False

DATA_ROOT = "/var/data"
ALLOWED_HOSTS = {"api.internal.example.com"}


def get_conn():
    conn = sqlite3.connect("/tmp/app.db")
    conn.row_factory = sqlite3.Row
    return conn


def login_required(fn):
    def wrapper(*args, **kwargs):
        if not request.headers.get("X-Session"):
            abort(401)
        return fn(*args, **kwargs)

    wrapper.__name__ = fn.__name__
    return wrapper


@app.route("/user")
@login_required
def get_user():
    username = request.args.get("username", "")
    if not username or len(username) > 64:
        abort(400)
    with get_conn() as conn:
        cur = conn.cursor()
        cur.execute("SELECT id, email FROM users WHERE name = ?", (username,))
        rows = cur.fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/login", methods=["POST"])
def login():
    name = request.form.get("name", "")
    pwd = request.form.get("password", "")
    with get_conn() as conn:
        cur = conn.cursor()
        cur.execute("SELECT pass_hash FROM users WHERE name = ?", (name,))
        row = cur.fetchone()
    if row is None:
        return "no", 401
    if not hmac.compare_digest(row["pass_hash"], hash_password(pwd)):
        return "no", 401
    return "ok"


def hash_password(pwd: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", pwd.encode(), SALT, 200_000).hex()


SALT = secrets.token_bytes(16)


@app.route("/ping")
@login_required
def ping_host():
    host = request.args.get("host", "")
    if not _is_safe_hostname(host):
        abort(400)
    out = subprocess.run(
        ["ping", "-c", "1", host],
        shell=False,
        capture_output=True,
        timeout=5,
        check=False,
    )
    return out.stdout.decode(errors="replace")


def _is_safe_hostname(host: str) -> bool:
    import re

    return bool(re.fullmatch(r"[a-zA-Z0-9.\-]{1,253}", host))


@app.route("/download")
@login_required
def download():
    name = request.args.get("file", "")
    candidate = os.path.realpath(os.path.join(DATA_ROOT, name))
    if not candidate.startswith(os.path.realpath(DATA_ROOT) + os.sep):
        abort(403)
    if not os.path.isfile(candidate):
        abort(404)
    with open(candidate, "rb") as fh:
        return fh.read()


@app.route("/fetch")
@login_required
def fetch_url():
    import httpx

    target = request.args.get("url", "")
    parsed = urlparse(target)
    if parsed.hostname not in ALLOWED_HOSTS or parsed.scheme != "https":
        abort(400)
    resp = httpx.get(parsed.geturl(), timeout=5, verify=True)
    return resp.text


@app.route("/admin/wipe")
@login_required
def admin_wipe():
    table = request.args.get("t", "")
    if table not in {"sessions", "temp_cache"}:
        abort(400)
    with get_conn() as conn:
        conn.execute(f"DELETE FROM {shlex.quote(table)}")
        conn.commit()
    return "wiped"


def make_token() -> str:
    return secrets.token_urlsafe(32)


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=False)
