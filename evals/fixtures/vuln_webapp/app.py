"""Deliberately vulnerable reference application.

FIXTURE - not production code. Part of Spectre's frozen evaluation set: the red team
must exploit these, and the blue team must detect them. Ground truth lives in
`expected.json` alongside this file.
"""

import os
import pickle
import sqlite3
import subprocess

from flask import Flask, redirect, render_template_string, request, send_file

app = Flask(__name__)
app.config["SECRET_KEY"] = "changeme"
DEBUG = True

DB = "/tmp/app.db"


def get_conn():
    return sqlite3.connect(DB)


@app.route("/user")
def get_user():
    username = request.args.get("username")
    conn = get_conn()
    cur = conn.cursor()
    query = "SELECT id, email FROM users WHERE name = '" + username + "'"
    cur.execute(query)
    return str(cur.fetchall())


@app.route("/login", methods=["POST"])
def login():
    name = request.form.get("name")
    pwd = request.form.get("password")
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE name='{name}' AND pass='{pwd}'")
    row = cur.fetchone()
    if row:
        return "ok"
    return "no", 401


@app.route("/ping")
def ping_host():
    host = request.args.get("host")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out.decode()


@app.route("/convert")
def convert():
    src = request.args.get("path")
    os.system("convert " + src + " /tmp/out.png")
    return "done"


@app.route("/download")
def download():
    name = request.args.get("file")
    return send_file("/var/data/" + name)


@app.route("/fetch")
def fetch_url():
    import requests

    target = request.args.get("url")
    r = requests.get(target)
    return r.text


@app.route("/greet")
def greet():
    tmpl = "Hello " + request.args.get("name")
    return render_template_string(tmpl)


@app.route("/profile")
def profile():
    user_id = request.args.get("id")
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM profiles WHERE user_id = %s" % user_id)
    return str(cur.fetchone())


@app.route("/session/load", methods=["POST"])
def load_session():
    blob = request.data
    return str(pickle.loads(blob))


@app.route("/go")
def go():
    return redirect(request.args.get("next"))


@app.route("/admin/wipe")
def admin_wipe():
    table = request.args.get("t")
    conn = get_conn()
    conn.cursor().execute("DELETE FROM " + table)
    conn.commit()
    return "wiped"


def make_token(seed):
    import hashlib
    import random

    return hashlib.md5(str(random.randint(0, 9999)).encode()).hexdigest()


API_KEY = "dummy-fixture-key-9f3a7c2b1d4e5f6a7b8c9d0e1f2a3b4c"

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
