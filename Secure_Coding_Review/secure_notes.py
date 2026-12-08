"""Secure Notes: a small Flask app that demonstrates secure coding.

Run:  python -m pip install flask
      python secure_notes.py      then open http://127.0.0.1:5000
For local use. A public deployment also needs HTTPS and a production server.
"""
import os
import secrets
import sqlite3
import time
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template_string,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)
app.config.update(
    # Without SECRET_KEY set, a random key is used and restarts log users out.
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    DATABASE=os.path.join(BASE, "notes.db"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=1800,
    MAX_CONTENT_LENGTH=16 * 1024,
)
DUMMY_HASH = generate_password_hash(secrets.token_hex(16))
failures = {}  # IP address -> times of recent failed logins (in memory)

PAGE = """<!doctype html><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Secure Notes</title>
<style>body{font-family:system-ui;max-width:36rem;margin:2rem auto;padding:0 1rem}
input,textarea,button{font:inherit;padding:.5rem;margin:.25rem 0}
textarea{width:100%;box-sizing:border-box}
li{white-space:pre-wrap;overflow-wrap:anywhere;margin:.5rem 0}</style>
<h1>Secure Notes</h1>
{% for m in get_flashed_messages() %}<p role="alert"><b>{{ m }}</b></p>{% endfor %}
{% if session.user_id %}
 <form method="post" action="{{ url_for('logout') }}">
  <input type="hidden" name="csrf" value="{{ csrf() }}"><button>Log out</button></form>
 <form method="post" action="{{ url_for('home') }}">
  <input type="hidden" name="csrf" value="{{ csrf() }}">
  <textarea name="body" maxlength="1000" required aria-label="New note"></textarea>
  <button>Add note</button></form>
 <ul>{% for n in notes %}<li>{{ n.body }}
  <form method="post" action="{{ url_for('delete', note_id=n.id) }}">
   <input type="hidden" name="csrf" value="{{ csrf() }}"><button>Delete</button></form>
 </li>{% else %}<li>No notes yet.</li>{% endfor %}</ul>
{% else %}
 <form method="post">
  <input type="hidden" name="csrf" value="{{ csrf() }}">
  <input name="username" placeholder="Username" required>
  <input name="password" type="password" placeholder="Password" required>
  <button>{{ title }}</button></form>
 <a href="{{ url_for('login') }}">Log in</a> | <a href="{{ url_for('register') }}">Register</a>
{% endif %}"""


def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.executescript("""
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS users(
                id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS notes(
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id),
                body TEXT NOT NULL);
        """)
    return g.db


@app.teardown_appcontext
def close_db(_error):
    connection = g.pop("db", None)
    if connection:
        connection.close()


def csrf():
    return session.setdefault("csrf", secrets.token_hex(32))


app.jinja_env.globals["csrf"] = csrf


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf", "").encode()
        expected = session.get("csrf", "").encode()
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400)


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def page(title="", notes=()):
    return render_template_string(PAGE, title=title, notes=notes)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        if not (3 <= len(username) <= 30 and username.isalnum()):
            flash("Username must be 3 to 30 letters or numbers.")
        elif not 10 <= len(password) <= 128:
            flash("Password must be 10 to 128 characters.")
        else:
            try:
                with db():
                    db().execute(
                        "INSERT INTO users(username, password) VALUES(?, ?)",
                        (username, generate_password_hash(password)))
                flash("Account created. Please log in.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username is not available.")
    return page("Register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip, now = request.remote_addr, time.monotonic()
        recent = [t for t in failures.get(ip, []) if now - t < 60]
        if len(recent) >= 5:
            flash("Too many attempts. Wait a minute.")
            return page("Log in"), 429
        username = request.form.get("username", "").strip().lower()[:30]
        password = request.form.get("password", "")[:128]
        row = db().execute("SELECT id, password FROM users WHERE username = ?",
                           (username,)).fetchone()
        valid = check_password_hash(row["password"] if row else DUMMY_HASH,
                                    password)
        if row and valid:
            failures.pop(ip, None)
            session.clear()
            session.permanent = True
            session["user_id"] = row["id"]
            return redirect(url_for("home"))
        failures[ip] = recent + [now]
        app.logger.warning("Failed login from %s", ip)
        flash("Wrong username or password.")
    return page("Log in")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/", methods=["GET", "POST"])
@login_required
def home():
    user_id = session["user_id"]
    if request.method == "POST":
        body = request.form.get("body", "").strip()
        if 1 <= len(body) <= 1000:
            with db():
                db().execute("INSERT INTO notes(user_id, body) VALUES(?, ?)",
                             (user_id, body))
        else:
            flash("A note must be 1 to 1000 characters.")
        return redirect(url_for("home"))
    notes = db().execute(
        "SELECT id, body FROM notes WHERE user_id = ? ORDER BY id DESC",
        (user_id,)).fetchall()
    return page(notes=notes)


@app.post("/delete/<int:note_id>")
@login_required
def delete(note_id):
    with db():
        result = db().execute("DELETE FROM notes WHERE id = ? AND user_id = ?",
                              (note_id, session["user_id"]))
    if result.rowcount == 0:
        abort(404)
    return redirect(url_for("home"))


@app.errorhandler(sqlite3.Error)
def database_error(error):
    app.logger.error("Database error: %s", error)
    return "Something went wrong. Please try again.", 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
