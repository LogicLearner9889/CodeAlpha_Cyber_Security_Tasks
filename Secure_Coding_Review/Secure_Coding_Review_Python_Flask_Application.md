# Secure Coding Review: Python Flask Application

Prepared by Kartik, 8 December 2026

## Scope and method

The target is a small Python Flask application written as a sample for this exercise. It has a login, a ping tool and a file download. The review below is by manual inspection. The static analysis tools listed later have not been run as part of this report.

Severity reflects likely impact and ease of abuse: Critical, High or Medium.

## Code under review (`app.py`)

This code is deliberately insecure. Run it only on your own computer for study, and never expose it to a network. Change the host to `127.0.0.1` if you run it.

```python
import hashlib, sqlite3, subprocess
from flask import Flask, request, session, send_file

app = Flask(__name__)
app.secret_key = "secret123"

@app.route("/login", methods=["POST"])
def login():
    user = request.form["username"]
    pw = hashlib.md5(request.form["password"].encode()).hexdigest()
    db = sqlite3.connect("users.db")
    query = f"SELECT * FROM users WHERE username='{user}' AND password='{pw}'"
    if db.execute(query).fetchone():
        session["user"] = user
        return f"<h1>Welcome {user}</h1>"
    return "Login failed", 401

@app.route("/ping")
def ping():
    host = request.args.get("host")
    return subprocess.check_output("ping -n 1 " + host, shell=True)

@app.route("/download")
def download():
    return send_file("files/" + request.args.get("name"))

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
```

## Findings

| ID | Vulnerability | Location | Severity |
| --- | --- | --- | --- |
| F1 | SQL injection | `login` | Critical |
| F2 | OS command injection | `ping` | Critical |
| F3 | Debug mode exposed on the network | `app.run` | Critical |
| F4 | Path traversal | `download` | High |
| F5 | Hardcoded, weak secret key | `app.secret_key` | High |
| F6 | Unsalted MD5 password hashing | `login` | High |
| F7 | Missing access control | `ping`, `download` | High |
| F8 | Cross-site scripting | `login` response | Medium |
| F9 | No CSRF protection or login rate limit | `login` | Medium |
| F10 | Missing input and error handling | all routes | Medium |

## Impact and remediation

**F1, SQL injection.** The username is pasted into the query, so input can change the query's logic and bypass login. Use parameterized queries.

**F2, command injection.** User input reaches a system shell, allowing extra commands to run on the server. Validate the input as an IP address, pass arguments as a list and avoid `shell=True`.

**F3, debug mode.** The interactive debugger can expose code and may allow code execution. Disable debug and use a production server such as Waitress.

**F4, path traversal.** A crafted file name can reach files outside the intended folder. Use `send_from_directory`.

**F5, secret key.** A guessable key lets an attacker forge session cookies. Load a long random value from the environment.

**F6, weak hashing.** MD5 is fast to crack. Use Werkzeug's salted password hashing, and reset existing passwords.

**F7, access control.** Anyone can use the ping and download features. Require a logged-in session. If files belong to individual users, also check ownership.

**F8, cross-site scripting.** The username is returned as raw HTML. Escape it or use auto-escaping templates.

**F9, CSRF and brute force.** Forged and repeated login requests are accepted. Check a CSRF token and limit attempts.

**F10, input and error handling.** Missing parameters or a failed ping cause unhandled errors. Validate input, set timeouts and return generic messages.

## Remediated code

```python
import ipaddress, os, secrets, sqlite3, subprocess
from contextlib import closing
from flask import Flask, abort, request, session, send_from_directory
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("INSECURE_LOCAL") != "1",
)
limiter = Limiter(get_remote_address, app=app)
DUMMY_HASH = generate_password_hash(secrets.token_hex(16))

def require_login():
    if "user" not in session:
        abort(401)

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    if request.method == "GET":
        token = session.setdefault("csrf", secrets.token_hex(32))
        return ("<form method='post'>"
                f"<input type='hidden' name='csrf' value='{token}'>"
                "<input name='username'><input name='password' type='password'>"
                "<button>Log in</button></form>")
    sent = request.form.get("csrf", "").encode()
    expected = session.get("csrf", "").encode()
    if not expected or not secrets.compare_digest(sent, expected):
        abort(400)
    user = request.form.get("username", "")
    password = request.form.get("password", "")
    if len(user) > 64 or len(password) > 128:
        abort(400)
    with closing(sqlite3.connect("users.db")) as db:
        row = db.execute(
            "SELECT password FROM users WHERE username = ?", (user,)
        ).fetchone()
    valid = check_password_hash(row[0] if row else DUMMY_HASH, password)
    if not (row and valid):
        return "Login failed", 401
    session.clear()
    session["user"] = user
    return f"<h1>Welcome {escape(user)}</h1>"

@app.route("/ping")
def ping():
    require_login()
    try:
        ip = ipaddress.ip_address(request.args.get("host", ""))
    except ValueError:
        abort(400)
    if not ip.is_global:
        abort(400)
    flag = "-n" if os.name == "nt" else "-c"
    try:
        out = subprocess.run(["ping", flag, "1", str(ip)], capture_output=True,
                             text=True, timeout=5, check=True).stdout
    except (subprocess.SubprocessError, OSError):
        return "Ping failed", 502
    return out, {"Content-Type": "text/plain"}

@app.route("/download")
def download():
    require_login()
    name = request.args.get("name", "")
    if not name:
        abort(400)
    return send_from_directory("files", name, as_attachment=True)

if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=False)
```

Passwords in the `users` table must be created with `generate_password_hash`. The rate limiter's default in-memory storage suits local testing only.

## Verification steps

Install the tools and run them against the original and fixed files:

```
python -m pip install flask flask-limiter bandit pip-audit
python -m bandit app.py
python -m pip_audit
```

Bandit is expected to flag items such as the hardcoded secret, MD5, SQL string building, `shell=True` and debug mode. It will not find every logic flaw, such as missing access control. Record the actual output here, then test each fix: invalid input should be rejected and protected routes should return 401 without a login.

## Secure coding practices

- Treat all input as untrusted and validate it on the server.
- Keep data separate from SQL and shell commands.
- Keep secrets out of source code and version control.
- Require authentication and authorization by default.
- Serve over HTTPS and keep dependencies updated.
- Log security events without recording passwords or tokens.
- Combine code review, automated scanning and testing.

## Conclusion

The original application should not be deployed. Fix the Critical findings first, then High and Medium, and rerun the checks. The remediated code has not yet been executed or tested.
