"""Phishing Awareness Training app.

Run:  python -m pip install flask
      python phishing_app.py      then open http://127.0.0.1:5001
"""
import os
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime

from flask import (Flask, abort, redirect, render_template_string, request,
                   session, url_for)

app = Flask(__name__)
app.config.update(SECRET_KEY=secrets.token_hex(32),
                  SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_NAME="training_session",
                  MAX_CONTENT_LENGTH=16 * 1024)
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "training.db")
PASS_PERCENT = 70

LESSONS = {
    "basics": ("What is phishing?", [
        "An attacker pretends to be someone you trust to get money, passwords or data, or to install malware.",
        "It comes by email, SMS (smishing), phone (vishing) and QR code.",
        "Spear phishing targets a particular person using details about them."]),
    "emails": ("Recognizing phishing emails", [
        "Check the full sender address, not just the display name.",
        "Be wary of urgency, threats, prizes and unexpected attachments.",
        "Preview links before opening them.",
        "Good spelling does not prove a message is safe."]),
    "websites": ("Recognizing fake websites", [
        "In https://example.com.login-check.test/ the real domain is login-check.test.",
        "Watch for look-alike spellings such as examp1e.",
        "A padlock means the connection is encrypted, not that the site is honest.",
        "You do not need a UPI PIN to receive money."]),
    "tactics": ("Social engineering tactics", [
        "Authority: posing as a boss, police officer or bank.",
        "Urgency and fear: act now or lose your account.",
        "Greed and curiosity: prizes, or a file labelled Salaries.",
        "Pretexting: a believable story built from public information."]),
    "examples": ("Real-world examples", [
        "Google and Facebook, 2013 to 2015: fake supplier invoices took over US$100 million.",
        "RSA, 2011: a spreadsheet emailed to staff let attackers into the network.",
        "Twitter, 2020: phone calls to staff led to takeover of high-profile accounts."]),
    "protect": ("Best practices", [
        "Pause, then verify through a contact you already know.",
        "Use unique passwords and multi-factor authentication. Never share an OTP.",
        "Update your devices and browser.",
        "If you clicked: change the password, tell IT and call your bank if money is at risk.",
        "In India, call 1930 for financial cyber fraud or use cybercrime.gov.in."]),
}

# key: (title, [(question, options, correct index, explanation)])
TESTS = {
    "inbox": ("Phishing or safe?", [
        ("From it@examp1e.com: 'Password expires in 1 hour. Sign in here.'",
         ["Phishing", "Likely safe"], 0, "Look-alike domain plus urgency."),
        ("A colleague mentions in person that she will send notes, then they arrive from her usual address with the expected file.",
         ["Phishing", "Likely safe"], 1, "Expected, consistent and from a known address."),
        ("SMS: 'Your parcel is held. Pay a fee at parcel-fee.test'",
         ["Phishing", "Likely safe"], 0, "Unexpected payment link."),
        ("Your manager's name, a personal address: 'Buy gift cards now, keep it secret.'",
         ["Phishing", "Likely safe"], 0, "Authority, urgency, secrecy and gift cards."),
    ]),
    "quiz": ("Final quiz", [
        ("Which link belongs to example.com?",
         ["https://example.com.verify.test/", "https://login.example.com/", "https://example-login.test/"],
         1, "login is a subdomain of example.com."),
        ("What does a padlock show?",
         ["The owner is honest", "The connection is encrypted", "The site is approved"],
         1, "Fake sites can use encryption too."),
        ("A caller from your bank asks for an OTP. What now?",
         ["Share it", "Hang up and call the official number", "Send it by SMS"],
         1, "Never share an OTP."),
        ("An unexpected invoice asks you to use new bank details.",
         ["Pay it", "Reply to the email", "Verify using a known contact"],
         2, "Replying may reach the attacker."),
        ("You typed your password into a fake page. What first?",
         ["Change it from a trusted device and report", "Wait", "Only delete the email"],
         0, "Quick action limits damage."),
    ]),
}

PAGE = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Phishing Awareness Training</title>
<style>body{font:17px/1.6 system-ui;max-width:44rem;margin:auto;padding:1rem;background:#f1f5f7;color:#142b3b}
nav a{margin-right:1rem}.box,fieldset{background:#fff;border:1px solid #c5d3dc;border-radius:8px;padding:1rem;margin:1rem 0}
label{display:block;overflow-wrap:anywhere}button,input{font:inherit;padding:.4rem}</style>
{% if session.name %}<nav><a href="/">Home</a><a href="/results">My results</a><a href="/reset">Change learner</a></nav>{% endif %}
<h1>{{ title }}</h1>
{% if view == 'start' %}
 <form method="post"><input type="hidden" name="csrf" value="{{ token }}">
 <label>Your name <input name="name" maxlength="40" required></label><button>Start training</button></form>
{% elif view == 'home' %}
 <p>Welcome, {{ session.name }}. Read the lessons, then take both tests.</p>
 {% for key, item in lessons.items() %}<div class="box"><a href="/lesson/{{ key }}">{{ item[0] }}</a></div>{% endfor %}
 {% for key, item in tests.items() %}<div class="box"><a href="/test/{{ key }}">{{ item[0] }}</a></div>{% endfor %}
{% elif view == 'lesson' %}
 <ul>{% for line in data %}<li>{{ line }}</li>{% endfor %}</ul><a href="/">Back to lessons</a>
{% elif view == 'test' %}
 <form method="post"><input type="hidden" name="csrf" value="{{ token }}">
 {% for q in data %}{% set n = loop.index0 %}<fieldset><legend>Question {{ loop.index }}</legend><p>{{ q[0] }}</p>
  {% for option in q[1] %}<label><input type="radio" name="q{{ n }}" value="{{ loop.index0 }}" required> {{ option }}</label>{% endfor %}
 </fieldset>{% endfor %}<button>Submit answers</button></form>
{% elif view == 'feedback' %}
 <p><b>{{ data.score }} of {{ data.total }}. {{ 'Passed' if data.passed else 'Not passed yet' }}.</b></p>
 {% for q, ok in data.rows %}<div class="box"><p>{{ q[0] }}</p>
  <b>{{ 'Correct' if ok else 'Incorrect' }}.</b> Answer: {{ q[1][q[2]] }}. {{ q[3] }}</div>{% endfor %}
{% elif view == 'results' %}
 {% for r in data %}<div class="box">{{ r[0] }}: {{ r[1] }}/{{ r[2] }} on {{ r[3] }}</div>
 {% else %}<p>No attempts yet. Take a test from Home.</p>{% endfor %}
{% endif %}</html>"""


def database(sql, values=()):
    with closing(sqlite3.connect(DB)) as con, con:
        con.execute("""CREATE TABLE IF NOT EXISTS attempts(
            learner TEXT, name TEXT, test TEXT, score INTEGER,
            total INTEGER, taken TEXT)""")
        return con.execute(sql, values).fetchall()


def page(view, title, data=None):
    token = session.setdefault("csrf", secrets.token_hex(16))
    return render_template_string(PAGE, view=view, title=title, data=data,
                                  token=token, lessons=LESSONS, tests=TESTS)


@app.before_request
def protect():
    if request.method == "POST":
        sent = request.form.get("csrf", "").encode()
        expected = session.get("csrf", "").encode()
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400, "Form expired. Reload the page and try again.")
    if request.endpoint not in ("home", None) and "name" not in session:
        return redirect(url_for("home"))


@app.route("/", methods=["GET", "POST"])
def home():
    if request.method == "POST":
        name = request.form.get("name", "").strip()[:40]
        if name:
            session["name"] = name
            session["learner"] = secrets.token_hex(16)
        return redirect(url_for("home"))
    view = "home" if "name" in session else "start"
    return page(view, "Phishing Awareness Training")


@app.route("/lesson/<key>")
def lesson(key):
    if key not in LESSONS:
        abort(404)
    return page("lesson", *LESSONS[key])


@app.route("/test/<key>", methods=["GET", "POST"])
def test(key):
    if key not in TESTS:
        abort(404)
    title, questions = TESTS[key]
    if request.method == "GET":
        return page("test", title, questions)

    rows = []
    for n, q in enumerate(questions):
        answer = request.form.get(f"q{n}")
        if answer not in [str(i) for i in range(len(q[1]))]:
            abort(400, "Please answer every question.")
        rows.append((q, int(answer) == q[2]))
    score = sum(ok for _, ok in rows)
    database("INSERT INTO attempts VALUES(?,?,?,?,?,?)",
             (session["learner"], session["name"], title, score,
              len(questions), datetime.now().strftime("%d %b %Y %H:%M")))
    return page("feedback", title, {
        "score": score, "total": len(questions), "rows": rows,
        "passed": score * 100 >= PASS_PERCENT * len(questions)})


@app.route("/results")
def results():
    rows = database("SELECT test, score, total, taken FROM attempts "
                    "WHERE learner = ? ORDER BY rowid DESC", (session["learner"],))
    return page("results", "My results", rows)


@app.route("/reset")
def reset():
    session.clear()
    return redirect(url_for("home"))


@app.errorhandler(sqlite3.Error)
def database_error(error):
    app.logger.error("Database error: %s", error)
    return "Could not access saved results. Check folder permissions.", 500


if __name__ == "__main__":
    try:
        app.run(host="127.0.0.1", port=5001, debug=False)
    except OSError as exc:
        print(f"Could not start the server: {exc}")
