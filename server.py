"""Local Booking Sync Audit website. Python 3.10+, standard library only."""
import argparse
import csv
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import accounts
import mfa
import hmac

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ.get("BOOKING_AUDIT_DATA", ROOT / "data"))
PUBLIC_ORIGIN = os.environ.get("BOOKING_AUDIT_ORIGIN", "").rstrip("/")
PUBLIC_HOST = urlsplit(PUBLIC_ORIGIN).netloc if PUBLIC_ORIGIN else ""
DB = DATA / "requests.sqlite3"
REPORT = DATA / "latest-audit.json"
DEMO_REPORT = DATA / "latest-demo.json"
FILES = {"/": ("index.html", "text/html"), "/audit": ("audit.html", "text/html"),
         "/request": ("request.html", "text/html"), "/style.css": ("style.css", "text/css")}


def connect():
    return sqlite3.connect(DB)


def init():
    if PUBLIC_ORIGIN and (
        not re.fullmatch(r"https://[a-zA-Z0-9][a-zA-Z0-9.-]+", PUBLIC_ORIGIN)
        or not os.environ.get("BOOKING_AUDIT_DATA")
        or not os.environ.get("BOOKING_AUDIT_MFA_KEY")
    ):
        raise SystemExit("Hosted mode requires an HTTPS origin, a persistent data path and an MFA encryption key.")
    DATA.mkdir(parents=True, exist_ok=True)
    with connect() as db:
        accounts.init(db)
        mfa.init(db)
        db.executescript("""
            CREATE TABLE IF NOT EXISTS operators (email TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS rate_limits (
                key TEXT PRIMARY KEY, hits INTEGER NOT NULL, expires INTEGER NOT NULL);
        """)
        db.execute("""CREATE TABLE IF NOT EXISTS requests (
            id INTEGER PRIMARY KEY, received TEXT NOT NULL, name TEXT NOT NULL,
            email TEXT NOT NULL, issue TEXT NOT NULL)""")


def page(title, contents):
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><link rel="stylesheet" href="/style.css"><link rel="icon" type="image/png" href="/swami-brand.png">
<main><nav><a class="brand" href="/"><img src="/swami-brand.png" alt="" width="32" height="32">Swami Solutions</a><a href="/audit">Audit workspace</a></nav>
<section><h1>{title}</h1>{contents}</section></main></html>"""


def auth_destination(value):
    return value if value in {"/audit", "/account"} else "/account"


def public_demo():
    html = (ROOT / "audit.html").read_text(encoding="utf-8")
    prefix, rest = html.split('<section id="audit-workspace">', 1)
    _, results = rest.split('<section id="results"', 1)
    results, _ = results.split('let latestRun = 0;', 1)
    return (prefix + '<section><h2>Sample audit</h2><p id="notice" role="status"></p>'
            '<a href="/signup?next=/audit">Create an account to audit your own files</a></section>'
            '<section id="results"' + results +
            "render(indexCsv(parseCsv(bookingSample, 'Booking CSV'), 0, 1), "
            "indexCsv(parseCsv(crmSample, 'CRM CSV'), 0, 1), 'Sample data');</script>")


def auth_page(path, error="", destination="/account"):
    signup = path == "/signup"
    title = "Create account" if signup else "Sign in"
    autocomplete = "new-password" if signup else "current-password"
    alternative = (f'<a href="/signin?next={destination}">Sign in</a>' if signup else
                   f'<a href="/signup?next={destination}">Create account</a>')
    factor = ('' if signup else '<label>Authenticator or recovery code (if enabled)'
              '<input name="code" autocomplete="one-time-code" maxlength="16"></label>')
    message = f'<p role="alert">{escape(error)}</p>' if error else ""
    return page(title, f'<div class="auth-panel">{message}<form class="form-grid" method="post" action="{path}">'
                f'<input type="hidden" name="next" value="{destination}">'
                '<label>Email<input name="email" type="email" autocomplete="email" required></label>'
                f'<label>Password<input name="password" type="password" autocomplete="{autocomplete}" '
                f'minlength="12" maxlength="128" required></label>{factor}<button type="submit">{title}</button></form>'
                f'<p>{alternative}</p></div>')


RATE_LIMITS = {"/signin": 12, "/signup": 6, "/request": 10, "/operator/demo": 4, "/security": 8}
RATE_WINDOW = 600


def rate_allowed(key, limit):
    now = int(time.time())
    with connect() as db:
        db.execute("DELETE FROM rate_limits WHERE expires <= ?", (now,))
        db.execute("""
            INSERT INTO rate_limits (key, hits, expires) VALUES (?, 1, ?)
            ON CONFLICT (key) DO UPDATE SET hits = hits + 1
        """, (key, now + RATE_WINDOW))
        count = db.execute("SELECT hits FROM rate_limits WHERE key=?", (key,)).fetchone()[0]
        return count <= limit


class App(BaseHTTPRequestHandler):
    timeout = 15

    def operator_allowed(self):
        with connect() as db:
            email = accounts.current_user(db, self.headers.get("Cookie", ""))
            return bool(email and mfa.enabled(db, email) and db.execute(
                "SELECT 1 FROM operators WHERE email=?", (email,)).fetchone())


    def respond(self, text, kind="text/html", status=200, headers=None):
        body = text if isinstance(text, bytes) else text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", kind if isinstance(text, bytes) else kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        if PUBLIC_ORIGIN:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                         "style-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def allowed_host(self):
        host = self.headers.get("Host", "")
        if PUBLIC_ORIGIN:
            return host.lower() == PUBLIC_HOST.lower()
        return bool(re.fullmatch(r"(?:127\.0\.0\.1|localhost)(?::[0-9]{1,5})?", host))

    def expected_origin(self):
        return PUBLIC_ORIGIN or "http://" + self.headers.get("Host", "")

    def do_GET(self):
        route = urlsplit(self.path).path
        if route == "/health" and (self.allowed_host() or
                (PUBLIC_ORIGIN and self.headers.get("Host") == "healthcheck.railway.app")):
            with connect() as db:
                db.execute("SELECT 1 FROM users LIMIT 1")
            return self.respond("OK", "text/plain")
        if not self.allowed_host():
            return self.respond("Use the configured site address.", "text/plain", 403)
        query = parse_qs(urlsplit(self.path).query)
        if route in {"/signin", "/signup"}:
            destination = auth_destination(query.get("next", [""])[0])
            return self.respond(auth_page(route, destination=destination))
        if route == "/demo" or (route == "/audit" and query.get("sample") == ["1"]):
            return self.respond(public_demo())
        if route == "/audit":
            with connect() as db:
                email = accounts.current_user(db, self.headers.get("Cookie", ""))
            if not email:
                return self.respond("", status=303, headers={"Location": "/signup?next=/audit"})
        if route == "/security":
            with connect() as db:
                email = accounts.current_user(db, self.headers.get("Cookie", ""))
                if not email:
                    return self.respond("", status=303, headers={"Location": "/signin"})
                if mfa.enabled(db, email):
                    return self.respond(page("Account security", "<p>Two-factor authentication is enabled.</p>"))
                if query.get("setup") != ["1"]:
                    return self.respond(page("Account security",
                        '<a href="/security?setup=1">Set up an authenticator app</a>'))
                secret = mfa.prepare(db, email)
            return self.respond(page("Set up two-factor authentication",
                f'<p>Add this setup key to your authenticator using time-based codes: <code>{escape(secret)}</code></p>'
                '<form class="form-grid" method="post" action="/security">'
                '<label>Current password<input type="password" name="password" required maxlength="128"></label>'
                '<label>Authenticator code<input name="code" inputmode="numeric" pattern="[0-9]{6}" required></label>'
                '<button type="submit">Enable two-factor authentication</button></form>'))
        if route == "/account":
            with connect() as db:
                email = accounts.current_user(db, self.headers.get("Cookie", ""))
            if not email:
                return self.respond("", status=303, headers={"Location": "/signin"})
            return self.respond(page("Your audit workspace", f"<p>Signed in as {escape(email)}.</p>"
                                     '<p><a href="/audit">Run an audit</a> · <a href="/request">Request an audit</a> · <a href="/security">Account security</a></p>'
                                     '<form method="post" action="/logout"><button type="submit">Sign out</button></form>'))
        if route == "/swami-brand.png":
            return self.respond((ROOT / "swami-brand.png").read_bytes(), "image/png")
        if route in FILES:
            name, mime = FILES[route]
            return self.respond((ROOT / name).read_text(encoding="utf-8"), mime)
        if route == "/thanks":
            return self.respond(page("Request received", "<p>Your audit request was saved.</p>"))
        if route in {"/operator", "/operator/requests.csv"} and not self.operator_allowed():
            return self.respond(page("Operator access required",
                                     '<p>Sign in with an operator account and enable two-factor authentication.</p><a href="/security">Account security</a>'),
                                status=403)
        if route == "/operator":
            return self.operator()
        if route == "/operator/requests.csv":
            with connect() as db:
                rows = db.execute("SELECT id,received,name,email,issue FROM requests ORDER BY id DESC").fetchall()
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(("ID", "Received UTC", "Name", "Email", "Issue"))
            for row in rows:
                writer.writerow("'" + str(x) if str(x).lstrip().startswith(("=", "+", "-", "@")) else x for x in row)
            return self.respond(output.getvalue(), "text/csv", headers={
                "Content-Disposition": 'attachment; filename="audit-requests.csv"'})
        self.respond(page("Page not found", '<a href="/">Return home</a>'), status=404)

    def do_POST(self):
        origin = self.headers.get("Origin")
        if (not self.allowed_host() or self.headers.get("Sec-Fetch-Site") == "cross-site"
                or origin != self.expected_origin()):
            return self.respond("Request rejected.", "text/plain", 403)
        path = urlsplit(self.path).path
        if path == "/operator/demo" and not self.operator_allowed():
            return self.respond("Operator access required.", "text/plain", 403)
        limit = RATE_LIMITS.get(path)
        if limit and not rate_allowed(f"{self.client_address[0]}:{path}", limit):
            return self.respond(page("Too many requests", "<p>Try again later.</p>"), status=429,
                                headers={"Retry-After": str(RATE_WINDOW)})
        if path in {"/signin", "/signup"}:
            destination = "/account"
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 4096:
                    raise ValueError("Enter an email and password.")
                fields = parse_qs(self.rfile.read(length).decode("utf-8"), max_num_fields=5)
                destination = auth_destination(fields.get("next", [""])[0])
                with connect() as db:
                    cookie = accounts.authenticate(db, fields.get("email", [""])[0],
                                                   fields.get("password", [""])[0], path == "/signup",
                                                   fields.get("code", [""])[0])
            except ValueError as error:
                return self.respond(auth_page(path, str(error), destination), status=400)
            return self.respond("", status=303, headers={"Location": destination, "Set-Cookie": cookie + ("; Secure" if PUBLIC_ORIGIN else "")})
        if path == "/security":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 4096:
                    raise ValueError("Enter your current password and authenticator code.")
                fields = parse_qs(self.rfile.read(length).decode("utf-8"), max_num_fields=3)
                password = fields.get("password", [""])[0]
                with connect() as db:
                    digest = accounts.token_digest(self.headers.get("Cookie", ""))
                    email = accounts.current_user(db, self.headers.get("Cookie", ""))
                    if not email:
                        return self.respond("Sign in first.", "text/plain", 403)
                    salt, expected = db.execute("SELECT salt,password_hash FROM users WHERE email=?", (email,)).fetchone()
                    if not 12 <= len(password) <= 128 or not hmac.compare_digest(
                        accounts.password_hash(password, salt), expected
                    ):
                        raise ValueError("Enter your current password.")
                    codes = mfa.enable(db, email, fields.get("code", [""])[0])
                    db.execute("DELETE FROM sessions WHERE email=? AND digest<>?", (email, digest))
            except ValueError as error:
                return self.respond(page("Two-factor setup", f'<p>{escape(str(error))}</p>'
                                         '<a href="/security?setup=1">Try again</a>'), status=400)
            recovery = "".join(f"<li><code>{code}</code></li>" for code in codes)
            return self.respond(page("Save your recovery codes",
                '<p>Each code works once. Save them securely. They are shown only here.</p>'
                f'<ul>{recovery}</ul><a href="/account">Return to account</a>'))
        if path == "/logout":
            with connect() as db:
                db.execute("DELETE FROM sessions WHERE digest=?",
                           (accounts.token_digest(self.headers.get("Cookie", "")),))
            return self.respond("", status=303, headers={"Location": "/signin",
                                "Set-Cookie": f"{accounts.COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0" + ("; Secure" if PUBLIC_ORIGIN else "")})
        if path == "/operator/demo":
            run = subprocess.run([sys.executable, str(ROOT / "audit.py"), "--demo", "--output", str(DEMO_REPORT)],
                                 capture_output=True, text=True, timeout=15)
            if run.returncode:
                return self.respond(page("Audit failed", "<p>Could not generate the demo report.</p>"), status=500)
            return self.respond("", status=303, headers={"Location": "/operator"})
        if path != "/request":
            return self.respond("Route not found.", "text/plain", 404)
        if self.headers.get_content_type() != "application/x-www-form-urlencoded":
            return self.respond("Unsupported form format.", "text/plain", 415)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 16000:
                raise ValueError
            fields = parse_qs(self.rfile.read(length).decode("utf-8"), max_num_fields=8)
            name, email, issue = (fields[key][0].strip() for key in ("name", "email", "issue"))
            if not (0 < len(name) <= 100 and 0 < len(issue) <= 2000 and len(email) <= 254
                    and re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email)):
                raise ValueError
        except (ValueError, KeyError):
            return self.respond(page("Check your details", '<p>Enter a name, valid email and description.</p><a href="/request">Return to request form</a>'), status=400)
        with connect() as db:
            db.execute("INSERT INTO requests(received,name,email,issue) VALUES(?,?,?,?)",
                       (datetime.now(timezone.utc).isoformat(), name, email, issue))
        self.respond("", status=303, headers={"Location": "/thanks"})

    def operator(self):
        with connect() as db:
            rows = db.execute("SELECT id,received,name,email,issue FROM requests ORDER BY id DESC LIMIT 50").fetchall()
        items = "".join("<tr>" + "".join(f"<td>{escape(str(value))}</td>" for value in row) + "</tr>" for row in rows)
        inbox = '<p>No requests yet.</p>' if not rows else (
            '<div class="scroll"><table><thead><tr><th>ID</th><th>Received UTC</th><th>Name</th>'
            '<th>Email</th><th>Issue</th></tr></thead><tbody>' + items + '</tbody></table></div>')
        report = "<p>No backend report yet.</p>"
        reports = []
        for source, label in ((REPORT, "Live report"), (DEMO_REPORT, "Sample report")):
            if source.exists():
                reports.append(f"<h3>{label}</h3><pre>" + escape(source.read_text(encoding="utf-8")) + "</pre>")
        if reports:
            report = "".join(reports)
        self.respond(page("Audit operator",
                          '<h2>Latest backend report</h2><form method="post" action="/operator/demo">'
                          '<button type="submit">Run backend demo</button></form><div class="scroll">'
                          + report + '</div><h2>Audit requests</h2><a href="/operator/requests.csv">Download requests CSV</a>' + inbox))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", default=int(os.environ.get("PORT", "8765")), type=int)
    parser.add_argument("--grant-operator", metavar="EMAIL", help="Grant access to an existing account.")
    args = parser.parse_args()
    init()
    if args.grant_operator:
        email = args.grant_operator.strip().lower()
        with connect() as db:
            if not db.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
                parser.exit(1, "Create this local account before granting operator access.\n")
            db.execute("INSERT OR IGNORE INTO operators(email) VALUES(?)", (email,))
        print("Operator access granted. Sign in with that account to open /operator.")
        sys.exit(0)
    with ThreadingHTTPServer(("0.0.0.0" if PUBLIC_ORIGIN else "127.0.0.1", args.port), App) as server:
        print(f"Website: {PUBLIC_ORIGIN or f'http://127.0.0.1:{server.server_port}'} | Operator: /operator", flush=True)
        server.serve_forever()
