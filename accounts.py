"""Local email/password accounts with server-side sessions."""
import hashlib
import hmac
import re
import secrets
import sqlite3
import time

import mfa
from http.cookies import SimpleCookie

COOKIE = "booking_session"
SESSION_AGE = 8 * 60 * 60


def init(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            email TEXT PRIMARY KEY, salt TEXT NOT NULL, password_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions (
            digest TEXT PRIMARY KEY, email TEXT NOT NULL, expires INTEGER NOT NULL);
    """)


def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1).hex()


def authenticate(db, email, password, signup, code=""):
    email = email.strip().lower()
    if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise ValueError("Enter a valid email address.")
    if not 12 <= len(password) <= 128:
        raise ValueError("Use a password between 12 and 128 characters.")
    if signup:
        salt = secrets.token_hex(16)
        try:
            db.execute("INSERT INTO users VALUES (?, ?, ?)", (email, salt, password_hash(password, salt)))
        except sqlite3.IntegrityError as exc:
            raise ValueError("An account with that email already exists.") from exc
    else:
        stored = db.execute("SELECT salt,password_hash FROM users WHERE email=?", (email,)).fetchone()
        salt, digest = stored if stored else ("0"*32, "0"*128)
        if not hmac.compare_digest(password_hash(password, salt), digest) or not stored:
            raise ValueError("Email or password was not accepted.")
    if not signup and mfa.enabled(db, email) and not mfa.verify(db, email, code):
        raise ValueError("Enter a fresh authenticator code or unused recovery code.")
    token = secrets.token_urlsafe(32)
    db.execute("DELETE FROM sessions WHERE expires <= ?", (int(time.time()),))
    db.execute("INSERT INTO sessions VALUES (?, ?, ?)", (hashlib.sha256(token.encode()).hexdigest(),
               email, int(time.time()) + SESSION_AGE))
    return f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_AGE}"


def token_digest(cookie_header):
    cookie = SimpleCookie(cookie_header)
    item = cookie.get(COOKIE)
    return hashlib.sha256(item.value.encode()).hexdigest() if item else ""


def current_user(db, cookie_header):
    row = db.execute("SELECT email FROM sessions WHERE digest=? AND expires>?",
                     (token_digest(cookie_header), int(time.time()))).fetchone()
    return row[0] if row else None
