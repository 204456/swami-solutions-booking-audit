"""Authenticator app verification and one-time recovery codes."""
import base64
import hashlib
import hmac
import os
import re
import secrets
import time


def init(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS factors (
            email TEXT PRIMARY KEY, secret TEXT NOT NULL, last_step INTEGER);
        CREATE TABLE IF NOT EXISTS recovery_codes (
            email TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(email,digest));
    """)
    key = os.environ.get("BOOKING_AUDIT_MFA_KEY")
    if key:
        from cryptography.fernet import Fernet
        Fernet(key.encode())
        for email, secret in db.execute("SELECT email,secret FROM factors").fetchall():
            if secret.startswith("enc:"):
                unpack(secret)
            else:
                db.execute("UPDATE factors SET secret=? WHERE email=?", (pack(secret), email))


def pack(secret):
    key = os.environ.get("BOOKING_AUDIT_MFA_KEY")
    if not key:
        return secret
    from cryptography.fernet import Fernet
    return "enc:" + Fernet(key.encode()).encrypt(secret.encode()).decode()


def unpack(secret):
    if not secret.startswith("enc:"):
        return secret
    from cryptography.fernet import Fernet
    return Fernet(os.environ["BOOKING_AUDIT_MFA_KEY"].encode()).decrypt(secret[4:].encode()).decode()


def enabled(db, email):
    return bool(db.execute("SELECT 1 FROM factors WHERE email=? AND last_step IS NOT NULL", (email,)).fetchone())


def prepare(db, email):
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    db.execute("INSERT OR IGNORE INTO factors VALUES (?, ?, NULL)", (email, pack(secret)))
    row = db.execute("SELECT secret,last_step FROM factors WHERE email=?", (email,)).fetchone()
    return unpack(row[0]) if row[1] is None else ""


def step(secret, code, previous=-1):
    if not re.fullmatch(r"[0-9]{6}", code):
        return None
    now = int(time.time()) // 30
    for window in (now, now-1, now+1):
        if window <= previous:
            continue
        digest = hmac.digest(base64.b32decode(unpack(secret)), window.to_bytes(8, "big"), "sha1")
        offset = digest[-1] & 15
        value = int.from_bytes(digest[offset:offset+4], "big") & 0x7fffffff
        if hmac.compare_digest(f"{value%1000000:06d}", code):
            return window
    return None


def enable(db, email, code):
    row = db.execute("SELECT secret FROM factors WHERE email=? AND last_step IS NULL", (email,)).fetchone()
    window = step(row[0], code) if row else None
    if window is None or not db.execute(
        "UPDATE factors SET last_step=? WHERE email=? AND last_step IS NULL", (window, email)
    ).rowcount:
        raise ValueError("Enter a valid code from your authenticator app.")
    codes = [secrets.token_hex(8) for _ in range(8)]
    db.executemany("INSERT INTO recovery_codes VALUES (?,?)", [(email, digest(code)) for code in codes])
    return codes


def digest(code):
    return hashlib.sha256(code.encode()).hexdigest()


def verify(db, email, code):
    code = code.strip().lower()
    if re.fullmatch(r"[0-9a-f]{16}", code):
        return bool(db.execute("DELETE FROM recovery_codes WHERE email=? AND digest=?",
                               (email, digest(code))).rowcount)
    secret, last = db.execute("SELECT secret,last_step FROM factors WHERE email=?", (email,)).fetchone()
    window = step(secret, code, last)
    return window is not None and bool(db.execute(
        "UPDATE factors SET last_step=? WHERE email=? AND last_step<?", (window, email, window)
    ).rowcount)
