#!/usr/bin/env python3
"""Kulukuittiarkisto — yrityksen kulukuittien pikaskannaus ja arkistointi"""

import functools
import html
import io
import json
import re
import secrets
import sqlite3
import threading
import time
import uuid
import zipfile
from datetime import date, datetime, timedelta
from pathlib import Path

import os

import pyotp
import qrcode
import qrcode.image.svg as qsvg
from flask import (Flask, abort, redirect, request,
                   Response, send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

_base         = Path(os.environ.get("DATA_DIR", "/data/kulukuitit"))
DATA_DIR      = _base / "files"
DB_PATH       = _base / "receipts.db"
SETTINGS_PATH = _base / "settings.json"
PORT          = int(os.environ.get("PORT", "8081"))
MAX_MB        = int(os.environ.get("MAX_MB", "50"))
SESSION_DAYS  = 30

ALLOWED_EXT = {".jpg", ".jpeg", ".png", ".webp", ".heic", ".heif", ".pdf"}

KUUKAUDET = ["", "Tammikuu", "Helmikuu", "Maaliskuu", "Huhtikuu", "Toukokuu",
             "Kesäkuu", "Heinäkuu", "Elokuu", "Syyskuu", "Lokakuu",
             "Marraskuu", "Joulukuu"]

ROLE_LABELS = {
    "superadmin": ("Superadmin", "#f88"),
    "admin":      ("Admin",      "#fa6"),
    "user":       ("Käyttäjä",   "#6af"),
    "viewer":     ("Katsoja",    "#a6f"),
}

ALL_ROLES        = ("superadmin", "admin", "user", "viewer")
CAN_UPLOAD       = ("superadmin", "admin", "user")
CAN_MANAGE       = ("superadmin", "admin")     # record, delete, unrecord
CAN_ARCHIVE      = ("superadmin", "admin", "viewer")
CAN_ZIP          = ("superadmin", "admin", "viewer")
CAN_ADMIN_PANEL  = ("superadmin",)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"]         = MAX_MB * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"]    = True
app.config["SESSION_COOKIE_SAMESITE"]   = "Lax"
app.config["SESSION_COOKIE_SECURE"]     = os.environ.get("SECURE_COOKIES", "false").lower() == "true"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=SESSION_DAYS)


# ── Rate limiting ─────────────────────────────────────────────────────

_rl_lock  = threading.Lock()
_rl_state = {}
RL_MAX    = 5
RL_WINDOW = 300
RL_BLOCK  = 900


def _rl_check(ip):
    now = time.time()
    with _rl_lock:
        e = _rl_state.get(ip, {})
        bu = e.get("blocked_until", 0)
        if bu > now:
            return True, int(bu - now)
        return False, 0


def _rl_fail(ip):
    now = time.time()
    with _rl_lock:
        e = _rl_state.get(ip, {"count": 0, "blocked_until": 0, "window_start": now})
        if e["blocked_until"] > now:
            return True, int(e["blocked_until"] - now)
        if now - e["window_start"] > RL_WINDOW:
            e = {"count": 0, "blocked_until": 0, "window_start": now}
        e["count"] += 1
        if e["count"] >= RL_MAX:
            e.update({"blocked_until": now + RL_BLOCK, "count": 0, "window_start": now})
            _rl_state[ip] = e
            return True, RL_BLOCK
        _rl_state[ip] = e
        return False, 0


def _rl_clear(ip):
    with _rl_lock:
        _rl_state.pop(ip, None)


def client_ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0].strip()


# ── Tietokanta ────────────────────────────────────────────────────────

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id            TEXT PRIMARY KEY,
                username      TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                totp_secret   TEXT,
                totp_pending  TEXT,
                role          TEXT NOT NULL DEFAULT 'user',
                created       TEXT NOT NULL
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS receipts (
                id          TEXT PRIMARY KEY,
                uploaded    TEXT NOT NULL,
                date        TEXT,
                memo        TEXT,
                filename    TEXT NOT NULL,
                ext         TEXT NOT NULL,
                state       TEXT NOT NULL DEFAULT 'new',
                uploaded_by TEXT
            )
        """)


def user_by_username(username):
    with db() as con:
        return con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


def user_by_id(uid):
    with db() as con:
        return con.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def all_users():
    with db() as con:
        return con.execute(
            "SELECT * FROM users ORDER BY CASE role "
            "WHEN 'superadmin' THEN 0 WHEN 'admin' THEN 1 "
            "WHEN 'user' THEN 2 ELSE 3 END, username"
        ).fetchall()


def superadmin_count():
    with db() as con:
        return con.execute(
            "SELECT COUNT(*) FROM users WHERE role='superadmin'"
        ).fetchone()[0]


# ── Asetukset ─────────────────────────────────────────────────────────

def load_settings():
    if SETTINGS_PATH.exists():
        with open(SETTINGS_PATH) as f:
            return json.load(f)
    return {}


def save_settings(data):
    SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(SETTINGS_PATH, "w") as f:
        json.dump(data, f)


def init_app():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    s = load_settings()
    if "secret_key" not in s:
        s["secret_key"] = secrets.token_hex(32)
        save_settings(s)
    app.secret_key = s["secret_key"]


def is_setup_done():
    """Onko yhtään superadminia TOTP:n kanssa?"""
    with db() as con:
        row = con.execute(
            "SELECT id FROM users WHERE role='superadmin' AND totp_secret IS NOT NULL LIMIT 1"
        ).fetchone()
    return row is not None


# ── Auth-apufunktiot ──────────────────────────────────────────────────

def cur_role():
    return session.get("role", "")


def cur_uid():
    return session.get("user_id", "")


def require_roles(*roles):
    def decorator(f):
        @functools.wraps(f)
        def wrapper(*args, **kwargs):
            if not is_setup_done():
                return redirect(url_for("setup"))
            if not session.get("logged_in"):
                return redirect(url_for("login_creds", next=request.path))
            if cur_role() not in roles:
                return _forbidden()
            return f(*args, **kwargs)
        return wrapper
    return decorator


def login_required(f):
    return require_roles(*ALL_ROLES)(f)


def _forbidden():
    content = '<div class="center-wrap"><div class="login-card"><h2>🚫 Ei käyttöoikeutta</h2><p style="color:#888;margin-top:12px">Sinulla ei ole oikeuksia tähän toimintoon.</p><br><a href="/" style="color:#6af">← Takaisin</a></div></div>'
    return base("Ei käyttöoikeutta", content), 403


# ── QR-koodi ──────────────────────────────────────────────────────────

def make_qr_svg(data):
    factory = qsvg.SvgPathFillImage
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=2)
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(image_factory=factory)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode()


# ── Apufunktiot ───────────────────────────────────────────────────────

def fmt_dt(s):
    try:
        return datetime.fromisoformat(s).strftime("%-d.%-m.%Y %H:%M")
    except Exception:
        return s or ""


def fmt_date(s):
    if not s:
        return ""
    try:
        return date.fromisoformat(s).strftime("%-d.%-m.%Y")
    except Exception:
        return s


def eff_date(r):
    return r["date"] or r["uploaded"][:10]


def safe_filename(r):
    d    = eff_date(r).replace("-", "")
    memo = (r["memo"] or "kuitti")[:50]
    memo = re.sub(r"[^\w\s\-äöåÄÖÅ]", "", memo).strip()
    memo = re.sub(r"\s+", "_", memo)
    return f"{d}_{memo}{r['ext']}"


def available_years():
    with db() as con:
        rows = con.execute(
            "SELECT DISTINCT strftime('%Y', COALESCE(date, uploaded)) AS y"
            " FROM receipts WHERE state='recorded' ORDER BY y DESC"
        ).fetchall()
    return [r["y"] for r in rows if r["y"]]


def role_badge(role):
    label, color = ROLE_LABELS.get(role, (role, "#888"))
    return f'<span style="font-size:0.72em;background:#1a1a1a;color:{color};border:1px solid {color}44;padding:2px 8px;border-radius:10px">{label}</span>'


# ── CSS ───────────────────────────────────────────────────────────────

CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif;
     font-size:18px;line-height:1.6;background:#111;color:#ddd;padding:0}
.topbar{background:#0d0d0d;border-bottom:1px solid #333;padding:14px 16px;
        display:flex;align-items:center;justify-content:space-between;
        position:sticky;top:0;z-index:10}
.topbar h1{font-size:1.2em;color:#fff;white-space:nowrap}
.topbar-right{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.tbtn{color:#6af;font-size:0.9em;text-decoration:none;padding:6px 10px;
      background:#12233a;border:1px solid #36a;border-radius:6px;cursor:pointer;white-space:nowrap}
.tbtn-out{background:#2a1212 !important;border-color:#a33 !important;color:#f88 !important}
.tbtn-admin{background:#2a1a2a !important;border-color:#84a !important;color:#c8f !important}
.content{padding:16px}
.center-wrap{max-width:440px;margin:60px auto;padding:0 16px}
.login-card{background:#1c1c1c;border:1px solid #333;border-radius:12px;padding:28px 24px}
.login-card h2{color:#fff;font-size:1.3em;margin-bottom:20px}
.steps{display:flex;gap:0;margin-bottom:24px}
.step{flex:1;text-align:center;padding:8px 4px;font-size:0.8em;color:#555;border-bottom:2px solid #2a2a2a}
.step.active{color:#6af;border-color:#36a}
.step.done{color:#6f6;border-color:#4a4}
.field{margin-bottom:16px}
.field label{display:block;color:#888;font-size:0.82em;margin-bottom:5px}
.field input,.field select{width:100%;background:#0d0d0d;border:1px solid #444;color:#eee;
             font-size:1em;padding:11px 13px;border-radius:6px;appearance:none}
.field input:focus{border-color:#36a;outline:none}
.totp-input{font-size:2em !important;letter-spacing:.25em;text-align:center;padding:14px !important}
.chk-row{display:flex;align-items:center;gap:10px;margin-bottom:20px}
.chk-row input[type=checkbox]{width:18px;height:18px;accent-color:#36a;flex-shrink:0}
.chk-row label{margin:0;color:#888;font-size:0.88em}
.btn-primary{width:100%;background:#1a3a1a;color:#6f6;border:2px solid #4a4;
             font-size:1.05em;font-weight:700;padding:13px;border-radius:8px;cursor:pointer}
.btn-primary:active{opacity:0.75}
.qr-wrap{background:#fff;display:block;width:fit-content;padding:12px;
         border-radius:8px;margin:16px auto}
.qr-wrap svg{display:block;width:200px;height:200px}
.secret-box{background:#0d0d0d;border:1px solid #333;border-radius:6px;
            padding:10px 12px;font-family:monospace;font-size:0.85em;
            color:#aaa;word-break:break-all;margin:10px 0 16px}
.hint{color:#666;font-size:0.82em;line-height:1.5;margin-bottom:12px}
.err{background:#2e1a1a;border:1px solid #5a3a3a;color:#f88;
     padding:12px 16px;border-radius:8px;margin-bottom:16px;font-size:0.9em}
.msg{background:#1a2e1a;border:1px solid #3a5a3a;color:#8f8;
     padding:12px 16px;border-radius:8px;margin-bottom:16px;font-size:0.9em}
.upload-row{display:flex;gap:10px;margin-bottom:20px}
.cam-btn{flex:1;display:block;background:#1a3a1a;border:2px solid #4a4;
         color:#6f6;font-size:1.1em;font-weight:700;padding:16px 8px;
         border-radius:10px;text-align:center;cursor:pointer;position:relative;
         -webkit-tap-highlight-color:transparent}
.cam-btn input{position:absolute;inset:0;opacity:0;cursor:pointer;width:100%;height:100%}
.cam-btn:active{opacity:0.7}
.cam-btn.file{background:#1a1a2a;border-color:#44a;color:#88f}
.card{background:#1c1c1c;border:1px solid #333;border-radius:10px;margin-bottom:12px;overflow:hidden}
.card-hdr{display:flex;align-items:center;gap:12px;padding:12px;cursor:pointer;
          -webkit-tap-highlight-color:transparent}
.card-hdr:active{background:#252525}
.thumb{width:72px;height:72px;object-fit:cover;border-radius:6px;flex-shrink:0;background:#0d0d0d}
.thumb-pdf{width:72px;height:72px;border-radius:6px;background:#1a1a2a;border:1px solid #333;
           display:flex;align-items:center;justify-content:center;font-size:2em;
           flex-shrink:0;color:#88f}
.card-meta{flex:1;min-width:0}
.card-time{font-size:0.78em;color:#777}
.card-memo{font-size:0.95em;color:#ccc;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.card-chev{color:#555;font-size:0.85em;flex-shrink:0}
.card-body{display:none;padding:0 12px 14px;border-top:1px solid #2a2a2a}
.card-body.open{display:block}
label{display:block;color:#888;font-size:0.82em;margin-bottom:4px;margin-top:12px}
input[type=date],input[type=text],select{
  width:100%;background:#0d0d0d;border:1px solid #444;color:#eee;
  font-size:1em;padding:10px 12px;border-radius:6px;appearance:none}
.act-row{display:flex;gap:8px;margin-top:14px}
.btn-record{flex:2;background:#1a3a1a;color:#6f6;border:2px solid #4a4;
            font-size:1em;font-weight:700;padding:13px;border-radius:8px;cursor:pointer}
.btn-open{flex:1;background:#12233a;color:#6af;border:1px solid #36a;
          padding:13px 8px;border-radius:8px;font-size:0.9em;
          text-decoration:none;text-align:center;display:flex;align-items:center;justify-content:center}
.btn-del{background:#2a1212;color:#f66;border:1px solid #a33;
         padding:13px 14px;border-radius:8px;cursor:pointer;font-size:1em}
.filter-card{background:#161616;border:1px solid #2a2a2a;border-radius:10px;
             padding:14px;margin-bottom:20px}
.filter-tabs{display:flex;gap:6px;margin-bottom:14px;flex-wrap:wrap}
.ftab{background:#1c1c1c;border:1px solid #333;color:#aaa;padding:7px 14px;
      border-radius:6px;cursor:pointer;font-size:0.88em;text-decoration:none}
.ftab.active{background:#12233a;border-color:#36a;color:#6af}
.filter-row{display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap}
.filter-row .fg{flex:1;min-width:120px}
.filter-row .fg label{margin-top:0}
.btn-hae{background:#1a3a1a;color:#6f6;border:1px solid #4a4;
         padding:10px 18px;border-radius:6px;cursor:pointer;font-size:0.95em;font-weight:600;
         white-space:nowrap}
.btn-zip{display:inline-flex;align-items:center;gap:8px;background:#1a2a3a;color:#6af;
         border:1px solid #36a;padding:11px 18px;border-radius:8px;font-size:0.95em;
         font-weight:600;text-decoration:none}
.btn-zip:active{opacity:0.7}
.month-hdr{color:#888;font-size:0.82em;font-weight:600;text-transform:uppercase;
           letter-spacing:.06em;padding:10px 4px 6px;border-bottom:1px solid #2a2a2a;
           margin-bottom:10px;display:flex;justify-content:space-between}
.month-hdr span{color:#555;font-weight:400}
.arch-card{background:#1c1c1c;border:1px solid #2a2a2a;border-radius:10px;
           display:flex;align-items:center;gap:12px;padding:12px;margin-bottom:10px}
.arch-thumb{width:60px;height:60px;object-fit:cover;border-radius:6px;flex-shrink:0;background:#0d0d0d}
.arch-thumb-pdf{width:60px;height:60px;border-radius:6px;background:#1a1a2a;border:1px solid #333;
                display:flex;align-items:center;justify-content:center;font-size:1.6em;
                flex-shrink:0;color:#88f}
.arch-info{flex:1;min-width:0}
.arch-date{font-size:0.82em;color:#888}
.arch-memo{color:#ccc;font-size:0.95em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.arch-acts{display:flex;gap:8px;flex-shrink:0}
.btn-sm{background:#12233a;color:#6af;border:1px solid #36a;padding:8px 12px;
        border-radius:6px;font-size:0.85em;text-decoration:none;cursor:pointer;white-space:nowrap}
.btn-sm-back{background:#2a2a12;color:#fa6;border:1px solid #a83;
             padding:8px 10px;border-radius:6px;font-size:0.85em;cursor:pointer}
.badge{font-size:0.7em;background:#2a1a1a;color:#f88;border:1px solid #5a3a3a;
       padding:2px 8px;border-radius:10px;margin-left:8px;vertical-align:middle}
.empty{color:#555;text-align:center;padding:40px 0;font-size:0.95em}
.range-arrow{color:#555;align-self:center;padding:0 4px;flex-shrink:0}
/* Admin panel */
.admin-table{width:100%;border-collapse:collapse;font-size:0.92em;margin-bottom:20px}
.admin-table th{background:#1a1a1a;color:#888;padding:10px 12px;text-align:left;
                border-bottom:1px solid #2a2a2a;font-size:0.8em;text-transform:uppercase}
.admin-table td{padding:11px 12px;border-bottom:1px solid #1e1e1e;vertical-align:middle}
.admin-table tr:hover td{background:#161616}
.btn-danger{background:#2a1212;color:#f66;border:1px solid #a33;
            padding:6px 12px;border-radius:6px;cursor:pointer;font-size:0.85em}
.btn-warn{background:#2a1a12;color:#fa6;border:1px solid #a63;
          padding:6px 12px;border-radius:6px;cursor:pointer;font-size:0.85em}
.btn-add{display:inline-flex;align-items:center;gap:8px;background:#1a3a1a;color:#6f6;
         border:1px solid #4a4;padding:10px 18px;border-radius:8px;font-size:0.95em;
         font-weight:600;text-decoration:none;cursor:pointer;margin-bottom:20px}
.totp-ok{color:#6f6;font-size:0.85em}
.totp-no{color:#f88;font-size:0.85em}
"""


def base(title, content, topbar_right=""):
    return f"""<!DOCTYPE html>
<html lang="fi">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>{title}</title>
  <style>{CSS}</style>
</head>
<body>
<div class="topbar">
  <h1>{title}</h1>
  <div class="topbar-right">{topbar_right}</div>
</div>
<div class="content">
{content}
</div>
</body>
</html>"""


def make_msg(msg_text, err_text):
    if msg_text:
        return f'<div class="msg">✓ {html.escape(msg_text)}</div>'
    if err_text:
        return f'<div class="err">✗ {html.escape(err_text)}</div>'
    return ""


def thumb_html(r, css_class="thumb", pdf_class="thumb-pdf"):
    if r["ext"] == ".pdf":
        return f'<div class="{pdf_class}">📄</div>'
    return f'<img class="{css_class}" src="/file/{r["id"]}" loading="lazy">'


def topbar_nav(include_archive=True):
    role = cur_role()
    parts = []
    if role in CAN_ARCHIVE and include_archive:
        parts.append('<a class="tbtn" href="/arkisto">Arkisto →</a>')
    elif not include_archive:
        parts.append('<a class="tbtn" href="/">← Uudet</a>')
    if role in CAN_ADMIN_PANEL:
        parts.append('<a class="tbtn tbtn-admin" href="/admin">⚙ Admin</a>')
    parts.append('<form method="post" action="/logout" style="display:contents">'
                 '<button class="tbtn tbtn-out">Ulos</button></form>')
    return " ".join(parts)


# ── Käyttöönotto — vaihe 1 ────────────────────────────────────────────

@app.route("/setup", methods=["GET", "POST"])
def setup():
    if is_setup_done():
        return redirect(url_for("index"))

    err = ""
    if request.method == "POST":
        uname = request.form.get("username", "").strip()
        pw    = request.form.get("password", "")
        if not uname:
            err = "Anna käyttäjätunnus."
        elif not pw:
            err = "Anna salasana."
        elif user_by_username(uname):
            err = "Käyttäjätunnus on jo käytössä."
        else:
            uid    = uuid.uuid4().hex
            secret = pyotp.random_base32()
            with db() as con:
                con.execute(
                    "INSERT INTO users VALUES (?,?,?,NULL,?,?,?)",
                    (uid, uname, generate_password_hash(pw),
                     secret, "superadmin",
                     datetime.now().isoformat(timespec="seconds"))
                )
            session["setup_uid"] = uid
            return redirect(url_for("setup_totp"))

    steps = '<div class="steps"><div class="step active">1 · Tunnus</div><div class="step">2 · Tunnistus</div></div>'
    content = f"""
<div class="center-wrap">
  <div class="login-card">
    <h2>🔐 Käyttöönotto</h2>
    {steps}
    {make_msg("", err)}
    <p class="hint">Luo superadmin-tunnus. Tämä on ainoa kerta kun tähän pääsee ilman kirjautumista.</p>
    <form method="post">
      <div class="field">
        <label>Käyttäjätunnus</label>
        <input type="text" name="username" autofocus autocomplete="username">
      </div>
      <div class="field">
        <label>Salasana</label>
        <input type="password" name="password" autocomplete="new-password">
      </div>
      <button type="submit" class="btn-primary">Jatka →</button>
    </form>
  </div>
</div>"""
    return base("Käyttöönotto", content)


# ── TOTP-asennus (setup ja uudet käyttäjät) ───────────────────────────

def totp_setup_page(uid, next_url="/", is_first_setup=False):
    """Näyttää QR-koodin ja ottaa vastaan vahvistuskoodin."""
    u = user_by_id(uid)
    if not u or not u["totp_pending"]:
        return redirect(url_for("login_creds"))

    secret = u["totp_pending"]
    uri    = pyotp.TOTP(secret).provisioning_uri(
                 name=u["username"], issuer_name="Kulukuitit")
    qr_svg = make_qr_svg(uri)
    manual = " ".join(secret[i:i+4] for i in range(0, len(secret), 4))

    err = ""
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        ip   = client_ip()
        blocked, wait = _rl_check(ip)
        if blocked:
            err = f"Liikaa yrityksiä. Odota {wait // 60} min {wait % 60} s."
        elif not pyotp.TOTP(secret).verify(code, valid_window=1):
            _, wait = _rl_fail(ip)
            err = "Väärä koodi."
        else:
            _rl_clear(ip)
            with db() as con:
                con.execute(
                    "UPDATE users SET totp_secret=?, totp_pending=NULL WHERE id=?",
                    (secret, uid)
                )
            session.pop("setup_uid", None)
            session.pop("pw_ok_uid", None)
            session.permanent = True
            session["logged_in"] = True
            session["user_id"]   = uid
            session["username"]  = u["username"]
            session["role"]      = u["role"]
            return redirect(next_url)

    if is_first_setup:
        step1 = '<div class="step done">1 · Tunnus</div>'
        step2 = '<div class="step active">2 · Tunnistus</div>'
    else:
        step1 = '<div class="step done">1 · Salasana</div>'
        step2 = '<div class="step active">2 · Tunnistus</div>'

    steps = f'<div class="steps">{step1}{step2}</div>'
    content = f"""
<div class="center-wrap">
  <div class="login-card">
    <h2>🔐 {'Käyttöönotto' if is_first_setup else 'Kirjaudu sisään'}</h2>
    {steps}
    {make_msg("", err)}
    <p class="hint">Avaa <strong>Google Authenticator</strong> → Lisää tili → Skannaa QR-koodi.</p>
    <div class="qr-wrap">{qr_svg}</div>
    <p class="hint" style="margin-top:10px">Tai syötä avain käsin:</p>
    <div class="secret-box">{html.escape(manual)}</div>
    <form method="post">
      <div class="field">
        <label>Vahvistuskoodi</label>
        <input type="text" name="code" class="totp-input"
               inputmode="numeric" maxlength="6" autocomplete="one-time-code" autofocus>
      </div>
      <button type="submit" class="btn-primary">Vahvista →</button>
    </form>
  </div>
</div>"""
    return base("Tunnistuksen asennus", content)


@app.route("/setup/totp", methods=["GET", "POST"])
def setup_totp():
    if is_setup_done():
        return redirect(url_for("index"))
    uid = session.get("setup_uid")
    if not uid:
        return redirect(url_for("setup"))
    return totp_setup_page(uid, next_url="/", is_first_setup=True)


@app.route("/login/setup-totp", methods=["GET", "POST"])
def login_setup_totp():
    if not is_setup_done():
        return redirect(url_for("setup"))
    if session.get("logged_in"):
        return redirect(url_for("index"))
    uid = session.get("pw_ok_uid")
    if not uid:
        return redirect(url_for("login_creds"))
    return totp_setup_page(uid, next_url="/")


# ── Kirjautuminen — tunnus + salasana ────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login_creds():
    if not is_setup_done():
        return redirect(url_for("setup"))
    if session.get("logged_in"):
        return redirect(url_for("index"))

    err = ""
    if request.method == "POST":
        uname = request.form.get("username", "").strip()
        pw    = request.form.get("password", "")
        ip    = client_ip()
        blocked, wait = _rl_check(ip)
        if blocked:
            err = f"Liikaa yrityksiä. Odota {wait // 60} min {wait % 60} s."
        else:
            u = user_by_username(uname)
            if not u or not check_password_hash(u["password_hash"], pw):
                _, wait = _rl_fail(ip)
                err = "Väärä tunnus tai salasana."
                if wait:
                    err += f" Lukittu {wait // 60} min {wait % 60} s."
            else:
                _rl_clear(ip)
                session["pw_ok_uid"]  = u["id"]
                session["login_next"] = request.args.get("next", "/")
                if u["totp_secret"] is None:
                    # Uusi käyttäjä — asenna TOTP ensin
                    pending = pyotp.random_base32()
                    with db() as con:
                        con.execute("UPDATE users SET totp_pending=? WHERE id=?",
                                    (pending, u["id"]))
                    return redirect(url_for("login_setup_totp"))
                return redirect(url_for("login_totp"))

    steps = '<div class="steps"><div class="step active">1 · Tunnus</div><div class="step">2 · Koodi</div></div>'
    content = f"""
<div class="center-wrap">
  <div class="login-card">
    <h2>🔐 Kirjaudu sisään</h2>
    {steps}
    {make_msg("", err)}
    <form method="post">
      <div class="field">
        <label>Käyttäjätunnus</label>
        <input type="text" name="username" autofocus autocomplete="username">
      </div>
      <div class="field">
        <label>Salasana</label>
        <input type="password" name="password" autocomplete="current-password">
      </div>
      <button type="submit" class="btn-primary">Jatka →</button>
    </form>
  </div>
</div>"""
    return base("Kirjaudu", content)


# ── Kirjautuminen — TOTP-koodi ────────────────────────────────────────

@app.route("/login/totp", methods=["GET", "POST"])
def login_totp():
    if not is_setup_done():
        return redirect(url_for("setup"))
    if session.get("logged_in"):
        return redirect(url_for("index"))
    uid = session.get("pw_ok_uid")
    if not uid:
        return redirect(url_for("login_creds"))

    err = ""
    if request.method == "POST":
        code     = request.form.get("code", "").strip()
        remember = request.form.get("remember")
        ip       = client_ip()
        blocked, wait = _rl_check(ip)
        if blocked:
            err = f"Liikaa yrityksiä. Odota {wait // 60} min {wait % 60} s."
        else:
            u = user_by_id(uid)
            if not u or not u["totp_secret"]:
                return redirect(url_for("login_creds"))
            if not pyotp.TOTP(u["totp_secret"]).verify(code, valid_window=1):
                _, wait = _rl_fail(ip)
                err = "Väärä koodi."
                if wait:
                    err += f" Lukittu {wait // 60} min {wait % 60} s."
            else:
                _rl_clear(ip)
                nxt = session.pop("login_next", "/")
                session.pop("pw_ok_uid", None)
                session.permanent = bool(remember)
                session["logged_in"] = True
                session["user_id"]   = u["id"]
                session["username"]  = u["username"]
                session["role"]      = u["role"]
                if not nxt.startswith("/"):
                    nxt = "/"
                return redirect(nxt)

    steps = '<div class="steps"><div class="step done">1 · Tunnus</div><div class="step active">2 · Koodi</div></div>'
    content = f"""
<div class="center-wrap">
  <div class="login-card">
    <h2>🔐 Kirjaudu sisään</h2>
    {steps}
    {make_msg("", err)}
    <p class="hint">Avaa Google Authenticator ja syötä koodi.</p>
    <form method="post">
      <div class="field">
        <label>6-numeroinen koodi</label>
        <input type="text" name="code" class="totp-input"
               inputmode="numeric" maxlength="6" autocomplete="one-time-code" autofocus>
      </div>
      <div class="chk-row">
        <input type="checkbox" name="remember" id="rem" checked>
        <label for="rem">Muista minut {SESSION_DAYS} päivää</label>
      </div>
      <button type="submit" class="btn-primary">Kirjaudu →</button>
    </form>
  </div>
</div>"""
    return base("Kirjaudu", content)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login_creds"))


# ── Superadmin-paneeli ────────────────────────────────────────────────

@app.route("/admin")
@require_roles(*CAN_ADMIN_PANEL)
def admin_panel():
    users   = all_users()
    my_uid  = cur_uid()
    msg     = make_msg(request.args.get("msg", ""), request.args.get("err", ""))

    rows = ""
    for u in users:
        label, color = ROLE_LABELS.get(u["role"], (u["role"], "#888"))
        totp_status  = '<span class="totp-ok">✓ Asetettu</span>' if u["totp_secret"] \
                       else '<span class="totp-no">✗ Ei asetettu</span>'
        is_me        = u["id"] == my_uid
        del_btn = "" if is_me else f"""
          <form method="post" action="/admin/users/{u['id']}/delete" style="display:inline">
            <button class="btn-danger" onclick="return confirm('Poistetaanko {html.escape(u['username'])}?')">Poista</button>
          </form>"""
        reset_pw_btn = f"""
          <form method="post" action="/admin/users/{u['id']}/reset-password" style="display:inline">
            <input type="hidden" name="new_password" id="np_{u['id']}" value="">
            <button class="btn-warn" type="button"
              onclick="var p=prompt('Uusi salasana käyttäjälle {html.escape(u['username'])}:');if(p){{document.getElementById('np_{u['id']}').value=p;this.form.submit()}}">
              Nollaa salasana</button>
          </form>"""
        reset_totp_btn = f"""
          <form method="post" action="/admin/users/{u['id']}/reset-totp" style="display:inline">
            <button class="btn-warn" onclick="return confirm('Nollataan TOTP — käyttäjä asettaa sen uudelleen seuraavalla kirjautumisella.')">Nollaa TOTP</button>
          </form>""" if u["totp_secret"] else ""

        rows += f"""<tr>
          <td><strong>{html.escape(u['username'])}</strong>{"&nbsp;<small style='color:#555'>(sinä)</small>" if is_me else ""}</td>
          <td><span style="color:{color};font-size:0.85em">{label}</span></td>
          <td>{totp_status}</td>
          <td style="white-space:nowrap">{reset_pw_btn} {reset_totp_btn} {del_btn}</td>
        </tr>"""

    content = f"""{msg}
<a class="btn-add" href="/admin/users/new">+ Lisää käyttäjä</a>
<table class="admin-table">
  <thead><tr><th>Tunnus</th><th>Rooli</th><th>TOTP</th><th>Toiminnot</th></tr></thead>
  <tbody>{rows}</tbody>
</table>"""

    return base("⚙ Admin — Käyttäjät", content, topbar_nav(include_archive=False))


@app.route("/admin/users/new", methods=["GET", "POST"])
@require_roles(*CAN_ADMIN_PANEL)
def admin_new_user():
    err = ""
    if request.method == "POST":
        uname = request.form.get("username", "").strip()
        pw    = request.form.get("password", "")
        role  = request.form.get("role", "user")
        if not uname:
            err = "Anna käyttäjätunnus."
        elif not pw:
            err = "Anna salasana."
        elif role not in ALL_ROLES:
            err = "Virheellinen rooli."
        elif user_by_username(uname):
            err = "Käyttäjätunnus on jo käytössä."
        else:
            uid = uuid.uuid4().hex
            with db() as con:
                con.execute(
                    "INSERT INTO users VALUES (?,?,?,NULL,NULL,?,?)",
                    (uid, uname, generate_password_hash(pw),
                     role, datetime.now().isoformat(timespec="seconds"))
                )
            return redirect(url_for("admin_panel",
                            msg=f"Käyttäjä {uname} luotu. TOTP asetetaan ensimmäisellä kirjautumisella."))

    role_opts = "".join(
        f'<option value="{r}">{ROLE_LABELS[r][0]}</option>'
        for r in ALL_ROLES
    )
    content = f"""
<div class="center-wrap">
  <div class="login-card">
    <h2>➕ Lisää käyttäjä</h2>
    {make_msg("", err)}
    <form method="post">
      <div class="field">
        <label>Käyttäjätunnus</label>
        <input type="text" name="username" autofocus autocomplete="off">
      </div>
      <div class="field">
        <label>Salasana (käyttäjä voi vaihtaa myöhemmin)</label>
        <input type="password" name="password" autocomplete="new-password">
      </div>
      <div class="field">
        <label>Rooli</label>
        <select name="role">{role_opts}</select>
      </div>
      <button type="submit" class="btn-primary">Luo käyttäjä</button>
    </form>
  </div>
</div>"""
    return base("Lisää käyttäjä", content, '<a class="tbtn" href="/admin">← Admin</a>')


@app.route("/admin/users/<uid>/delete", methods=["POST"])
@require_roles(*CAN_ADMIN_PANEL)
def admin_delete_user(uid):
    if uid == cur_uid():
        return redirect(url_for("admin_panel", err="Et voi poistaa omaa tunnustasi."))
    u = user_by_id(uid)
    if not u:
        return redirect(url_for("admin_panel", err="Käyttäjää ei löydy."))
    if u["role"] == "superadmin" and superadmin_count() <= 1:
        return redirect(url_for("admin_panel", err="Viimeistä superadminia ei voi poistaa."))
    with db() as con:
        con.execute("DELETE FROM users WHERE id=?", (uid,))
    return redirect(url_for("admin_panel", msg=f"Käyttäjä {u['username']} poistettu."))


@app.route("/admin/users/<uid>/reset-password", methods=["POST"])
@require_roles(*CAN_ADMIN_PANEL)
def admin_reset_password(uid):
    new_pw = request.form.get("new_password", "")
    if not new_pw:
        return redirect(url_for("admin_panel", err="Tyhjä salasana ei kelpaa."))
    u = user_by_id(uid)
    if not u:
        return redirect(url_for("admin_panel", err="Käyttäjää ei löydy."))
    with db() as con:
        con.execute("UPDATE users SET password_hash=? WHERE id=?",
                    (generate_password_hash(new_pw), uid))
    return redirect(url_for("admin_panel", msg=f"Salasana nollattu: {u['username']}."))


@app.route("/admin/users/<uid>/reset-totp", methods=["POST"])
@require_roles(*CAN_ADMIN_PANEL)
def admin_reset_totp(uid):
    u = user_by_id(uid)
    if not u:
        return redirect(url_for("admin_panel", err="Käyttäjää ei löydy."))
    with db() as con:
        con.execute("UPDATE users SET totp_secret=NULL, totp_pending=NULL WHERE id=?", (uid,))
    return redirect(url_for("admin_panel",
                    msg=f"TOTP nollattu: {u['username']}. Käyttäjä asettaa sen uudelleen kirjautuessaan."))


# ── Vaihda oma salasana ───────────────────────────────────────────────

@app.route("/vaihda-salasana", methods=["GET", "POST"])
@login_required
def change_password():
    err = msg = ""
    if request.method == "POST":
        nyky = request.form.get("current", "")
        pw1  = request.form.get("pw1", "")
        pw2  = request.form.get("pw2", "")
        u    = user_by_id(cur_uid())
        if not u or not check_password_hash(u["password_hash"], nyky):
            err = "Nykyinen salasana on väärin."
        elif not pw1:
            err = "Uusi salasana ei voi olla tyhjä."
        elif pw1 != pw2:
            err = "Uudet salasanat eivät täsmää."
        else:
            with db() as con:
                con.execute("UPDATE users SET password_hash=? WHERE id=?",
                            (generate_password_hash(pw1), cur_uid()))
            msg = "Salasana vaihdettu."

    content = f"""
<div class="center-wrap">
  <div class="login-card">
    <h2>🔑 Vaihda salasana</h2>
    {make_msg(msg, err)}
    <form method="post">
      <div class="field">
        <label>Nykyinen salasana</label>
        <input type="password" name="current" autofocus autocomplete="current-password">
      </div>
      <div class="field">
        <label>Uusi salasana</label>
        <input type="password" name="pw1" autocomplete="new-password">
      </div>
      <div class="field">
        <label>Uusi salasana uudelleen</label>
        <input type="password" name="pw2" autocomplete="new-password">
      </div>
      <button type="submit" class="btn-primary">Vaihda salasana</button>
    </form>
  </div>
</div>"""
    return base("Vaihda salasana", content, '<a class="tbtn" href="/">← Takaisin</a>')


# ── Päänäkymä ─────────────────────────────────────────────────────────

@app.route("/")
@login_required
def index():
    role = cur_role()
    if role == "viewer":
        return redirect(url_for("arkisto"))

    with db() as con:
        receipts = con.execute(
            "SELECT * FROM receipts WHERE state='new' ORDER BY uploaded DESC"
        ).fetchall()

    msg   = make_msg(request.args.get("msg", ""), request.args.get("err", ""))
    badge = f'<span class="badge">{len(receipts)}</span>' if receipts else ""
    can_manage = role in CAN_MANAGE

    upload_btns = ""
    if role in CAN_UPLOAD:
        upload_btns = """
<div class="upload-row">
  <form method="post" action="/upload" enctype="multipart/form-data">
    <label class="cam-btn">
      📷 Kuvaa
      <input type="file" name="file" accept="image/*" capture="environment" onchange="this.form.submit()">
    </label>
  </form>
  <form method="post" action="/upload" enctype="multipart/form-data">
    <label class="cam-btn file">
      📁 Tiedosto
      <input type="file" name="file" accept="image/*,.pdf" onchange="this.form.submit()">
    </label>
  </form>
</div>"""

    cards = ""
    for r in receipts:
        rid       = r["id"]
        memo_val  = html.escape(r["memo"] or "")
        memo_show = memo_val or '<span style="color:#555">Ei selitettä</span>'
        date_val  = r["date"] or ""

        if can_manage:
            body = f"""
    <form method="post" action="/record/{rid}">
      <label>Päivämäärä (valinnainen)</label>
      <input type="date" name="date" value="{date_val}">
      <label>Selite (valinnainen)</label>
      <input type="text" name="memo" value="{memo_val}" placeholder="esim. Lounas asiakkaan kanssa">
      <div class="act-row">
        <button type="submit" class="btn-record">✓ Kirjaa</button>
        <a class="btn-open" href="/file/{rid}" target="_blank">Avaa</a>
        <button type="button" class="btn-del" onclick="poista('{rid}')">🗑</button>
      </div>
    </form>"""
        else:
            body = f"""
    <div class="act-row" style="padding-top:8px">
      <a class="btn-open" href="/file/{rid}" target="_blank">Avaa</a>
    </div>"""

        cards += f"""
<div class="card">
  <div class="card-hdr" onclick="tog('{rid}')">
    {thumb_html(r)}
    <div class="card-meta">
      <div class="card-time">{fmt_dt(r['uploaded'])}</div>
      <div class="card-memo">{memo_show}</div>
    </div>
    <span class="card-chev" id="chev-{rid}">▼</span>
  </div>
  <div class="card-body" id="body-{rid}">{body}</div>
</div>"""

    empty = "" if receipts else '<p class="empty">Ei käsittelemättömiä kuitteja.<br>Ota kuva kuitista yllä.</p>'

    content = f"""{msg}{upload_btns}{cards}{empty}
<form id="delf" method="post"></form>
<script>
function tog(id){{
  var b=document.getElementById('body-'+id),c=document.getElementById('chev-'+id);
  var open=b.classList.toggle('open');
  if(c) c.textContent=open?'▲':'▼';
}}
function poista(id){{
  if(!confirm('Poistetaanko kuitti?')) return;
  var f=document.getElementById('delf');
  f.action='/delete/'+id; f.submit();
}}
</script>"""

    return base(f"💳 Kulukuitit{badge}", content, topbar_nav())


# ── Arkisto + suodattimet ─────────────────────────────────────────────

def build_query(ftype, q, year, month, from_ym, to_ym):
    sql    = "SELECT * FROM receipts WHERE state='recorded'"
    params = []
    label  = "Kaikki kirjatut"

    if ftype == "haku" and q:
        sql    += " AND (memo LIKE ? OR date LIKE ?)"
        params += [f"%{q}%", f"%{q}%"]
        label   = f"Haku: {q}"
    elif ftype == "vuosi" and year:
        sql    += " AND strftime('%Y', COALESCE(date, uploaded)) = ?"
        params += [year]
        label   = f"Vuosi {year}"
    elif ftype == "kk" and year and month:
        sql    += " AND strftime('%Y', COALESCE(date, uploaded)) = ?"
        sql    += " AND strftime('%m', COALESCE(date, uploaded)) = ?"
        params += [year, month.zfill(2)]
        label   = f"{KUUKAUDET[int(month)]} {year}"
    elif ftype == "vali" and from_ym and to_ym:
        sql    += " AND strftime('%Y-%m', COALESCE(date, uploaded)) BETWEEN ? AND ?"
        params += [from_ym, to_ym]
        fy, fm = from_ym.split("-")
        ty, tm = to_ym.split("-")
        label  = f"{KUUKAUDET[int(fm)]} {fy} – {KUUKAUDET[int(tm)]} {ty}"

    sql += " ORDER BY COALESCE(date, uploaded) DESC, uploaded DESC"
    return sql, params, label


def group_by_month(receipts):
    groups = {}
    order  = []
    for r in receipts:
        try:
            ym = eff_date(r)[:7]
            y, m = int(ym[:4]), int(ym[5:7])
            key  = ym
        except Exception:
            key, y, m = "x", 0, 0
        if key not in groups:
            groups[key] = (f"{KUUKAUDET[m]} {y}" if m else "Tuntematon", [])
            order.append(key)
        groups[key][1].append(r)
    return [(groups[k][0], len(groups[k][1]), groups[k][1]) for k in order]


def arch_card_html(r, can_manage):
    rid       = r["id"]
    date_show = fmt_date(r["date"]) or fmt_dt(r["uploaded"])
    memo_show = html.escape(r["memo"] or "") or '<span style="color:#555">–</span>'
    acts = f'<a class="btn-sm" href="/file/{rid}" target="_blank">Avaa</a>'
    if can_manage:
        acts += f"""
    <form method="post" action="/unrecord/{rid}" style="display:contents">
      <button class="btn-sm-back" title="Palauta käsittelemättömäksi">↩</button>
    </form>"""
    return f"""
<div class="arch-card">
  {thumb_html(r, 'arch-thumb', 'arch-thumb-pdf')}
  <div class="arch-info">
    <div class="arch-date">{date_show}</div>
    <div class="arch-memo">{memo_show}</div>
  </div>
  <div class="arch-acts">{acts}</div>
</div>"""


def render_archive_cards(receipts, grouped, can_manage):
    if not receipts:
        return '<p class="empty">Ei kuitteja.</p>'
    if grouped:
        out = ""
        for label, count, group in group_by_month(receipts):
            out += f'<div class="month-hdr">{label} <span>{count} kpl</span></div>'
            for r in group:
                out += arch_card_html(r, can_manage)
        return out
    return "".join(arch_card_html(r, can_manage) for r in receipts)


def filter_ui(ftype, q, year, month, from_ym, to_ym, years):
    def tab(t, label):
        cls = "ftab active" if ftype == t else "ftab"
        return f'<a class="{cls}" href="#" onclick="setTab(\'{t}\');return false">{label}</a>'

    year_opts = '<option value="">Vuosi</option>' + "".join(
        f'<option value="{y}" {"selected" if y == year else ""}>{y}</option>'
        for y in years
    )
    month_opts = '<option value="">Kuukausi</option>' + "".join(
        f'<option value="{i}" {"selected" if str(i) == month else ""}>{KUUKAUDET[i]}</option>'
        for i in range(1, 13)
    )

    def ym_opts(name, val):
        o = '<option value="">–</option>'
        for y in years:
            for m in range(1, 13):
                v   = f"{y}-{m:02d}"
                sel = "selected" if v == val else ""
                o  += f'<option value="{v}" {sel}>{KUUKAUDET[m]} {y}</option>'
        return f'<select name="{name}" id="{name}">{o}</select>'

    return f"""
<div class="filter-card">
  <div class="filter-tabs">
    {tab('kaikki','Kaikki')} {tab('haku','Tekstihaku')}
    {tab('vuosi','Vuosi')} {tab('kk','Kuukausi')} {tab('vali','Aikaväli')}
  </div>
  <form method="get" action="/arkisto" id="fform">
    <input type="hidden" name="ftype" id="ftype_inp" value="{html.escape(ftype)}">
    <div id="tab-kaikki" class="filter-row" style="display:none">
      <button type="submit" class="btn-hae">Näytä kaikki</button>
    </div>
    <div id="tab-haku" class="filter-row" style="display:none">
      <div class="fg"><label>Hakusana</label>
        <input type="text" name="q" value="{html.escape(q)}" placeholder="Selite tai päivämäärä..."></div>
      <button type="submit" class="btn-hae">Hae</button>
    </div>
    <div id="tab-vuosi" class="filter-row" style="display:none">
      <div class="fg"><label>Vuosi</label>
        <select name="year" id="year_sel">{year_opts}</select></div>
      <button type="submit" class="btn-hae">Näytä</button>
    </div>
    <div id="tab-kk" class="filter-row" style="display:none">
      <div class="fg"><label>Vuosi</label>
        <select name="year2" id="year2_sel">{year_opts}</select></div>
      <div class="fg"><label>Kuukausi</label>
        <select name="month" id="month_sel">{month_opts}</select></div>
      <button type="submit" class="btn-hae">Näytä</button>
    </div>
    <div id="tab-vali" class="filter-row" style="display:none">
      <div class="fg"><label>Alkaen</label>{ym_opts('from_ym', from_ym)}</div>
      <div class="range-arrow">→</div>
      <div class="fg"><label>Päättyen</label>{ym_opts('to_ym', to_ym)}</div>
      <button type="submit" class="btn-hae">Näytä</button>
    </div>
  </form>
</div>
<script>
var tabs=['kaikki','haku','vuosi','kk','vali'];
function setTab(t){{
  document.getElementById('ftype_inp').value=t;
  tabs.forEach(function(x){{
    document.getElementById('tab-'+x).style.display=(x===t?'flex':'none');
  }});
}}
document.getElementById('fform').addEventListener('submit',function(){{
  var y2=document.getElementById('year2_sel');
  if(y2&&y2.offsetParent!==null) document.getElementById('year_sel').value=y2.value;
}});
setTab('{html.escape(ftype)}');
</script>"""


@app.route("/arkisto")
@login_required
def arkisto():
    role = cur_role()
    if role not in CAN_ARCHIVE:
        return redirect(url_for("index"))

    ftype   = request.args.get("ftype", "kaikki")
    q       = request.args.get("q", "").strip()
    year    = request.args.get("year", "").strip()
    month   = request.args.get("month", "").strip()
    from_ym = request.args.get("from_ym", "").strip()
    to_ym   = request.args.get("to_ym", "").strip()

    sql, params, label = build_query(ftype, q, year, month, from_ym, to_ym)
    with db() as con:
        data = con.execute(sql, params).fetchall()

    years      = available_years()
    grouped    = ftype in ("vuosi", "vali", "kaikki") and bool(data)
    can_manage = role in CAN_MANAGE
    cards      = render_archive_cards(data, grouped, can_manage)
    msg        = make_msg(request.args.get("msg", ""), request.args.get("err", ""))

    zip_params = f"ftype={ftype}&q={q}&year={year}&month={month}&from_ym={from_ym}&to_ym={to_ym}"
    zip_btn    = f'<a class="btn-zip" href="/zip?{zip_params}">⬇ ZIP ({len(data)} kpl)</a>' \
                 if data and role in CAN_ZIP else ""

    content = f"""{msg}
{filter_ui(ftype, q, year, month, from_ym, to_ym, years)}
<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:12px">
  <div style="color:#888;font-size:0.88em">{html.escape(label)} · {len(data)} kpl</div>
  {zip_btn}
</div>
{cards}"""

    return base("📁 Arkisto", content, topbar_nav(include_archive=False))


# ── ZIP-lataus ────────────────────────────────────────────────────────

@app.route("/zip")
@require_roles(*CAN_ZIP)
def zip_download():
    ftype   = request.args.get("ftype", "kaikki")
    q       = request.args.get("q", "").strip()
    year    = request.args.get("year", "").strip()
    month   = request.args.get("month", "").strip()
    from_ym = request.args.get("from_ym", "").strip()
    to_ym   = request.args.get("to_ym", "").strip()

    sql, params, label = build_query(ftype, q, year, month, from_ym, to_ym)
    with db() as con:
        data = con.execute(sql, params).fetchall()
    if not data:
        return redirect(url_for("arkisto", err="Ei kuitteja ladattavaksi."))

    buf  = io.BytesIO()
    seen = {}
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for r in data:
            path = DATA_DIR / r["filename"]
            if not path.exists():
                continue
            name = safe_filename(r)
            if name in seen:
                seen[name] += 1
                stem, ext = name[:name.rfind(".")], name[name.rfind("."):]
                name = f"{stem}_{seen[name]}{ext}"
            else:
                seen[name] = 0
            zf.write(path, name)

    buf.seek(0)
    safe_label = re.sub(r'[^\w\-]', '_', label)
    zip_name = f"kulukuitit_{safe_label}.zip"
    return Response(buf.read(), mimetype="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{zip_name}"'})


# ── CRUD ──────────────────────────────────────────────────────────────

@app.route("/upload", methods=["POST"])
@require_roles(*CAN_UPLOAD)
def upload():
    f = request.files.get("file")
    if not f or not f.filename:
        return redirect(url_for("index", err="Tiedostoa ei valittu."))
    ext = Path(f.filename).suffix.lower()
    if ext not in ALLOWED_EXT:
        return redirect(url_for("index", err=f"Tiedostotyyppi ei sallittu: {ext}"))
    rid      = uuid.uuid4().hex
    filename = f"{rid}{ext}"
    f.save(DATA_DIR / filename)
    with db() as con:
        con.execute(
            "INSERT INTO receipts VALUES (?,?,?,?,?,?,?,?)",
            (rid, datetime.now().isoformat(timespec="seconds"),
             None, None, filename, ext, "new", cur_uid())
        )
    return redirect(url_for("index", msg="Kuitti tallennettu."))


@app.route("/record/<rid>", methods=["POST"])
@require_roles(*CAN_MANAGE)
def record(rid):
    d    = request.form.get("date", "").strip() or None
    memo = request.form.get("memo", "").strip() or None
    with db() as con:
        if not con.execute("SELECT id FROM receipts WHERE id=?", (rid,)).fetchone():
            return redirect(url_for("index", err="Kuittia ei löydy."))
        con.execute("UPDATE receipts SET date=?, memo=?, state='recorded' WHERE id=?",
                    (d, memo, rid))
    return redirect(url_for("index", msg="Kuitti kirjattu arkistoon."))


@app.route("/unrecord/<rid>", methods=["POST"])
@require_roles(*CAN_MANAGE)
def unrecord(rid):
    with db() as con:
        con.execute("UPDATE receipts SET state='new' WHERE id=?", (rid,))
    return redirect(url_for("arkisto", msg="Kuitti palautettu käsittelemättömäksi."))


@app.route("/file/<rid>")
@login_required
def serve_file(rid):
    with db() as con:
        row = con.execute("SELECT filename FROM receipts WHERE id=?", (rid,)).fetchone()
    if not row:
        abort(404)
    path = DATA_DIR / row["filename"]
    if not path.exists():
        abort(404)
    return send_file(path)


@app.route("/delete/<rid>", methods=["POST"])
@require_roles(*CAN_MANAGE)
def delete(rid):
    with db() as con:
        row = con.execute("SELECT filename FROM receipts WHERE id=?", (rid,)).fetchone()
        if not row:
            return redirect(url_for("index", err="Kuittia ei löydy."))
        (DATA_DIR / row["filename"]).unlink(missing_ok=True)
        con.execute("DELETE FROM receipts WHERE id=?", (rid,))
    return redirect(url_for("index", msg="Kuitti poistettu."))


if __name__ == "__main__":
    init_app()
    init_db()
    app.run(host="0.0.0.0", port=PORT, debug=False)
