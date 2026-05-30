#!/usr/bin/env python3
"""
Stop Smoke Backend — Zero dependencies, Python stdlib only.
Run: python3 server.py

Uses: http.server, sqlite3, hashlib, hmac, json, secrets
No pip install needed.
"""

import json
import sqlite3
import hashlib
import hmac
import secrets
import base64
import os
import re
import time
import queue
import threading
import random as _random
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
from urllib.parse import urlparse, parse_qs
from datetime import date, datetime, timedelta
from contextlib import contextmanager
from functools import wraps

# ═══════════════════════════════════════════════════════════
# Configuration
# ═══════════════════════════════════════════════════════════

HOST = "0.0.0.0"
PORT = int(os.getenv("PORT", "8000"))
DB_PATH = os.getenv("STOPSMOKE_DB", "stopsmoke.db")
SECRET = os.getenv("STOPSMOKE_SECRET", "stopsmoke-dev-secret-change-in-prod-2026")
TOKEN_EXPIRY_DAYS = 7
CIGARETTE_PRICE_BRL = 1.50
BASELINE_PER_DAY = 10

# ═══════════════════════════════════════════════════════════
# Database
# ═══════════════════════════════════════════════════════════

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

@contextmanager
def get_db():
    conn = get_conn()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_db():
    with get_db() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                email         TEXT UNIQUE NOT NULL,
                name          TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                avatar        TEXT DEFAULT '🧑',
                created_at    TEXT DEFAULT (datetime('now')),
                last_login    TEXT
            );
            CREATE TABLE IF NOT EXISTS consumption_logs (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id          INTEGER NOT NULL REFERENCES users(id),
                cigarettes_count INTEGER NOT NULL CHECK(cigarettes_count >= 0),
                date             TEXT NOT NULL,
                created_at       TEXT DEFAULT (datetime('now')),
                updated_at       TEXT DEFAULT (datetime('now')),
                UNIQUE(user_id, date)
            );
            CREATE TABLE IF NOT EXISTS challenges (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                name             TEXT NOT NULL,
                creator_id       INTEGER NOT NULL REFERENCES users(id),
                duration_type    TEXT NOT NULL DEFAULT 'monthly',
                duration_days    INTEGER NOT NULL DEFAULT 30,
                bet_amount       REAL NOT NULL DEFAULT 0,
                start_date       TEXT,
                end_date         TEXT,
                status           TEXT NOT NULL DEFAULT 'created',
                invite_code      TEXT UNIQUE,
                prize_amount     REAL NOT NULL DEFAULT 0,
                min_participants INTEGER DEFAULT 2,
                max_participants INTEGER DEFAULT 20,
                created_at       TEXT DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS challenge_participants (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id   INTEGER NOT NULL REFERENCES challenges(id),
                user_id        INTEGER NOT NULL REFERENCES users(id),
                payment_status TEXT NOT NULL DEFAULT 'pending',
                joined_at      TEXT DEFAULT (datetime('now')),
                UNIQUE(challenge_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS rankings (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id     INTEGER NOT NULL REFERENCES challenges(id),
                user_id          INTEGER NOT NULL REFERENCES users(id),
                total_cigarettes INTEGER NOT NULL DEFAULT 0,
                position         INTEGER NOT NULL DEFAULT 0,
                updated_at       TEXT DEFAULT (datetime('now')),
                UNIQUE(challenge_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS transactions (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id INTEGER REFERENCES challenges(id),
                user_id      INTEGER NOT NULL REFERENCES users(id),
                amount       REAL NOT NULL,
                type         TEXT NOT NULL,
                status       TEXT NOT NULL DEFAULT 'pending',
                created_at   TEXT DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS messages (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id INTEGER NOT NULL REFERENCES challenges(id),
                user_id      INTEGER NOT NULL REFERENCES users(id),
                content      TEXT NOT NULL,
                type         TEXT NOT NULL DEFAULT 'message',
                created_at   TEXT DEFAULT (datetime('now'))
            );
            CREATE INDEX IF NOT EXISTS idx_consumption_user_date ON consumption_logs(user_id, date);
            CREATE INDEX IF NOT EXISTS idx_rankings_challenge ON rankings(challenge_id, position);
            CREATE INDEX IF NOT EXISTS idx_messages_challenge ON messages(challenge_id, created_at);
        """)

# ═══════════════════════════════════════════════════════════
# Auth helpers
# ═══════════════════════════════════════════════════════════

def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
    return f"{salt}:{h.hex()}"

def verify_password(password: str, stored: str) -> bool:
    salt, h = stored.split(":")
    check = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
    return hmac.compare_digest(check.hex(), h)

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def _b64url_decode(s: str) -> bytes:
    s += "=" * (4 - len(s) % 4)
    return base64.urlsafe_b64decode(s)

def create_token(user_id: int) -> str:
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    exp = int(time.time()) + TOKEN_EXPIRY_DAYS * 86400
    payload = _b64url_encode(json.dumps({"sub": user_id, "exp": exp}).encode())
    sig = hmac.new(SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"

def decode_token(token: str):
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header, payload, sig = parts
        expected = hmac.new(SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(_b64url_decode(sig), expected):
            return None
        data = json.loads(_b64url_decode(payload))
        if data.get("exp", 0) < time.time():
            return None
        return data.get("sub")
    except Exception:
        return None

def row_to_dict(row):
    if row is None:
        return None
    return dict(row)

def user_out(row):
    d = dict(row)
    return {k: d[k] for k in ("id", "email", "name", "avatar", "created_at") if k in d}

# ═══════════════════════════════════════════════════════════
# HTTP Router
# ═══════════════════════════════════════════════════════════

routes = {}

def route(method, pattern):
    """Decorator to register a route. Pattern uses {param} syntax."""
    regex = re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", pattern)
    regex = f"^{regex}$"
    def decorator(func):
        routes[(method, regex)] = func
        return func
    return decorator

def match_route(method, path):
    for (m, pattern), handler in routes.items():
        if m != method:
            continue
        match = re.match(pattern, path)
        if match:
            return handler, match.groupdict()
    return None, {}

# ═══════════════════════════════════════════════════════════
# Request handler
# ═══════════════════════════════════════════════════════════

class Handler(BaseHTTPRequestHandler):
    def _send(self, code, data):
        body = json.dumps(data, ensure_ascii=False, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {}

    def _get_user_id(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        return decode_token(auth[7:])

    def _require_auth(self):
        uid = self._get_user_id()
        if uid is None:
            self._send(401, {"detail": "Token inválido ou expirado"})
        return uid

    def _serve_html(self):
        """Serve index.html for the root path."""
        html_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")
        try:
            with open(html_path, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except FileNotFoundError:
            self._send(404, {"detail": "index.html not found"})

    def _serve_game_html(self):
        html_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "game.html")
        try:
            with open(html_path, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except FileNotFoundError:
            self._send(404, {"detail": "game.html not found"})

    def _handle(self, method):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)

        # Serve frontend on root GET
        if method == "GET" and path == "/":
            self._serve_html()
            return

        if method == "GET" and path == "/game":
            self._serve_game_html()
            return

        handler, params = match_route(method, path)
        if handler is None:
            self._send(404, {"detail": f"Rota não encontrada: {method} {path}"})
            return

        try:
            handler(self, params=params, query=query)
        except Exception as e:
            self._send(500, {"detail": str(e)})

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")

    def do_DELETE(self):
        self._handle("DELETE")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Max-Age", "86400")
        self.end_headers()

    def log_message(self, format, *args):
        method = args[0].split()[0] if args else "?"
        path = args[0].split()[1] if args and len(args[0].split()) > 1 else "?"
        code = args[1] if len(args) > 1 else "?"
        print(f"  {method} {path} → {code}")


# ═══════════════════════════════════════════════════════════
# Routes: Health
# ═══════════════════════════════════════════════════════════

@route("GET", "/")
def root(req, **kw):
    req._send(200, {
        "app": "Stop Smoke API",
        "version": "1.0.0",
        "docs": f"http://localhost:{PORT}/api/docs",
        "status": "running ✅",
    })

@route("GET", "/api/health")
def health(req, **kw):
    with get_db() as db:
        db.execute("SELECT 1")
    req._send(200, {"status": "healthy", "database": "connected"})

@route("GET", "/api/docs")
def api_docs(req, **kw):
    docs = {
        "title": "Stop Smoke API",
        "endpoints": [
            {"method": "POST", "path": "/api/auth/register",         "desc": "Criar conta"},
            {"method": "POST", "path": "/api/auth/login",            "desc": "Login"},
            {"method": "GET",  "path": "/api/auth/me",               "desc": "Perfil (auth)"},
            {"method": "POST", "path": "/api/consumption/log",       "desc": "Registrar cigarros"},
            {"method": "GET",  "path": "/api/consumption/history",   "desc": "Histórico (?days=N)"},
            {"method": "GET",  "path": "/api/consumption/today",     "desc": "Registro de hoje"},
            {"method": "PUT",  "path": "/api/consumption/update/{id}", "desc": "Editar registro"},
            {"method": "DELETE","path": "/api/consumption/delete/{id}","desc": "Deletar registro"},
            {"method": "POST", "path": "/api/challenges/create",     "desc": "Criar desafio"},
            {"method": "POST", "path": "/api/challenges/join",       "desc": "Entrar via código"},
            {"method": "GET",  "path": "/api/challenges/my",         "desc": "Meus desafios"},
            {"method": "GET",  "path": "/api/challenges/{id}",       "desc": "Detalhes"},
            {"method": "POST", "path": "/api/challenges/{id}/start", "desc": "Iniciar desafio"},
            {"method": "POST", "path": "/api/challenges/{id}/finish","desc": "Finalizar desafio"},
            {"method": "GET",  "path": "/api/rankings/{id}",         "desc": "Ranking do desafio"},
            {"method": "GET",  "path": "/api/stats/me",              "desc": "Estatísticas pessoais"},
        ]
    }
    req._send(200, docs)


# ═══════════════════════════════════════════════════════════
# Routes: Auth
# ═══════════════════════════════════════════════════════════

@route("POST", "/api/auth/register")
def register(req, **kw):
    body = req._read_body()
    email = body.get("email", "").strip()
    name = body.get("name", "").strip()
    password = body.get("password", "")
    avatar = body.get("avatar", "🧑")

    if not email or not name or len(password) < 6:
        req._send(400, {"detail": "email, name obrigatórios; password mín. 6 chars"})
        return

    with get_db() as db:
        if db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone():
            req._send(409, {"detail": "Email já cadastrado"})
            return
        cur = db.execute(
            "INSERT INTO users (email, name, password_hash, avatar) VALUES (?,?,?,?)",
            (email, name, hash_password(password), avatar),
        )
        user = db.execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()

    req._send(201, {
        "access_token": create_token(user["id"]),
        "token_type": "bearer",
        "user": user_out(user),
    })

@route("POST", "/api/auth/login")
def login(req, **kw):
    body = req._read_body()
    email = body.get("email", "")
    password = body.get("password", "")

    with get_db() as db:
        user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if not user or not verify_password(password, user["password_hash"]):
            req._send(401, {"detail": "Email ou senha inválidos"})
            return
        db.execute("UPDATE users SET last_login=datetime('now') WHERE id=?", (user["id"],))

    req._send(200, {
        "access_token": create_token(user["id"]),
        "token_type": "bearer",
        "user": user_out(user),
    })

@route("GET", "/api/auth/me")
def get_me(req, **kw):
    uid = req._require_auth()
    if not uid:
        return
    with get_db() as db:
        user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not user:
        req._send(404, {"detail": "Usuário não encontrado"})
        return
    req._send(200, user_out(user))

@route("PUT", "/api/auth/me")
def update_me(req, **kw):
    uid = req._require_auth()
    if not uid:
        return
    body = req._read_body()
    with get_db() as db:
        user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not user:
            req._send(404, {"detail": "Usuário não encontrado"})
            return
        name = body.get("name", "").strip()
        avatar = body.get("avatar", "").strip()
        email = body.get("email", "").strip()
        new_password = body.get("new_password", "")
        current_password = body.get("current_password", "")

        if name:
            db.execute("UPDATE users SET name=? WHERE id=?", (name, uid))
        if avatar:
            db.execute("UPDATE users SET avatar=? WHERE id=?", (avatar, uid))
        if email and email != user["email"]:
            existing = db.execute("SELECT id FROM users WHERE email=? AND id!=?", (email, uid)).fetchone()
            if existing:
                req._send(400, {"detail": "Email já está em uso"})
                return
            db.execute("UPDATE users SET email=? WHERE id=?", (email, uid))
        if new_password:
            if not current_password:
                req._send(400, {"detail": "Senha atual é obrigatória"})
                return
            if not verify_password(current_password, user["password_hash"]):
                req._send(400, {"detail": "Senha atual incorreta"})
                return
            if len(new_password) < 6:
                req._send(400, {"detail": "Nova senha deve ter pelo menos 6 caracteres"})
                return
            db.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_password(new_password), uid))

        updated = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        req._send(200, user_out(updated))


# ═══════════════════════════════════════════════════════════
# Routes: Consumption
# ═══════════════════════════════════════════════════════════

@route("POST", "/api/consumption/log")
def log_consumption(req, **kw):
    uid = req._require_auth()
    if not uid:
        return
    body = req._read_body()
    count = body.get("cigarettes_count")
    log_date = body.get("date") or date.today().isoformat()

    if count is None or not isinstance(count, int) or count < 0:
        req._send(400, {"detail": "cigarettes_count deve ser inteiro >= 0"})
        return

    with get_db() as db:
        existing = db.execute(
            "SELECT id FROM consumption_logs WHERE user_id=? AND date=?", (uid, log_date)
        ).fetchone()
        if existing:
            db.execute(
                "UPDATE consumption_logs SET cigarettes_count=?, updated_at=datetime('now') WHERE id=?",
                (count, existing["id"]),
            )
            row = db.execute("SELECT * FROM consumption_logs WHERE id=?", (existing["id"],)).fetchone()
        else:
            cur = db.execute(
                "INSERT INTO consumption_logs (user_id, cigarettes_count, date) VALUES (?,?,?)",
                (uid, count, log_date),
            )
            row = db.execute("SELECT * FROM consumption_logs WHERE id=?", (cur.lastrowid,)).fetchone()

    req._send(201, row_to_dict(row))

@route("GET", "/api/consumption/history")
def get_history(req, query, **kw):
    uid = req._require_auth()
    if not uid:
        return
    days = int(query.get("days", [30])[0])
    with get_db() as db:
        rows = db.execute(
            "SELECT * FROM consumption_logs WHERE user_id=? AND date>=date('now',?) ORDER BY date DESC",
            (uid, f"-{days} days"),
        ).fetchall()
    req._send(200, [row_to_dict(r) for r in rows])

@route("GET", "/api/consumption/today")
def get_today(req, **kw):
    uid = req._require_auth()
    if not uid:
        return
    with get_db() as db:
        row = db.execute(
            "SELECT * FROM consumption_logs WHERE user_id=? AND date=?",
            (uid, date.today().isoformat()),
        ).fetchone()
    req._send(200, row_to_dict(row))

@route("PUT", "/api/consumption/update/{log_id}")
def update_log(req, params, **kw):
    uid = req._require_auth()
    if not uid:
        return
    log_id = int(params["log_id"])
    body = req._read_body()
    count = body.get("cigarettes_count")

    with get_db() as db:
        row = db.execute(
            "SELECT * FROM consumption_logs WHERE id=? AND user_id=?", (log_id, uid)
        ).fetchone()
        if not row:
            req._send(404, {"detail": "Registro não encontrado"})
            return
        if row["date"] != date.today().isoformat():
            req._send(403, {"detail": "Só é possível editar o registro de hoje"})
            return
        db.execute(
            "UPDATE consumption_logs SET cigarettes_count=?, updated_at=datetime('now') WHERE id=?",
            (count, log_id),
        )
        updated = db.execute("SELECT * FROM consumption_logs WHERE id=?", (log_id,)).fetchone()
    req._send(200, row_to_dict(updated))

@route("DELETE", "/api/consumption/delete/{log_id}")
def delete_log(req, params, **kw):
    uid = req._require_auth()
    if not uid:
        return
    log_id = int(params["log_id"])
    with get_db() as db:
        row = db.execute(
            "SELECT * FROM consumption_logs WHERE id=? AND user_id=?", (log_id, uid)
        ).fetchone()
        if not row:
            req._send(404, {"detail": "Registro não encontrado"})
            return
        if row["date"] != date.today().isoformat():
            req._send(403, {"detail": "Só é possível deletar o registro de hoje"})
            return
        db.execute("DELETE FROM consumption_logs WHERE id=?", (log_id,))
    req._send(204, {})


# ═══════════════════════════════════════════════════════════
# Routes: Challenges
# ═══════════════════════════════════════════════════════════

def _challenge_full(db, row):
    cid = row["id"]
    participants = db.execute(
        """SELECT cp.*, u.name, u.avatar FROM challenge_participants cp
           JOIN users u ON u.id=cp.user_id WHERE cp.challenge_id=?""", (cid,)
    ).fetchall()
    ranks = db.execute(
        """SELECT r.*, u.name as user_name, u.avatar as user_avatar FROM rankings r
           JOIN users u ON u.id=r.user_id WHERE r.challenge_id=? ORDER BY r.position""", (cid,)
    ).fetchall()
    d = row_to_dict(row)
    d["participants"] = [row_to_dict(p) for p in participants]
    d["rankings"] = [row_to_dict(r) for r in ranks]
    return d

@route("POST", "/api/challenges/create")
def create_challenge(req, **kw):
    uid = req._require_auth()
    if not uid:
        return
    body = req._read_body()
    name = body.get("name", "").strip()
    if not name:
        req._send(400, {"detail": "name obrigatório"})
        return

    invite_code = secrets.token_urlsafe(8)
    with get_db() as db:
        bet = body.get("bet_amount", 0)
        prize = body.get("prize_amount", 0)
        if prize <= 0:
            prize = 0  # Will be calculated as bet * participants if 0
        cur = db.execute(
            """INSERT INTO challenges (name, creator_id, duration_type, duration_days,
               bet_amount, prize_amount, invite_code, min_participants, max_participants, status)
               VALUES (?,?,?,?,?,?,?,?,?,'created')""",
            (name, uid,
             body.get("duration_type", "monthly"),
             body.get("duration_days", 30),
             bet,
             prize,
             invite_code,
             body.get("min_participants", 2),
             body.get("max_participants", 20)),
        )
        cid = cur.lastrowid
        db.execute(
            "INSERT INTO challenge_participants (challenge_id, user_id, payment_status) VALUES (?,?,'paid')",
            (cid, uid),
        )
        row = db.execute("SELECT * FROM challenges WHERE id=?", (cid,)).fetchone()
        req._send(201, _challenge_full(db, row))

@route("POST", "/api/challenges/join")
def join_challenge(req, **kw):
    uid = req._require_auth()
    if not uid:
        return
    body = req._read_body()
    code = body.get("invite_code", "")
    with get_db() as db:
        ch = db.execute("SELECT * FROM challenges WHERE invite_code=?", (code,)).fetchone()
        if not ch:
            req._send(404, {"detail": "Código de convite inválido"})
            return
        if ch["status"] not in ("created", "active"):
            req._send(400, {"detail": "Desafio não aceita mais participantes"})
            return
        cnt = db.execute(
            "SELECT COUNT(*) as c FROM challenge_participants WHERE challenge_id=?", (ch["id"],)
        ).fetchone()["c"]
        if cnt >= ch["max_participants"]:
            req._send(400, {"detail": "Desafio lotado"})
            return
        if db.execute(
            "SELECT id FROM challenge_participants WHERE challenge_id=? AND user_id=?", (ch["id"], uid)
        ).fetchone():
            req._send(409, {"detail": "Você já participa deste desafio"})
            return
        db.execute(
            "INSERT INTO challenge_participants (challenge_id, user_id, payment_status) VALUES (?,?,'paid')",
            (ch["id"], uid),
        )
        row = db.execute("SELECT * FROM challenges WHERE id=?", (ch["id"],)).fetchone()
        req._send(200, _challenge_full(db, row))

@route("GET", "/api/challenges/my")
def my_challenges(req, **kw):
    uid = req._require_auth()
    if not uid:
        return
    with get_db() as db:
        rows = db.execute(
            """SELECT c.* FROM challenges c
               JOIN challenge_participants cp ON cp.challenge_id=c.id
               WHERE cp.user_id=? ORDER BY c.created_at DESC""", (uid,)
        ).fetchall()
        req._send(200, [_challenge_full(db, r) for r in rows])

@route("GET", "/api/challenges/{challenge_id}")
def get_challenge(req, params, **kw):
    uid = req._require_auth()
    if not uid:
        return
    cid = int(params["challenge_id"])
    with get_db() as db:
        row = db.execute("SELECT * FROM challenges WHERE id=?", (cid,)).fetchone()
        if not row:
            req._send(404, {"detail": "Desafio não encontrado"})
            return
        req._send(200, _challenge_full(db, row))

@route("POST", "/api/challenges/{challenge_id}/start")
def start_challenge(req, params, **kw):
    uid = req._require_auth()
    if not uid:
        return
    cid = int(params["challenge_id"])
    with get_db() as db:
        ch = db.execute("SELECT * FROM challenges WHERE id=?", (cid,)).fetchone()
        if not ch:
            req._send(404, {"detail": "Desafio não encontrado"})
            return
        if ch["creator_id"] != uid:
            req._send(403, {"detail": "Apenas o criador pode iniciar"})
            return
        if ch["status"] != "created":
            req._send(400, {"detail": "Desafio já iniciado ou finalizado"})
            return
        cnt = db.execute(
            "SELECT COUNT(*) as c FROM challenge_participants WHERE challenge_id=?", (cid,)
        ).fetchone()["c"]
        if cnt < ch["min_participants"]:
            req._send(400, {"detail": f"Mínimo de {ch['min_participants']} participantes"})
            return

        start = date.today().isoformat()
        end = (date.today() + timedelta(days=ch["duration_days"])).isoformat()
        db.execute(
            "UPDATE challenges SET status='active', start_date=?, end_date=? WHERE id=?",
            (start, end, cid),
        )
        parts = db.execute(
            "SELECT user_id FROM challenge_participants WHERE challenge_id=?", (cid,)
        ).fetchall()
        for i, p in enumerate(parts):
            db.execute(
                """INSERT OR REPLACE INTO rankings (challenge_id, user_id, total_cigarettes, position)
                   VALUES (?,?,0,?)""", (cid, p["user_id"], i + 1)
            )
        row = db.execute("SELECT * FROM challenges WHERE id=?", (cid,)).fetchone()
        req._send(200, _challenge_full(db, row))

@route("POST", "/api/challenges/{challenge_id}/finish")
def finish_challenge(req, params, **kw):
    uid = req._require_auth()
    if not uid:
        return
    cid = int(params["challenge_id"])
    with get_db() as db:
        ch = db.execute("SELECT * FROM challenges WHERE id=?", (cid,)).fetchone()
        if not ch:
            req._send(404, {"detail": "Desafio não encontrado"})
            return
        if ch["creator_id"] != uid:
            req._send(403, {"detail": "Apenas o criador pode finalizar"})
            return
        if ch["status"] != "active":
            req._send(400, {"detail": "Desafio não está ativo"})
            return
        db.execute("UPDATE challenges SET status='finished' WHERE id=?", (cid,))
        winner = db.execute(
            """SELECT user_id, total_cigarettes FROM rankings
               WHERE challenge_id=? ORDER BY total_cigarettes ASC LIMIT 1""", (cid,)
        ).fetchone()
        if winner and (ch["bet_amount"] > 0 or ch["prize_amount"] > 0):
            pcnt = db.execute(
                "SELECT COUNT(*) as c FROM challenge_participants WHERE challenge_id=?", (cid,)
            ).fetchone()["c"]
            prize_total = ch["prize_amount"] if ch["prize_amount"] > 0 else ch["bet_amount"] * pcnt
            db.execute(
                "INSERT INTO transactions (challenge_id, user_id, amount, type, status) VALUES (?,?,?,'prize','completed')",
                (cid, winner["user_id"], prize_total),
            )
        row = db.execute("SELECT * FROM challenges WHERE id=?", (cid,)).fetchone()
        req._send(200, _challenge_full(db, row))


# ═══════════════════════════════════════════════════════════
# Routes: Rankings
# ═══════════════════════════════════════════════════════════

def _recalculate(db, cid):
    ch = db.execute("SELECT * FROM challenges WHERE id=?", (cid,)).fetchone()
    if not ch or ch["status"] != "active":
        return
    parts = db.execute(
        "SELECT user_id FROM challenge_participants WHERE challenge_id=?", (cid,)
    ).fetchall()
    totals = []
    for p in parts:
        r = db.execute(
            "SELECT COALESCE(SUM(cigarettes_count),0) as t FROM consumption_logs WHERE user_id=? AND date>=? AND date<=?",
            (p["user_id"], ch["start_date"], ch["end_date"]),
        ).fetchone()
        totals.append((p["user_id"], r["t"]))
    totals.sort(key=lambda x: x[1])
    for pos, (u, t) in enumerate(totals, 1):
        db.execute(
            """INSERT INTO rankings (challenge_id, user_id, total_cigarettes, position, updated_at)
               VALUES (?,?,?,?,datetime('now'))
               ON CONFLICT(challenge_id, user_id)
               DO UPDATE SET total_cigarettes=?, position=?, updated_at=datetime('now')""",
            (cid, u, t, pos, t, pos),
        )

@route("GET", "/api/rankings/{challenge_id}")
def get_rankings(req, params, **kw):
    uid = req._require_auth()
    if not uid:
        return
    cid = int(params["challenge_id"])
    with get_db() as db:
        ch = db.execute("SELECT * FROM challenges WHERE id=?", (cid,)).fetchone()
        if not ch:
            req._send(404, {"detail": "Desafio não encontrado"})
            return
        if ch["status"] == "active":
            _recalculate(db, cid)
        rows = db.execute(
            """SELECT r.*, u.name as user_name, u.avatar as user_avatar FROM rankings r
               JOIN users u ON u.id=r.user_id WHERE r.challenge_id=? ORDER BY r.position""", (cid,)
        ).fetchall()
        days_remaining = None
        if ch["end_date"]:
            end = date.fromisoformat(ch["end_date"])
            days_remaining = max(0, (end - date.today()).days)
        pcnt = db.execute(
            "SELECT COUNT(*) as c FROM challenge_participants WHERE challenge_id=?", (cid,)
        ).fetchone()["c"]
        req._send(200, {
            "challenge_id": cid,
            "challenge_name": ch["name"],
            "entries": [row_to_dict(r) for r in rows],
            "days_remaining": days_remaining,
            "prize_pool": ch["prize_amount"] if ch["prize_amount"] > 0 else ch["bet_amount"] * pcnt,
        })


# ═══════════════════════════════════════════════════════════
# Routes: Messages & Feed
# ═══════════════════════════════════════════════════════════

@route("POST", "/api/challenges/{challenge_id}/messages")
def post_message(req, params, **kw):
    uid = req._require_auth()
    if not uid:
        return
    cid = int(params["challenge_id"])
    body = req._read_body()
    content = body.get("content", "").strip()
    msg_type = body.get("type", "message")

    if not content or len(content) > 500:
        req._send(400, {"detail": "Mensagem deve ter entre 1 e 500 caracteres"})
        return

    with get_db() as db:
        # Verify user is a participant
        part = db.execute(
            "SELECT id FROM challenge_participants WHERE challenge_id=? AND user_id=?", (cid, uid)
        ).fetchone()
        if not part:
            req._send(403, {"detail": "Você não participa deste desafio"})
            return
        cur = db.execute(
            "INSERT INTO messages (challenge_id, user_id, content, type) VALUES (?,?,?,?)",
            (cid, uid, content, msg_type),
        )
        msg = db.execute("SELECT * FROM messages WHERE id=?", (cur.lastrowid,)).fetchone()
        user = db.execute("SELECT name, avatar FROM users WHERE id=?", (uid,)).fetchone()
    d = row_to_dict(msg)
    d["user_name"] = user["name"]
    d["user_avatar"] = user["avatar"]
    req._send(201, d)

@route("GET", "/api/challenges/{challenge_id}/messages")
def get_messages(req, params, query, **kw):
    uid = req._require_auth()
    if not uid:
        return
    cid = int(params["challenge_id"])
    limit = int(query.get("limit", [50])[0])
    with get_db() as db:
        rows = db.execute(
            """SELECT m.*, u.name as user_name, u.avatar as user_avatar
               FROM messages m JOIN users u ON u.id=m.user_id
               WHERE m.challenge_id=? ORDER BY m.created_at DESC LIMIT ?""",
            (cid, limit),
        ).fetchall()
    req._send(200, [row_to_dict(r) for r in rows])

@route("GET", "/api/challenges/{challenge_id}/feed")
def get_feed(req, params, query, **kw):
    uid = req._require_auth()
    if not uid:
        return
    cid = int(params["challenge_id"])
    with get_db() as db:
        ch = db.execute("SELECT * FROM challenges WHERE id=?", (cid,)).fetchone()
        if not ch:
            req._send(404, {"detail": "Desafio não encontrado"})
            return

        feed = []
        # Recent consumption logs from participants
        start = ch["start_date"] or date.today().isoformat()
        logs = db.execute(
            """SELECT cl.*, u.name, u.avatar FROM consumption_logs cl
               JOIN challenge_participants cp ON cp.user_id=cl.user_id AND cp.challenge_id=?
               JOIN users u ON u.id=cl.user_id
               WHERE cl.date>=? ORDER BY cl.updated_at DESC LIMIT 20""",
            (cid, start),
        ).fetchall()
        for log in logs:
            count = log["cigarettes_count"]
            if count == 0:
                text = "registrou 0 cigarros! 🎉"
            elif count <= 2:
                text = f"fumou apenas {count} cigarros 💪"
            else:
                text = f"registrou {count} cigarros"
            feed.append({
                "type": "activity",
                "user_name": log["name"],
                "user_avatar": log["avatar"],
                "user_id": log["user_id"],
                "text": text,
                "date": log["date"],
                "timestamp": log["updated_at"],
            })

        # Messages
        msgs = db.execute(
            """SELECT m.*, u.name, u.avatar FROM messages m
               JOIN users u ON u.id=m.user_id
               WHERE m.challenge_id=? ORDER BY m.created_at DESC LIMIT 20""",
            (cid,),
        ).fetchall()
        for m in msgs:
            feed.append({
                "type": "message",
                "user_name": m["name"],
                "user_avatar": m["avatar"],
                "user_id": m["user_id"],
                "text": m["content"],
                "timestamp": m["created_at"],
            })

        # Sort by timestamp desc
        feed.sort(key=lambda x: x.get("timestamp", ""), reverse=True)

    req._send(200, feed[:30])


# ═══════════════════════════════════════════════════════════
# Routes: Stats
# ═══════════════════════════════════════════════════════════

@route("GET", "/api/stats/me")
def get_stats(req, **kw):
    uid = req._require_auth()
    if not uid:
        return
    with get_db() as db:
        agg = db.execute(
            """SELECT COUNT(*) as total_days, COALESCE(SUM(cigarettes_count),0) as total_cigs,
               COALESCE(AVG(cigarettes_count),0) as avg_day,
               COALESCE(MIN(cigarettes_count),0) as best, COALESCE(MAX(cigarettes_count),0) as worst
               FROM consumption_logs WHERE user_id=?""", (uid,)
        ).fetchone()

        logs = db.execute(
            "SELECT date, cigarettes_count FROM consumption_logs WHERE user_id=? ORDER BY date DESC",
            (uid,),
        ).fetchall()

        current_streak = 0
        longest_streak = 0
        streak = 0
        prev = None
        for log in logs:
            d = date.fromisoformat(log["date"])
            if prev is None or (prev - d).days == 1:
                streak += 1
            else:
                streak = 1
            longest_streak = max(longest_streak, streak)
            prev = d
        if logs:
            most_recent = date.fromisoformat(logs[0]["date"])
            if (date.today() - most_recent).days <= 1:
                current_streak = streak
            else:
                current_streak = 0

        total_days = agg["total_days"]
        total_cigs = agg["total_cigs"]
        avoided = max(0, BASELINE_PER_DAY * total_days - total_cigs)
        money = round(avoided * CIGARETTE_PRICE_BRL, 2)

        won = db.execute(
            """SELECT COUNT(*) as c FROM rankings r JOIN challenges ch ON ch.id=r.challenge_id
               WHERE r.user_id=? AND r.position=1 AND ch.status='finished'""", (uid,)
        ).fetchone()["c"]
        total_ch = db.execute(
            "SELECT COUNT(*) as c FROM challenge_participants WHERE user_id=?", (uid,)
        ).fetchone()["c"]

        weekly = db.execute(
            """SELECT strftime('%W', date) as week, SUM(cigarettes_count) as total,
               AVG(cigarettes_count) as avg, COUNT(*) as days
               FROM consumption_logs WHERE user_id=? AND date>=date('now','-28 days')
               GROUP BY week ORDER BY week""", (uid,)
        ).fetchall()

    req._send(200, {
        "total_days_logged": total_days,
        "total_cigarettes": total_cigs,
        "avg_per_day": round(agg["avg_day"], 1),
        "best_day": agg["best"],
        "worst_day": agg["worst"],
        "current_streak": current_streak,
        "longest_streak": longest_streak,
        "money_saved": money,
        "challenges_won": won,
        "challenges_total": total_ch,
        "weekly_data": [row_to_dict(w) for w in weekly],
    })


# ═══════════════════════════════════════════════════════════
# Seed
# ═══════════════════════════════════════════════════════════

def seed_demo_data():
    """Populate DB with demo data if empty."""
    import random
    with get_db() as db:
        if db.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"] > 0:
            return False

        users = [
            ("joao@demo.com",   "João Silva",     "🧑"),
            ("marcos@demo.com", "Marcos Oliveira", "👨"),
            ("julia@demo.com",  "Julia Santos",    "👩"),
            ("pedro@demo.com",  "Pedro Costa",     "🧔"),
            ("ana@demo.com",    "Ana Souza",       "👧"),
        ]
        pw = hash_password("123456")
        uids = []
        for email, name, avatar in users:
            cur = db.execute(
                "INSERT INTO users (email, name, password_hash, avatar) VALUES (?,?,?,?)",
                (email, name, pw, avatar),
            )
            uids.append(cur.lastrowid)

        # 30 days of consumption
        today = date.today()
        ranges = [(2,6),(3,8),(4,7),(5,9),(6,10)]
        for idx, uid in enumerate(uids):
            lo, hi = ranges[idx]
            for offset in range(30, 0, -1):
                d = today - timedelta(days=offset)
                if idx == 0:
                    progress = 1 - (offset / 40)
                    count = max(0, random.randint(lo, hi) - int(progress * 3))
                else:
                    count = random.randint(lo, hi)
                db.execute(
                    "INSERT INTO consumption_logs (user_id, cigarettes_count, date) VALUES (?,?,?)",
                    (uid, count, d.isoformat()),
                )

        # Active challenge
        code1 = secrets.token_urlsafe(8)
        start = (today - timedelta(days=7)).isoformat()
        end = (today + timedelta(days=23)).isoformat()
        cur = db.execute(
            """INSERT INTO challenges (name, creator_id, duration_type, duration_days, bet_amount,
               start_date, end_date, status, invite_code) VALUES (?,?,?,?,?,?,?,?,?)""",
            ("Equipe Saúde", uids[0], "monthly", 30, 50, start, end, "active", code1),
        )
        cid = cur.lastrowid
        totals = []
        for uid in uids:
            db.execute(
                "INSERT INTO challenge_participants (challenge_id, user_id, payment_status) VALUES (?,?,'paid')",
                (cid, uid),
            )
            t = db.execute(
                "SELECT COALESCE(SUM(cigarettes_count),0) as t FROM consumption_logs WHERE user_id=? AND date>=? AND date<=?",
                (uid, start, end),
            ).fetchone()["t"]
            totals.append((uid, t))
        totals.sort(key=lambda x: x[1])
        for pos, (uid, t) in enumerate(totals, 1):
            db.execute(
                "INSERT INTO rankings (challenge_id, user_id, total_cigarettes, position) VALUES (?,?,?,?)",
                (cid, uid, t, pos),
            )

        # Finished challenge
        code2 = secrets.token_urlsafe(8)
        cur = db.execute(
            """INSERT INTO challenges (name, creator_id, duration_type, duration_days, bet_amount,
               start_date, end_date, status, invite_code) VALUES (?,?,?,?,?,?,?,?,?)""",
            ("Amigos Fit", uids[0], "monthly", 30, 50,
             (today - timedelta(days=60)).isoformat(),
             (today - timedelta(days=30)).isoformat(),
             "finished", code2),
        )
        old_cid = cur.lastrowid
        for i, uid in enumerate(uids[:4]):
            db.execute(
                "INSERT INTO challenge_participants (challenge_id, user_id, payment_status) VALUES (?,?,'paid')",
                (old_cid, uid),
            )
            db.execute(
                "INSERT INTO rankings (challenge_id, user_id, total_cigarettes, position) VALUES (?,?,?,?)",
                (old_cid, uid, 20 + i * 12, i + 1),
            )
        db.execute(
            "INSERT INTO transactions (challenge_id, user_id, amount, type, status) VALUES (?,?,200,'prize','completed')",
            (old_cid, uids[0]),
        )
    return True


# ═══════════════════════════════════════════════════════════
# Game: STOP! Multiplayer — In-memory state
# ═══════════════════════════════════════════════════════════

_game_lock = threading.Lock()
_rooms: dict = {}          # code -> room dict
_sse_queues: dict = {}     # code -> list[queue.Queue]

GAME_CATEGORIES = ["Nome", "Animal", "Cidade", "Fruta", "Objeto", "Cor"]
GAME_LETTERS    = list("BCDFGHJLMNPRSTV")
GAME_TIMER      = 90

def _room_code() -> str:
    return "".join(_random.choices("BCDFGHJLMNPRSTV", k=4))

def _broadcast(code: str, data: dict):
    payload = f"event: update\ndata: {json.dumps(data, ensure_ascii=False, default=str)}\n\n"
    with _game_lock:
        queues = list(_sse_queues.get(code, []))
    for q in queues:
        try:
            q.put_nowait(payload)
        except queue.Full:
            pass

def _room_view(room: dict) -> dict:
    return {k: v for k, v in room.items() if k != "_timer"}

def _score_round(room: dict):
    categories = room["categories"]
    answers = room["answers"]
    scores = {pid: 0 for pid in answers}
    for cat in categories:
        cat_answers = {pid: (ans.get(cat) or "").strip().upper() for pid, ans in answers.items()}
        counts: dict = {}
        for a in cat_answers.values():
            if a:
                counts[a] = counts.get(a, 0) + 1
        for pid, a in cat_answers.items():
            if a:
                scores[pid] += 10 if counts[a] == 1 else 5
    room["round_scores"] = scores
    for player in room["players"]:
        player["score"] += scores.get(player["id"], 0)

def _schedule_timer(code: str, delay: int):
    def _auto_stop():
        time.sleep(delay)
        with _game_lock:
            room = _rooms.get(code)
            if not room or room["state"] != "playing":
                return
            room["state"] = "scoring"
            room["stopped_by"] = "timer"
            _score_round(room)
            view = _room_view(room)
        _broadcast(code, view)
    t = threading.Thread(target=_auto_stop, daemon=True)
    t.start()


# ── Game routes ───────────────────────────────────────────

@route("POST", "/api/game/rooms")
def game_create_room(req, **kw):
    body = req._read_body()
    name = (body.get("name") or "").strip()[:30]
    avatar = (body.get("avatar") or "😀")
    if not name:
        req._send(400, {"detail": "Nome é obrigatório"}); return
    player_id = secrets.token_hex(8)
    with _game_lock:
        code = _room_code()
        while code in _rooms:
            code = _room_code()
        player = {"id": player_id, "name": name, "avatar": avatar, "score": 0, "online": True}
        room = {
            "code": code, "host": player_id, "state": "lobby",
            "players": [player], "round": 0, "max_rounds": 5,
            "letter": None, "categories": GAME_CATEGORIES, "timer": GAME_TIMER,
            "round_start": None, "stopped_by": None, "answers": {}, "round_scores": {},
        }
        _rooms[code] = room
    req._send(200, {"player_id": player_id, "room": _room_view(room)})

@route("POST", "/api/game/rooms/{code}/join")
def game_join_room(req, params, **kw):
    code = params["code"].upper()
    body = req._read_body()
    name = (body.get("name") or "").strip()[:30]
    avatar = (body.get("avatar") or "😀")
    if not name:
        req._send(400, {"detail": "Nome é obrigatório"}); return
    with _game_lock:
        room = _rooms.get(code)
        if not room:
            req._send(404, {"detail": "Sala não encontrada"}); return
        if room["state"] != "lobby":
            req._send(400, {"detail": "Jogo já começou"}); return
        if len(room["players"]) >= 10:
            req._send(400, {"detail": "Sala cheia"}); return
        player_id = secrets.token_hex(8)
        player = {"id": player_id, "name": name, "avatar": avatar, "score": 0, "online": True}
        room["players"].append(player)
        view = _room_view(room)
    _broadcast(code, view)
    req._send(200, {"player_id": player_id, "room": view})

@route("GET", "/api/game/rooms/{code}")
def game_get_room(req, params, **kw):
    code = params["code"].upper()
    with _game_lock:
        room = _rooms.get(code)
        if not room:
            req._send(404, {"detail": "Sala não encontrada"}); return
        view = _room_view(room)
    req._send(200, view)

@route("POST", "/api/game/rooms/{code}/start")
def game_start(req, params, **kw):
    code = params["code"].upper()
    body = req._read_body()
    player_id = body.get("player_id")
    with _game_lock:
        room = _rooms.get(code)
        if not room:
            req._send(404, {"detail": "Sala não encontrada"}); return
        if room["host"] != player_id:
            req._send(403, {"detail": "Apenas o host pode iniciar"}); return
        if room["state"] != "lobby":
            req._send(400, {"detail": "Jogo já iniciado"}); return
        if len(room["players"]) < 2:
            req._send(400, {"detail": "Precisa de pelo menos 2 jogadores"}); return
        room.update({"round": 1, "state": "playing",
                     "letter": _random.choice(GAME_LETTERS),
                     "round_start": time.time(), "stopped_by": None,
                     "answers": {}, "round_scores": {}})
        view = _room_view(room)
    _broadcast(code, view)
    _schedule_timer(code, GAME_TIMER)
    req._send(200, view)

@route("POST", "/api/game/rooms/{code}/stop")
def game_stop(req, params, **kw):
    code = params["code"].upper()
    body = req._read_body()
    player_id = body.get("player_id")
    answers = body.get("answers", {})
    with _game_lock:
        room = _rooms.get(code)
        if not room:
            req._send(404, {"detail": "Sala não encontrada"}); return
        if room["state"] != "playing":
            req._send(400, {"detail": "Rodada não está em andamento"}); return
        room["state"] = "scoring"
        room["stopped_by"] = player_id
        if player_id and answers:
            room["answers"][player_id] = answers
        _score_round(room)
        view = _room_view(room)
    _broadcast(code, view)
    req._send(200, view)

@route("POST", "/api/game/rooms/{code}/answers")
def game_answers(req, params, **kw):
    code = params["code"].upper()
    body = req._read_body()
    player_id = body.get("player_id")
    answers = body.get("answers", {})
    with _game_lock:
        room = _rooms.get(code)
        if not room:
            req._send(404, {"detail": "Sala não encontrada"}); return
        if room["state"] in ("playing", "scoring") and player_id:
            room["answers"][player_id] = answers
        view = _room_view(room)
    req._send(200, view)

@route("POST", "/api/game/rooms/{code}/next")
def game_next(req, params, **kw):
    code = params["code"].upper()
    body = req._read_body()
    player_id = body.get("player_id")
    with _game_lock:
        room = _rooms.get(code)
        if not room:
            req._send(404, {"detail": "Sala não encontrada"}); return
        if room["host"] != player_id:
            req._send(403, {"detail": "Apenas o host pode continuar"}); return
        if room["round"] >= room["max_rounds"]:
            room["state"] = "finished"
        else:
            room.update({"round": room["round"] + 1, "state": "playing",
                         "letter": _random.choice(GAME_LETTERS),
                         "round_start": time.time(), "stopped_by": None,
                         "answers": {}, "round_scores": {}})
        view = _room_view(room)
    _broadcast(code, view)
    if room["state"] == "playing":
        _schedule_timer(code, GAME_TIMER)
    req._send(200, view)

@route("GET", "/api/game/events/{code}/{player_id}")
def game_sse(req, params, **kw):
    code = params["code"].upper()
    player_id = params["player_id"]
    with _game_lock:
        room = _rooms.get(code)
        if not room:
            req._send(404, {"detail": "Sala não encontrada"}); return
        # Mark player online
        for p in room["players"]:
            if p["id"] == player_id:
                p["online"] = True
                break
        view = _room_view(room)

    q: queue.Queue = queue.Queue(maxsize=50)
    with _game_lock:
        _sse_queues.setdefault(code, []).append(q)

    req.send_response(200)
    req.send_header("Content-Type", "text/event-stream")
    req.send_header("Cache-Control", "no-cache")
    req.send_header("Access-Control-Allow-Origin", "*")
    req.send_header("X-Accel-Buffering", "no")
    req.end_headers()
    try:
        # Send initial state immediately
        initial = f"event: update\ndata: {json.dumps(view, ensure_ascii=False, default=str)}\n\n"
        req.wfile.write(initial.encode())
        req.wfile.flush()
        while True:
            try:
                msg = q.get(timeout=25)
                req.wfile.write(msg.encode())
                req.wfile.flush()
            except queue.Empty:
                req.wfile.write(b": ping\n\n")
                req.wfile.flush()
    except (BrokenPipeError, ConnectionResetError, OSError):
        pass
    finally:
        with _game_lock:
            lst = _sse_queues.get(code, [])
            if q in lst:
                lst.remove(q)
            room = _rooms.get(code)
            if room:
                for p in room["players"]:
                    if p["id"] == player_id:
                        p["online"] = False
                        break


# ═══════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════

if __name__ == "__main__":
    import random
    import sys, io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

    print()
    print("┌──────────────────────────────────────┐")
    print("│  🚭  Stop Smoke API v1.0                │")
    print("│  Zero dependencies — stdlib only      │")
    print("└──────────────────────────────────────┘")
    print()

    init_db()
    print(f"📦 Database: {os.path.abspath(DB_PATH)}")

    if seed_demo_data():
        print("🌱 Demo data seeded!")
        print()
        print("  Login credentials (password: 123456):")
        print("  ├── joao@demo.com")
        print("  ├── marcos@demo.com")
        print("  ├── julia@demo.com")
        print("  ├── pedro@demo.com")
        print("  └── ana@demo.com")
    else:
        print("📊 Database already has data")

    print()
    print(f"🚀 Server running at http://localhost:{PORT}")
    print(f"🎮 STOP! game at     http://localhost:{PORT}/game")
    print(f"📄 API docs at      http://localhost:{PORT}/api/docs")
    print(f"❤️  Health check at  http://localhost:{PORT}/api/health")
    print()
    print("Press Ctrl+C to stop")
    print("─" * 42)

    class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
        daemon_threads = True

    server = ThreadingHTTPServer((HOST, PORT), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n👋 Server stopped")
        server.server_close()
