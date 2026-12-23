"""Console user store: SQLite users, PBKDF2 password hashing, signed sessions."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time

ROLES = ("admin", "operator", "auditor", "viewer")
PBKDF2_ITERATIONS = 600_000
SESSION_TTL_SECONDS = 8 * 3600
COOKIE_NAME = "mlp_session"


def hash_password(password: str, salt: bytes = None) -> tuple:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str, digest_hex: str) -> bool:
    salt = bytes.fromhex(salt_hex)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return hmac.compare_digest(digest.hex(), digest_hex)


class UserStore:
    def __init__(self, db_path, secret_key: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self.secret = secret_key.encode("utf-8")
        self._init_db()

    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    salt TEXT NOT NULL,
                    pw_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'viewer',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    synced_role TEXT,
                    created_at TEXT NOT NULL
                )""")

    # ------------------------------------------------------------- users
    def create_user(self, username, password, role):
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        salt_hex, digest_hex = hash_password(password)
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO users (username, salt, pw_hash, role, enabled, created_at) "
                "VALUES (?,?,?,?,1,?)",
                (username, salt_hex, digest_hex, role, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
            )

    def list_users(self):
        with self._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT id, username, role, enabled, synced_role, created_at FROM users ORDER BY username")]

    def get_user(self, username):
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            return dict(row) if row else None

    def authenticate(self, username, password):
        user = self.get_user(username)
        if not user or not user["enabled"]:
            return None
        if not verify_password(password, user["salt"], user["pw_hash"]):
            return None
        return user

    def set_enabled(self, username, enabled):
        with self._connect() as conn:
            conn.execute("UPDATE users SET enabled=? WHERE username=?", (1 if enabled else 0, username))

    def set_role(self, username, role):
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        with self._connect() as conn:
            conn.execute("UPDATE users SET role=?, synced_role=NULL WHERE username=?", (role, username))

    def set_synced_role(self, username, role):
        with self._connect() as conn:
            conn.execute("UPDATE users SET synced_role=? WHERE username=?", (role, username))

    def count_users(self):
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]

    # ----------------------------------------------------------- sessions
    def _sign(self, payload_b64: str) -> str:
        return hmac.new(self.secret, payload_b64.encode(), hashlib.sha256).hexdigest()

    def create_session(self, username, role) -> str:
        payload = base64.urlsafe_b64encode(json.dumps({
            "u": username, "r": role, "exp": int(time.time()) + SESSION_TTL_SECONDS,
        }).encode()).decode()
        return f"{payload}.{self._sign(payload)}"

    def read_session(self, cookie_value):
        """Returns {u, r} or None."""
        if not cookie_value or "." not in cookie_value:
            return None
        payload, sig = cookie_value.rsplit(".", 1)
        if not hmac.compare_digest(self._sign(payload), sig):
            return None
        try:
            data = json.loads(base64.urlsafe_b64decode(payload.encode()).decode())
        except Exception:
            return None
        if data.get("exp", 0) < time.time():
            return None
        user = self.get_user(data.get("u", ""))
        if not user or not user["enabled"]:
            return None
        # role from DB wins (role changes apply without re-login)
        return {"u": user["username"], "r": user["role"]}

    def csrf_token(self, session_cookie: str) -> str:
        """Derive a per-session anti-CSRF token bound to the HttpOnly session cookie."""
        if not session_cookie:
            return ""
        return hmac.new(self.secret, b"csrf:" + session_cookie.encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_csrf(self, session_cookie: str, token: str) -> bool:
        if not session_cookie or not token:
            return False
        expected = self.csrf_token(session_cookie)
        return hmac.compare_digest(expected, token)
