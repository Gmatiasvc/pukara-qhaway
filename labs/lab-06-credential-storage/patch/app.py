"""Pachakamaq HR Auth endurecido — scrypt con sal única de 16 bytes por cuenta."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import sqlite3

TOKENS: dict[str, tuple[str, str]] = {}
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.row_factory = sqlite3.Row


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt_bytes = salt or os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt_bytes, n=16384, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${base64.b64encode(salt_bytes).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, encoded: str) -> bool:
    _, n_s, r_s, p_s, salt_b64, dk_b64 = encoded.split("$")
    salt = base64.b64decode(salt_b64)
    expected = base64.b64decode(dk_b64)
    candidate = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=int(n_s), r=int(r_s), p=int(p_s), dklen=len(expected))
    return hmac.compare_digest(candidate, expected)


def init_db(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, role TEXT NOT NULL, pw_hash TEXT NOT NULL)")
    conn.execute("DELETE FROM users")
    users = [
        ("analista", "user", hash_password("pq_demo_welcome_2026")),
        ("svc_audit", "admin", hash_password("pq_demo_welcome_2026")),
    ]
    conn.executemany("INSERT INTO users VALUES (?, ?, ?)", users)
    conn.commit()


init_db(DB)


class PatchedAuthHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "kdf": "scrypt-salted"})
            return
        if self.path == "/api/v1/audit/secret":
            auth = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            ident = TOKENS.get(auth)
            if not ident or ident[1] != "admin":
                self._json(403, {"error": "admin_session_required"})
                return
            self._json(200, {"user": ident[0], "status": "hardened"})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/auth/login":
            self._json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        username = str(body.get("username", ""))
        password = str(body.get("password", ""))
        row = DB.execute("SELECT username, role, pw_hash FROM users WHERE username = ?", (username,)).fetchone()
        if not row or not verify_password(password, row["pw_hash"]):
            self._json(401, {"error": "invalid_credentials"})
            return
        tok = secrets.token_urlsafe(32)
        TOKENS[tok] = (row["username"], row["role"])
        self._json(200, {"token": tok, "role": row["role"]})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedAuthHandler).serve_forever()


if __name__ == "__main__":
    main()
