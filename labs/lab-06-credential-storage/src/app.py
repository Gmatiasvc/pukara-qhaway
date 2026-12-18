"""Pachakamaq HR Auth — escenario vulnerable sin sal única por usuario."""

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import sqlite3

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_06_unsalted_hash_collision_risk}")
TOKENS: dict[str, tuple[str, str]] = {}
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.row_factory = sqlite3.Row


def _unsalted_sha256(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def init_db(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, role TEXT NOT NULL, pw_hash TEXT NOT NULL)")
    conn.execute("DELETE FROM users")
    users = [
        ("analista", "user", _unsalted_sha256("pq_demo_welcome_2026")),
        ("svc_audit", "admin", _unsalted_sha256("pq_demo_welcome_2026")),
        ("operador", "user", _unsalted_sha256("pq_demo_ops_unique_99")),
    ]
    conn.executemany("INSERT INTO users VALUES (?, ?, ?)", users)
    conn.commit()


init_db(DB)


class AuthHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "kdf": "unsalted-sha256"})
            return
        if self.path == "/":
            self._json(200, {"service": "pachakamaq-hr-auth", "endpoints": ["/api/v1/auth/login", "/api/v1/auth/export-audit", "/api/v1/audit/secret"]})
            return
        if self.path == "/api/v1/auth/export-audit":
            rows = DB.execute("SELECT username, role, pw_hash FROM users ORDER BY username").fetchall()
            self._json(200, {"users": [{"username": r["username"], "role": r["role"], "password_hash": r["pw_hash"]} for r in rows]})
            return
        if self.path == "/api/v1/audit/secret":
            auth = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            ident = TOKENS.get(auth)
            if not ident or ident[1] != "admin":
                self._json(403, {"error": "admin_session_required"})
                return
            self._json(200, {"user": ident[0], "flag": FLAG})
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
        if not row or _unsalted_sha256(password) != row["pw_hash"]:
            self._json(401, {"error": "invalid_credentials"})
            return
        tok = secrets.token_urlsafe(16)
        TOKENS[tok] = (row["username"], row["role"])
        self._json(200, {"token": tok, "role": row["role"]})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), AuthHandler).serve_forever()


if __name__ == "__main__":
    main()
