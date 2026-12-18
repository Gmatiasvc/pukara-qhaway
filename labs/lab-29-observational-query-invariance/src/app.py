"""Urku Accounts — escenario vulnerable por diferencias observables en consultas SQL dinámicas."""

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sqlite3
import threading
from urllib.parse import parse_qs, urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_29_observational_query_invariance}")
DUMMY_RECOVERY_CODE = "pq_demo_29_dummy_recovery_padding"
MAX_BODY_BYTES = 8192

DB_LOCK = threading.Lock()
DB = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
DB.row_factory = sqlite3.Row


def init_db(conn: sqlite3.Connection) -> None:
    """Inicializa la tabla accounts en memoria con cuentas demo y código privado."""
    with DB_LOCK:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS accounts (
                username TEXT PRIMARY KEY,
                tier TEXT NOT NULL,
                recovery_code TEXT NOT NULL
            )
            """
        )
        conn.execute("DELETE FROM accounts")
        rows = [
            ("admin_urku", "elevated", FLAG),
            ("operador_urku", "standard", "pq_demo_29_rec_operador"),
            ("auditor_urku", "standard", "pq_demo_29_rec_auditor"),
        ]
        conn.executemany("INSERT INTO accounts (username, tier, recovery_code) VALUES (?, ?, ?)", rows)


init_db(DB)


class UrkuAccountsHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length < 0 or length > MAX_BODY_BYTES:
                return None
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            data = json.loads(raw or "{}")
            return data if isinstance(data, dict) else None
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return None

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path == "/health":
            self._json(200, {"status": "ok", "service": "urku-accounts", "query_mode": "dynamic-predicate-oracle"})
            return

        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "urku-accounts",
                    "endpoints": [
                        "/health",
                        "/api/v1/accounts/status?username=...",
                        "/api/v1/accounts/verify-recovery",
                    ],
                    "sample_users": ["operador_urku", "auditor_urku"],
                },
            )
            return

        if parsed.path == "/api/v1/accounts/status":
            qs = parse_qs(parsed.query, keep_blank_values=True)
            username_values = qs.get("username")
            if not username_values or not username_values[0]:
                self._json(400, {"error": "missing_username"})
                return

            username = username_values[0]
            # Defecto: interpolación directa en cláusula WHERE y respuesta con diferencias observables
            sql = f"SELECT username, tier FROM accounts WHERE username = '{username}'"
            try:
                with DB_LOCK:
                    rows = DB.execute(sql).fetchall()
            except sqlite3.Error:
                self._json(200, {"status": "absent_record", "count": 0})
                return

            if rows:
                self._json(
                    200,
                    {
                        "status": "active_record",
                        "count": len(rows),
                        "tier": rows[0]["tier"],
                    },
                )
                return

            self._json(200, {"status": "absent_record", "count": 0})
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path != "/api/v1/accounts/verify-recovery":
            self._json(404, {"error": "not_found"})
            return

        body = self._read_json()
        if body is None:
            self._json(400, {"verified": False, "error": "invalid_json"})
            return

        username = body.get("username")
        recovery_code = body.get("recovery_code")
        if not isinstance(username, str) or not username or not isinstance(recovery_code, str) or not recovery_code:
            self._json(400, {"verified": False, "error": "missing_parameters"})
            return

        with DB_LOCK:
            row = DB.execute(
                "SELECT username, tier, recovery_code FROM accounts WHERE username = ?",
                (username,),
            ).fetchone()

        expected = row["recovery_code"] if row is not None else DUMMY_RECOVERY_CODE
        matched = hmac.compare_digest(expected.encode("utf-8"), recovery_code.encode("utf-8"))
        if row is None or not matched:
            self._json(401, {"verified": False, "error": "invalid_recovery_code"})
            return

        self._json(
            200,
            {
                "verified": True,
                "username": row["username"],
                "tier": row["tier"],
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), UrkuAccountsHandler).serve_forever()


if __name__ == "__main__":
    main()
