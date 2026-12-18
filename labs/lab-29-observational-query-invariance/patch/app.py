"""Urku Accounts endurecido — validación estricta, parametrización y respuesta uniforme."""

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import sqlite3
import threading
from urllib.parse import parse_qs, urlsplit

USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,32}$")
DUMMY_RECOVERY_CODE = "pq_demo_29_dummy_recovery_padding"
MAX_BODY_BYTES = 8192
MAX_RECOVERY_LEN = 128

DB_LOCK = threading.Lock()
DB = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
DB.row_factory = sqlite3.Row


def init_db(conn: sqlite3.Connection) -> None:
    """Inicializa la tabla accounts con registros sintéticos aislados."""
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
            ("admin_urku", "elevated", "pq_demo_29_rec_admin_isolated"),
            ("operador_urku", "standard", "pq_demo_29_rec_operador"),
            ("auditor_urku", "standard", "pq_demo_29_rec_auditor"),
        ]
        conn.executemany("INSERT INTO accounts (username, tier, recovery_code) VALUES (?, ?, ?)", rows)


init_db(DB)


def validate_username(raw_username: object) -> str:
    """Valida que username sea una cadena escalar conforme a ^[a-z0-9._-]{3,32}$."""
    if not isinstance(raw_username, str) or not USERNAME_RE.fullmatch(raw_username):
        raise ValueError("invalid_username")
    return raw_username


def lookup_public_status(raw_username: object, conn: sqlite3.Connection = DB) -> dict:
    """Consulta parametrizada sobre columnas públicas con estructura y longitud uniformes."""
    username = validate_username(raw_username)
    with DB_LOCK:
        row = conn.execute(
            "SELECT username, tier FROM accounts WHERE username = ?",
            (username,),
        ).fetchone()

    is_active = row is not None and row["username"] == username
    return {
        "status": "active_record" if is_active else "absent_record",
        "tier": row["tier"] if is_active else "unlisted",
        "policy": "observational-query-invariance",
    }


def verify_recovery_strict(raw_username: object, raw_code: object, conn: sqlite3.Connection = DB) -> tuple[int, dict]:
    """Verifica recovery_code con consulta parametrizada y comparación HMAC constante."""
    try:
        username = validate_username(raw_username)
    except ValueError:
        return 400, {"verified": False, "error": "invalid_username"}

    if not isinstance(raw_code, str) or not raw_code or len(raw_code) > MAX_RECOVERY_LEN or "\x00" in raw_code:
        return 400, {"verified": False, "error": "invalid_recovery_format"}

    with DB_LOCK:
        row = conn.execute(
            "SELECT username, tier, recovery_code FROM accounts WHERE username = ?",
            (username,),
        ).fetchone()

    expected = row["recovery_code"] if row is not None else DUMMY_RECOVERY_CODE
    matched = hmac.compare_digest(expected.encode("utf-8"), raw_code.encode("utf-8"))
    if row is None or not matched:
        return 401, {"verified": False, "error": "invalid_recovery_code"}

    return 200, {
        "verified": True,
        "username": row["username"],
        "tier": row["tier"],
        "policy": "observational-query-invariance",
    }


class PatchedUrkuAccountsHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "urku-accounts", "query_mode": "parameterized-observational-invariance"})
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
                    "username_pattern": USERNAME_RE.pattern,
                    "policy": "observational-query-invariance",
                },
            )
            return

        if parsed.path == "/api/v1/accounts/status":
            qs = parse_qs(parsed.query, keep_blank_values=True)
            username_values = qs.get("username")
            if not username_values or len(username_values) != 1:
                self._json(400, {"error": "invalid_username"})
                return
            try:
                payload = lookup_public_status(username_values[0])
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
                return
            self._json(200, payload)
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

        status, payload = verify_recovery_strict(body.get("username"), body.get("recovery_code"))
        self._json(status, payload)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedUrkuAccountsHandler).serve_forever()


if __name__ == "__main__":
    main()
