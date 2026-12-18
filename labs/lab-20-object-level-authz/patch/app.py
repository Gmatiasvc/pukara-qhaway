"""Kuntur Billing endurecido — UUIDv4, consulta filtrada por (id, tenant_id) y 404 uniforme."""

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import secrets
import sqlite3
import threading
import uuid

DB_LOCK = threading.Lock()
DB = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
DB.row_factory = sqlite3.Row

USERS = {
    "user_a": {"password": "pq_demo_20_kuntur_a", "tenant_id": "tenant_a"},
    "user_b": {"password": "pq_demo_20_kuntur_b_priv", "tenant_id": "tenant_b"},
}
SESSIONS: dict[str, dict[str, str]] = {}
UUID_V4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def is_valid_uuidv4(raw_id: str) -> bool:
    if not UUID_V4_RE.fullmatch(raw_id):
        return False
    try:
        parsed = uuid.UUID(raw_id, version=4)
    except ValueError:
        return False
    return str(parsed) == raw_id and parsed.version == 4


def init_db(conn: sqlite3.Connection) -> None:
    with DB_LOCK:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS invoices (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                owner_id TEXT NOT NULL,
                amount_cents INTEGER NOT NULL,
                status TEXT NOT NULL,
                private_notes TEXT NOT NULL
            )
            """
        )
        conn.execute("DELETE FROM invoices")
        rows = [
            (str(uuid.uuid4()), "tenant_a", "user_a", 125000, "paid", "Suscripción mensual Kuntur Starter."),
            (str(uuid.uuid4()), "tenant_b", "user_b", 980000, "paid", "Contrato confidencial Tenant B."),
            (str(uuid.uuid4()), "tenant_a", "user_a", 45000, "pending", "Módulo de auditoría Q4."),
        ]
        conn.executemany("INSERT INTO invoices VALUES (?, ?, ?, ?, ?, ?)", rows)


init_db(DB)


def fetch_tenant_invoice(invoice_id: str, tenant_id: str, conn: sqlite3.Connection = DB) -> dict | None:
    if not is_valid_uuidv4(invoice_id):
        return None
    with DB_LOCK:
        row = conn.execute(
            "SELECT id, tenant_id, owner_id, amount_cents, status, private_notes "
            "FROM invoices WHERE id = ? AND tenant_id = ?",
            (invoice_id, tenant_id),
        ).fetchone()
    return dict(row) if row else None


class PatchedBillingHandler(BaseHTTPRequestHandler):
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
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            data = json.loads(raw or "{}")
            return data if isinstance(data, dict) else None
        except (ValueError, json.JSONDecodeError):
            return None

    def _session(self) -> dict[str, str] | None:
        token = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        return SESSIONS.get(token)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "authz_mode": "uuidv4-tenant-scoped"})
            return

        if self.path == "/":
            self._json(
                200,
                {
                    "service": "kuntur-billing",
                    "endpoints": ["/api/v1/auth/login", "/api/v1/invoices", "/api/v1/invoices/<uuid>"],
                },
            )
            return

        session = self._session()
        if self.path == "/api/v1/invoices":
            if not session:
                self._json(401, {"error": "authentication_required"})
                return
            with DB_LOCK:
                rows = DB.execute(
                    "SELECT id, tenant_id, owner_id, amount_cents, status FROM invoices WHERE tenant_id = ? ORDER BY amount_cents DESC",
                    (session["tenant_id"],),
                ).fetchall()
            self._json(200, {"tenant_id": session["tenant_id"], "invoices": [dict(r) for r in rows]})
            return

        if self.path.startswith("/api/v1/invoices/"):
            if not session:
                self._json(401, {"error": "authentication_required"})
                return
            invoice_id = self.path.removeprefix("/api/v1/invoices/")
            invoice = fetch_tenant_invoice(invoice_id, session["tenant_id"])
            if not invoice:
                self._json(404, {"error": "invoice_not_found"})
                return
            self._json(200, {"invoice": invoice})
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/auth/login":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        username = str(body.get("username", ""))
        password = str(body.get("password", ""))
        user = USERS.get(username)
        if not user or not hmac.compare_digest(password.encode("utf-8"), user["password"].encode("utf-8")):
            self._json(401, {"error": "invalid_credentials"})
            return
        token = secrets.token_urlsafe(32)
        SESSIONS[token] = {"username": username, "tenant_id": user["tenant_id"]}
        self._json(200, {"token": token, "username": username, "tenant_id": user["tenant_id"]})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedBillingHandler).serve_forever()


if __name__ == "__main__":
    main()
