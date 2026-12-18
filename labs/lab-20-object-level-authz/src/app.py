"""Kuntur Billing — escenario vulnerable a BOLA/IDOR por ID secuencial sin filtro de tenant."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import secrets
import sqlite3
import threading

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_20_object_level_authz}")
DB_LOCK = threading.Lock()
DB = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
DB.row_factory = sqlite3.Row

USERS = {
    "user_a": {"password": "pq_demo_20_kuntur_a", "tenant_id": "tenant_a"},
    "user_b": {"password": "pq_demo_20_kuntur_b_priv", "tenant_id": "tenant_b"},
}
SESSIONS: dict[str, dict[str, str]] = {}


def init_db(conn: sqlite3.Connection) -> None:
    with DB_LOCK:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS invoices (
                id INTEGER PRIMARY KEY,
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
            (101, "tenant_a", "user_a", 125000, "paid", "Suscripción mensual Kuntur Starter."),
            (102, "tenant_b", "user_b", 980000, "paid", f"Contrato confidencial Tenant B: {FLAG}"),
            (103, "tenant_a", "user_a", 45000, "pending", "Módulo de auditoría Q4."),
        ]
        conn.executemany("INSERT INTO invoices VALUES (?, ?, ?, ?, ?, ?)", rows)


init_db(DB)


class BillingHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "authz_mode": "sequential-no-tenant-check"})
            return

        if self.path == "/":
            self._json(
                200,
                {
                    "service": "kuntur-billing",
                    "endpoints": ["/api/v1/auth/login", "/api/v1/invoices", "/api/v1/invoices/<id>"],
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
                    "SELECT id, tenant_id, owner_id, amount_cents, status FROM invoices WHERE tenant_id = ? ORDER BY id",
                    (session["tenant_id"],),
                ).fetchall()
            self._json(200, {"tenant_id": session["tenant_id"], "invoices": [dict(r) for r in rows]})
            return

        match = re.fullmatch(r"/api/v1/invoices/(\d+)", self.path)
        if match:
            if not session:
                self._json(401, {"error": "authentication_required"})
                return
            invoice_id = int(match.group(1))
            with DB_LOCK:
                # Defecto BOLA/IDOR: filtra solo por id secuencial sin verificar tenant_id ni owner_id
                row = DB.execute(
                    "SELECT id, tenant_id, owner_id, amount_cents, status, private_notes FROM invoices WHERE id = ?",
                    (invoice_id,),
                ).fetchone()
            if not row:
                self._json(404, {"error": "invoice_not_found"})
                return
            self._json(200, {"invoice": dict(row)})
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
        if not user or user["password"] != password:
            self._json(401, {"error": "invalid_credentials"})
            return
        token = secrets.token_urlsafe(24)
        SESSIONS[token] = {"username": username, "tenant_id": user["tenant_id"]}
        self._json(200, {"token": token, "username": username, "tenant_id": user["tenant_id"]})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), BillingHandler).serve_forever()


if __name__ == "__main__":
    main()
