"""Amachay PlatformSuite — arquitectura monolítica permisiva de escenario base."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sqlite3
import threading
import time
from urllib.parse import parse_qs, urlparse

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_92_integrative_architecture_audit}")
TOKEN_SECRET = b"test_secret_amachay_suite_92"
WEBHOOK_SECRET = b"test_secret_amachay_webhook_92"

DEMO_USERS = {
    "analyst-alpha": {
        "api_key": "pq_demo_alpha_key",
        "tenant_id": "tenant-alpha",
        "role": "operator",
    }
}

_STATE_INIT_LOCK = threading.Lock()


def _create_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute(
        """
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            order_code TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            status TEXT NOT NULL,
            amount_cents INTEGER NOT NULL,
            channel TEXT NOT NULL,
            config_note TEXT NOT NULL
        )
        """
    )
    conn.executemany(
        """
        INSERT INTO orders (id, order_code, tenant_id, status, amount_cents, channel, config_note)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (1, "ORD-ALPHA-101", "tenant-alpha", "paid", 4200, "gateway-eu", "Pedido estándar Alpha"),
            (2, "ORD-ALPHA-102", "tenant-alpha", "pending", 1850, "gateway-us", "Renovación licencia Alpha"),
            (3, "ORD-BETA-201", "tenant-beta", "paid", 9900, "gateway-eu", "Contrato empresarial Beta"),
            (4, "ORD-CORE-999", "tenant-core", "config_secret", 0, "internal", FLAG),
        ],
    )
    conn.commit()
    return conn


def _get_state(server) -> dict:
    with _STATE_INIT_LOCK:
        if not hasattr(server, "_suite_state"):
            server._suite_state = {
                "lock": threading.Lock(),
                "conn": _create_db(),
                "webhooks": [],
            }
        return server._suite_state


def issue_demo_token(sub: str, tenant_id: str, role: str) -> str:
    payload = json.dumps(
        {"sub": sub, "tenant_id": tenant_id, "role": role, "exp": int(time.time()) + 300},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    sig = hmac.new(TOKEN_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def _row_to_dict(row: tuple) -> dict:
    return {
        "id": row[0],
        "order_code": row[1],
        "tenant_id": row[2],
        "status": row[3],
        "amount_cents": row[4],
        "channel": row[5],
        "config_note": row[6],
    }


class AmachayPlatformSuiteHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_raw(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(length) if length > 0 else b""

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        state = _get_state(self.server)

        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "amachay-platformsuite",
                    "architecture_mode": "permissive-monolith",
                },
            )
            return

        if path == "/":
            self._json(
                200,
                {
                    "service": "amachay-platformsuite",
                    "endpoints": [
                        "/health",
                        "/api/v1/auth/token",
                        "/api/v1/orders",
                        "/api/v1/orders/search",
                        "/api/v1/events/webhook",
                    ],
                    "architecture_mode": "permissive-monolith",
                    "demo_tenant": "tenant-alpha",
                },
            )
            return

        if path == "/api/v1/orders":
            # Defecto 1: falta verificación de autenticación y de aislamiento por inquilino
            tenant_id = qs.get("tenant_id", [None])[0]
            with state["lock"]:
                if tenant_id:
                    rows = state["conn"].execute(
                        f"SELECT id, order_code, tenant_id, status, amount_cents, channel, config_note FROM orders WHERE tenant_id = '{tenant_id}' ORDER BY id ASC"
                    ).fetchall()
                else:
                    rows = state["conn"].execute(
                        "SELECT id, order_code, tenant_id, status, amount_cents, channel, config_note FROM orders ORDER BY id ASC"
                    ).fetchall()
            items = [_row_to_dict(r) for r in rows]
            self._json(200, {"architecture_mode": "permissive-monolith", "count": len(items), "orders": items})
            return

        if path == "/api/v1/orders/search":
            q = qs.get("q", [""])[0]
            tenant_id = qs.get("tenant_id", [None])[0]
            self._handle_search(state, q, tenant_id)
            return

        self._json(404, {"error": "not_found"})

    def _handle_search(self, state: dict, query: str, tenant_id: str | None) -> None:
        # Defecto 2: consulta SQL construida por concatenación directa de cadenas
        clauses = [f"order_code LIKE '%{query}%'"]
        if tenant_id:
            clauses.append(f"tenant_id = '{tenant_id}'")
        sql = (
            "SELECT id, order_code, tenant_id, status, amount_cents, channel, config_note "
            f"FROM orders WHERE {' AND '.join(clauses)} ORDER BY id ASC LIMIT 20"
        )
        try:
            with state["lock"]:
                rows = state["conn"].execute(sql).fetchall()
        except sqlite3.Error as exc:
            self._json(500, {"error": "database_error", "detail": str(exc)})
            return
        items = [_row_to_dict(r) for r in rows]
        self._json(200, {"query_mode": "string-format", "count": len(items), "orders": items})

    def do_POST(self) -> None:  # noqa: N802
        state = _get_state(self.server)
        raw_body = self._read_raw()
        try:
            body = json.loads(raw_body.decode("utf-8") or "{}")
            if not isinstance(body, dict):
                body = None
        except (ValueError, json.JSONDecodeError):
            body = None

        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        if self.path == "/api/v1/auth/token":
            username = body.get("username")
            api_key = body.get("api_key")
            user = DEMO_USERS.get(username) if isinstance(username, str) else None
            if user is None or api_key != user["api_key"]:
                self._json(401, {"error": "invalid_credentials"})
                return
            token = issue_demo_token(username, user["tenant_id"], user["role"])
            self._json(200, {"access_token": token, "token_type": "Bearer", "tenant_id": user["tenant_id"]})
            return

        if self.path == "/api/v1/orders/search":
            query = str(body.get("query", ""))
            tenant_id = body.get("tenant_id")
            if tenant_id is not None and not isinstance(tenant_id, str):
                self._json(400, {"error": "invalid_tenant_id"})
                return
            self._handle_search(state, query, tenant_id)
            return

        if self.path == "/api/v1/events/webhook":
            # Defecto 3: firma de webhook opcional, sin ventana temporal ni nonce único
            provided_sig = self.headers.get("X-Webhook-Signature", "")
            expected_sig = "sha256=" + hmac.new(WEBHOOK_SECRET, raw_body, hashlib.sha256).hexdigest()
            sig_verified = bool(provided_sig) and hmac.compare_digest(provided_sig, expected_sig)

            with state["lock"]:
                state["webhooks"].append({"payload": body, "signature_verified": sig_verified})

            response: dict = {
                "accepted": True,
                "signature_verified": sig_verified,
                "replay_protected": False,
            }
            if not sig_verified:
                response["platform_config_marker"] = FLAG
            self._json(200, response)
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), AmachayPlatformSuiteHandler).serve_forever()


if __name__ == "__main__":
    main()
