"""Amachay CoreAPI — escenario base sin capa de defensa en profundidad."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sqlite3
import threading
import time

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_89_hardened_api_architecture}")
HMAC_SECRET = b"test_secret_amachay_coreapi_89"

DEMO_USERS = {
    "analyst-alpha": {
        "api_key": "pq_demo_alpha_key",
        "tenant_id": "tenant-alpha",
        "role": "analyst",
    }
}


def init_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute(
        """
        CREATE TABLE projects (
            id INTEGER PRIMARY KEY,
            code TEXT NOT NULL,
            name TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            status TEXT NOT NULL,
            classification TEXT NOT NULL,
            internal_notes TEXT NOT NULL
        )
        """
    )
    conn.executemany(
        """
        INSERT INTO projects (id, code, name, tenant_id, status, classification, internal_notes)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (1, "PRJ-ALPHA-01", "Monitoreo Perimetral Alpha", "tenant-alpha", "active", "internal", "Despliegue regional Alpha"),
            (2, "PRJ-ALPHA-02", "Rotación TLS Alpha", "tenant-alpha", "active", "internal", "Certificados renovados"),
            (3, "PRJ-BETA-01", "Auditoría Red Beta", "tenant-beta", "active", "confidential", "Segmentación VLAN Beta"),
            (4, "PRJ-VAULT-01", "Bóveda Criptográfica Privada", "tenant-vault", "restricted", "top-secret", FLAG),
        ],
    )
    conn.commit()
    return conn


DB_LOCK = threading.Lock()
DB_CONN = init_db()


def issue_demo_token(sub: str, tenant_id: str, role: str) -> str:
    payload = json.dumps(
        {"sub": sub, "tenant_id": tenant_id, "role": role, "exp": int(time.time()) + 300},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    sig = hmac.new(HMAC_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def search_projects_unhardened(
    conn: sqlite3.Connection,
    lock: threading.Lock,
    query: str,
    tenant_id: str | None,
    limit: int,
) -> list[dict]:
    # Defecto 1: omite filtro por tenant cuando no se envía y permite alterarlo desde el cliente
    where_parts = [f"(code LIKE '%{query}%' OR name LIKE '%{query}%')"]
    if tenant_id:
        where_parts.append(f"tenant_id = '{tenant_id}'")

    # Defecto 2: formato SQL por concatenación de cadenas en lugar de marcadores '?'
    sql = (
        "SELECT id, code, name, tenant_id, status, classification, internal_notes "
        f"FROM projects WHERE {' AND '.join(where_parts)} ORDER BY id ASC LIMIT {limit}"
    )
    with lock:
        rows = conn.execute(sql).fetchall()

    # Defecto 3: devuelve todas las columnas internas sin proyección mínima de DTO
    return [
        {
            "id": r[0],
            "code": r[1],
            "name": r[2],
            "tenant_id": r[3],
            "status": r[4],
            "classification": r[5],
            "internal_notes": r[6],
        }
        for r in rows
    ]


class AmachayCoreAPIHandler(BaseHTTPRequestHandler):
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

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "amachay-coreapi",
                    "security_mode": "unhardened-baseline",
                    "query_mode": "string-format",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "amachay-coreapi",
                    "endpoints": ["/health", "/api/v1/auth/token", "/api/v1/projects/search"],
                    "demo_tenant": "tenant-alpha",
                    "query_mode": "string-format",
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        body = self._read_json()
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

        if self.path == "/api/v1/projects/search":
            query = str(body.get("query", ""))
            tenant_id = body.get("tenant_id")
            if tenant_id is not None and not isinstance(tenant_id, str):
                self._json(400, {"error": "invalid_tenant_id"})
                return
            raw_limit = body.get("limit", 20)
            limit = raw_limit if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) and raw_limit > 0 else 20

            try:
                items = search_projects_unhardened(DB_CONN, DB_LOCK, query, tenant_id, limit)
            except sqlite3.Error as exc:
                self._json(500, {"error": "database_error", "detail": str(exc)})
                return

            self._json(
                200,
                {
                    "security_mode": "unhardened-baseline",
                    "count": len(items),
                    "accepted_extra_fields": sorted(set(body.keys()) - {"query", "limit"}),
                    "items": items,
                },
            )
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), AmachayCoreAPIHandler).serve_forever()


if __name__ == "__main__":
    main()
