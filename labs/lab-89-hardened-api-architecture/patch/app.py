"""Amachay CoreAPI endurecido — token HMAC, aislamiento multi-tenant, SQL '?' y DTO estricto."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import sqlite3
import threading
import time

HMAC_SECRET = os.environ.get("AMACHAY_HMAC_SECRET", "test_secret_amachay_coreapi_89").encode("utf-8")
TOKEN_AUDIENCE = "amachay-coreapi"
ALLOWED_ROLES = frozenset({"analyst", "auditor", "admin"})
ALLOWED_SEARCH_FIELDS = frozenset({"query", "limit"})
SAFE_QUERY_RE = re.compile(r"^[a-zA-Z0-9._ -]{1,64}$")
TENANT_ID_RE = re.compile(r"^[a-z0-9-]{3,32}$")

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
}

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
            (4, "PRJ-VAULT-01", "Bóveda Criptográfica Privada", "tenant-vault", "restricted", "top-secret", "custodia-interna-sellada"),
        ],
    )
    conn.commit()
    return conn


DB_LOCK = threading.Lock()
DB_CONN = init_db()


def issue_token(sub: str, tenant_id: str, role: str = "analyst", exp_offset: int = 300) -> str:
    """Emite un token compacto firmado con HMAC-SHA256."""
    payload = {
        "sub": sub,
        "tenant_id": tenant_id,
        "role": role,
        "aud": TOKEN_AUDIENCE,
        "exp": int(time.time()) + exp_offset,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64_payload = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(HMAC_SECRET, b64_payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64_payload}.{sig}"


def verify_token(auth_header: str | None) -> dict:
    """Verifica firma HMAC-SHA256 en tiempo constante, audiencia, expiración y claims obligatorios."""
    if not isinstance(auth_header, str) or not auth_header.startswith("Bearer "):
        raise ValueError("missing_bearer_token")
    token = auth_header[7:].strip()
    if "." not in token:
        raise ValueError("malformed_token")
    b64_payload, provided_sig = token.split(".", 1)
    if not b64_payload or not provided_sig:
        raise ValueError("malformed_token")

    expected_sig = hmac.new(HMAC_SECRET, b64_payload.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        raise ValueError("invalid_token_signature")

    padding = "=" * (-len(b64_payload) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode((b64_payload + padding).encode("ascii")).decode("utf-8"))
    except (ValueError, json.JSONDecodeError) as exc:
        raise ValueError("invalid_token_payload") from exc

    if not isinstance(claims, dict):
        raise ValueError("invalid_token_payload")
    if claims.get("aud") != TOKEN_AUDIENCE:
        raise ValueError("invalid_token_audience")

    exp = claims.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, int) or int(time.time()) >= exp:
        raise ValueError("token_expired")

    sub = claims.get("sub")
    tenant_id = claims.get("tenant_id")
    role = claims.get("role")
    if not isinstance(sub, str) or not sub.strip():
        raise ValueError("invalid_token_subject")
    if not isinstance(tenant_id, str) or not TENANT_ID_RE.fullmatch(tenant_id):
        raise ValueError("invalid_token_tenant")
    if not isinstance(role, str):
        raise ValueError("invalid_token_role")

    return claims


def validate_search_dto(body: dict) -> tuple[str, int]:
    """Valida el DTO de entrada rechazando campos adicionales y caracteres fuera de política."""
    extra_keys = sorted(set(body.keys()) - ALLOWED_SEARCH_FIELDS)
    if extra_keys:
        raise ValueError(f"extra_fields_forbidden:{','.join(extra_keys)}")

    raw_query = body.get("query")
    if not isinstance(raw_query, str):
        raise ValueError("invalid_query_type")
    clean_query = raw_query.strip()
    if not SAFE_QUERY_RE.fullmatch(clean_query):
        raise ValueError("invalid_query_format")

    limit = body.get("limit", 10)
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 50):
        raise ValueError("invalid_limit")

    return clean_query, limit


def search_projects(
    conn: sqlite3.Connection,
    lock: threading.Lock,
    tenant_id: str,
    query: str,
    limit: int = 10,
) -> list[dict]:
    """Ejecuta consulta SQLite parametrizada aislada por tenant_id y con proyección mínima."""
    if not TENANT_ID_RE.fullmatch(tenant_id):
        raise ValueError("invalid_token_tenant")
    if not SAFE_QUERY_RE.fullmatch(query):
        raise ValueError("invalid_query_format")
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 50):
        raise ValueError("invalid_limit")

    escaped_q = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    pattern = f"%{escaped_q}%"
    with lock:
        rows = conn.execute(
            """
            SELECT id, code, name, status
            FROM projects
            WHERE tenant_id = ?
              AND (code LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\')
            ORDER BY id ASC
            LIMIT ?
            """,
            (tenant_id, pattern, pattern, limit),
        ).fetchall()

    return [
        {
            "id": row[0],
            "code": row[1],
            "name": row[2],
            "status": row[3],
        }
        for row in rows
    ]


class PatchedAmachayCoreAPIHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for header, value in SECURITY_HEADERS.items():
            self.send_header(header, value)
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
                    "security_mode": "defense-in-depth",
                    "query_mode": "parameterized-binding",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "amachay-coreapi",
                    "endpoints": ["/health", "/api/v1/auth/token", "/api/v1/projects/search"],
                    "allowed_search_fields": sorted(ALLOWED_SEARCH_FIELDS),
                    "dto_projection": ["id", "code", "name", "status"],
                    "query_mode": "parameterized-binding",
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
            if user is None or not isinstance(api_key, str) or not hmac.compare_digest(api_key, user["api_key"]):
                self._json(401, {"error": "invalid_credentials"})
                return
            token = issue_token(username, user["tenant_id"], user["role"])
            self._json(200, {"access_token": token, "token_type": "Bearer", "tenant_id": user["tenant_id"]})
            return

        if self.path == "/api/v1/projects/search":
            try:
                claims = verify_token(self.headers.get("Authorization"))
            except ValueError as exc:
                self._json(401, {"error": str(exc)})
                return

            if claims["role"] not in ALLOWED_ROLES:
                self._json(403, {"error": "insufficient_role"})
                return

            try:
                clean_query, limit = validate_search_dto(body)
                items = search_projects(DB_CONN, DB_LOCK, claims["tenant_id"], clean_query, limit)
            except ValueError as exc:
                self._json(422, {"error": str(exc)})
                return

            self._json(
                200,
                {
                    "security_mode": "defense-in-depth",
                    "tenant_id": claims["tenant_id"],
                    "count": len(items),
                    "items": items,
                },
            )
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedAmachayCoreAPIHandler).serve_forever()


if __name__ == "__main__":
    main()
