"""Amachay PlatformSuite endurecido — identidad HMAC, tenant aislado, SQL '?', webhook firmado y auditoría SHA-256."""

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
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

TOKEN_SECRET = os.environ.get("AMACHAY_TOKEN_SECRET", "test_secret_amachay_suite_92").encode("utf-8")
WEBHOOK_SECRET = os.environ.get("AMACHAY_WEBHOOK_SECRET", "test_secret_amachay_webhook_92").encode("utf-8")
TOKEN_AUDIENCE = "amachay-platformsuite"
WEBHOOK_MAX_SKEW_SECONDS = 300
GENESIS_HASH = "0" * 64

ALLOWED_ROLES = frozenset({"operator", "auditor", "admin"})
ALLOWED_SEARCH_FIELDS = frozenset({"query", "limit"})
ALLOWED_WEBHOOK_FIELDS = frozenset({"event_id", "event_type", "tenant_id", "payload"})

TENANT_ID_RE = re.compile(r"^[a-z0-9-]{3,32}$")
SAFE_QUERY_RE = re.compile(r"^[a-zA-Z0-9._ -]{1,64}$")
NONCE_RE = re.compile(r"^[a-zA-Z0-9._:-]{8,128}$")
EVENT_ID_RE = re.compile(r"^[a-zA-Z0-9._:-]{3,64}$")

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
            (4, "ORD-CORE-999", "tenant-core", "config_secret", 0, "internal", "config-sealed-internal"),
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
                "used_nonces": {},
                "webhooks": [],
                "audit_chains": {},
            }
        return server._suite_state


def issue_token(sub: str, tenant_id: str, role: str = "operator", exp_offset: int = 300) -> str:
    """Emite un token HMAC-SHA256 ligado a audiencia, sujeto, rol e inquilino."""
    payload = {
        "sub": sub,
        "tenant_id": tenant_id,
        "role": role,
        "aud": TOKEN_AUDIENCE,
        "exp": int(time.time()) + exp_offset,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(TOKEN_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_token(auth_header: str | None) -> dict:
    """Verifica firma HMAC en tiempo constante, audiencia, expiración y claims de inquilino."""
    if not isinstance(auth_header, str) or not auth_header.startswith("Bearer "):
        raise ValueError("missing_bearer_token")
    token = auth_header[7:].strip()
    if "." not in token:
        raise ValueError("malformed_token")
    b64, provided_sig = token.split(".", 1)
    if not b64 or not provided_sig:
        raise ValueError("malformed_token")

    expected_sig = hmac.new(TOKEN_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        raise ValueError("invalid_token_signature")

    padding = "=" * (-len(b64) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode((b64 + padding).encode("ascii")).decode("utf-8"))
    except (ValueError, json.JSONDecodeError) as exc:
        raise ValueError("invalid_token_payload") from exc

    if not isinstance(claims, dict) or claims.get("aud") != TOKEN_AUDIENCE:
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


def sign_webhook(raw_body: bytes, timestamp: int, nonce: str) -> dict[str, str]:
    """Calcula cabeceras HMAC-SHA256 canónicas sobre timestamp, nonce y cuerpo exacto."""
    ts_str = str(timestamp)
    signing_input = f"{ts_str}.{nonce}.".encode("utf-8") + raw_body
    digest = hmac.new(WEBHOOK_SECRET, signing_input, hashlib.sha256).hexdigest()
    return {
        "X-Webhook-Timestamp": ts_str,
        "X-Webhook-Nonce": nonce,
        "X-Webhook-Signature": f"sha256={digest}",
    }


def _compute_entry_hash(entry_without_hash: dict) -> str:
    canonical = json.dumps(entry_without_hash, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def append_audit_event(
    state: dict,
    tenant_id: str,
    action: str,
    actor: str,
    outcome: str,
    detail: str,
) -> dict:
    """Agrega un registro de auditoría encadenado criptográficamente por SHA-256."""
    with state["lock"]:
        chain = state["audit_chains"].setdefault(tenant_id, [])
        prev_hash = chain[-1]["entry_hash"] if chain else GENESIS_HASH
        core = {
            "seq": len(chain) + 1,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "tenant_id": tenant_id,
            "action": action,
            "actor": actor,
            "outcome": outcome,
            "detail": detail,
            "prev_hash": prev_hash,
        }
        entry = {**core, "entry_hash": _compute_entry_hash(core)}
        chain.append(entry)
        return entry


def verify_audit_chain(entries: list[dict]) -> bool:
    """Verifica la integridad completa de una cadena de auditoría SHA-256."""
    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            return False
        if entry.get("seq") != idx or entry.get("prev_hash") != expected_prev:
            return False
        core = {
            "seq": entry.get("seq"),
            "timestamp": entry.get("timestamp"),
            "tenant_id": entry.get("tenant_id"),
            "action": entry.get("action"),
            "actor": entry.get("actor"),
            "outcome": entry.get("outcome"),
            "detail": entry.get("detail"),
            "prev_hash": entry.get("prev_hash"),
        }
        recomputed = _compute_entry_hash(core)
        if not isinstance(entry.get("entry_hash"), str) or not hmac.compare_digest(recomputed, entry["entry_hash"]):
            return False
        expected_prev = entry["entry_hash"]
    return True


def list_orders(state: dict, tenant_id: str) -> list[dict]:
    """Lista órdenes estrictamente filtradas por tenant_id con proyección mínima DTO."""
    if not TENANT_ID_RE.fullmatch(tenant_id):
        raise ValueError("invalid_token_tenant")
    with state["lock"]:
        rows = state["conn"].execute(
            """
            SELECT id, order_code, status, amount_cents, channel
            FROM orders
            WHERE tenant_id = ?
            ORDER BY id ASC
            """,
            (tenant_id,),
        ).fetchall()
    return [
        {
            "id": r[0],
            "order_code": r[1],
            "status": r[2],
            "amount_cents": r[3],
            "channel": r[4],
        }
        for r in rows
    ]


def search_orders(state: dict, tenant_id: str, query: str, limit: int = 10) -> list[dict]:
    """Ejecuta búsqueda SQLite parametrizada '?' aislada al tenant_id del token."""
    if not TENANT_ID_RE.fullmatch(tenant_id):
        raise ValueError("invalid_token_tenant")
    clean_q = query.strip()
    if not SAFE_QUERY_RE.fullmatch(clean_q):
        raise ValueError("invalid_query_format")
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 50):
        raise ValueError("invalid_limit")

    escaped = clean_q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    pattern = f"%{escaped}%"
    with state["lock"]:
        rows = state["conn"].execute(
            """
            SELECT id, order_code, status, amount_cents, channel
            FROM orders
            WHERE tenant_id = ?
              AND order_code LIKE ? ESCAPE '\\'
            ORDER BY id ASC
            LIMIT ?
            """,
            (tenant_id, pattern, limit),
        ).fetchall()
    return [
        {
            "id": r[0],
            "order_code": r[1],
            "status": r[2],
            "amount_cents": r[3],
            "channel": r[4],
        }
        for r in rows
    ]


def verify_and_record_webhook(
    state: dict,
    headers,
    raw_body: bytes,
    now_epoch: int | None = None,
) -> tuple[int, dict]:
    """Valida firma HMAC, ventana temporal y nonce único en webhooks."""
    now = int(time.time()) if now_epoch is None else now_epoch

    raw_ts = headers.get("X-Webhook-Timestamp")
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return 401, {"error": "missing_webhook_timestamp"}
    try:
        ts = int(raw_ts.strip())
    except ValueError:
        return 401, {"error": "invalid_webhook_timestamp"}
    if abs(now - ts) > WEBHOOK_MAX_SKEW_SECONDS:
        return 401, {"error": "webhook_timestamp_out_of_window"}

    nonce = headers.get("X-Webhook-Nonce")
    if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce.strip()):
        return 401, {"error": "invalid_webhook_nonce"}
    clean_nonce = nonce.strip()

    provided_sig = headers.get("X-Webhook-Signature")
    if not isinstance(provided_sig, str) or not provided_sig.startswith("sha256="):
        return 401, {"error": "missing_or_invalid_webhook_signature"}

    signing_input = f"{ts}.{clean_nonce}.".encode("utf-8") + raw_body
    expected_sig = "sha256=" + hmac.new(WEBHOOK_SECRET, signing_input, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_sig.strip(), expected_sig):
        return 401, {"error": "invalid_webhook_signature"}

    try:
        body = json.loads(raw_body.decode("utf-8") or "{}")
    except (ValueError, json.JSONDecodeError):
        return 400, {"error": "invalid_json"}
    if not isinstance(body, dict):
        return 400, {"error": "invalid_json"}

    extra = sorted(set(body.keys()) - ALLOWED_WEBHOOK_FIELDS)
    if extra:
        return 422, {"error": f"extra_fields_forbidden:{','.join(extra)}"}

    event_id = body.get("event_id")
    event_type = body.get("event_type")
    tenant_id = body.get("tenant_id")
    if not isinstance(event_id, str) or not EVENT_ID_RE.fullmatch(event_id.strip()):
        return 422, {"error": "invalid_event_id"}
    if not isinstance(event_type, str) or not EVENT_ID_RE.fullmatch(event_type.strip()):
        return 422, {"error": "invalid_event_type"}
    if not isinstance(tenant_id, str) or not TENANT_ID_RE.fullmatch(tenant_id.strip()):
        return 422, {"error": "invalid_tenant_id"}

    clean_tenant = tenant_id.strip()
    cutoff = now - WEBHOOK_MAX_SKEW_SECONDS
    with state["lock"]:
        expired = [k for k, v in state["used_nonces"].items() if v < cutoff]
        for k in expired:
            del state["used_nonces"][k]
        if clean_nonce in state["used_nonces"]:
            return 409, {"error": "webhook_replay_detected"}
        state["used_nonces"][clean_nonce] = ts
        state["webhooks"].append(
            {
                "event_id": event_id.strip(),
                "event_type": event_type.strip(),
                "tenant_id": clean_tenant,
                "nonce": clean_nonce,
                "timestamp": ts,
            }
        )

    audit_entry = append_audit_event(
        state,
        tenant_id=clean_tenant,
        action="webhook.accepted",
        actor="webhook-hmac",
        outcome="allow",
        detail=f"event_id={event_id.strip()},nonce={clean_nonce}",
    )
    return 200, {
        "accepted": True,
        "signature_verified": True,
        "replay_protected": True,
        "event_id": event_id.strip(),
        "tenant_id": clean_tenant,
        "audit_entry_hash": audit_entry["entry_hash"],
    }


class PatchedAmachayPlatformSuiteHandler(BaseHTTPRequestHandler):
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

    def _read_raw(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(length) if length > 0 else b""

    def _authenticate(self, state: dict) -> dict | None:
        try:
            claims = verify_token(self.headers.get("Authorization"))
        except ValueError as exc:
            append_audit_event(state, "system", "auth.verify", "anonymous", "deny", str(exc))
            self._json(401, {"error": str(exc)})
            return None
        if claims["role"] not in ALLOWED_ROLES:
            append_audit_event(
                state,
                claims["tenant_id"],
                "auth.role_check",
                claims["sub"],
                "deny",
                "insufficient_role",
            )
            self._json(403, {"error": "insufficient_role"})
            return None
        return claims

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
                    "architecture_mode": "defense-in-depth-integrated",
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
                        "/api/v1/audit/chain",
                    ],
                    "architecture_mode": "defense-in-depth-integrated",
                    "webhook_max_skew_seconds": WEBHOOK_MAX_SKEW_SECONDS,
                },
            )
            return

        if path == "/api/v1/orders":
            claims = self._authenticate(state)
            if claims is None:
                return
            requested_tenant = qs.get("tenant_id", [None])[0]
            if requested_tenant is not None and requested_tenant != claims["tenant_id"]:
                append_audit_event(
                    state,
                    claims["tenant_id"],
                    "orders.list",
                    claims["sub"],
                    "deny",
                    "cross_tenant_override_attempt",
                )
                self._json(403, {"error": "cross_tenant_access_forbidden"})
                return
            orders = list_orders(state, claims["tenant_id"])
            audit = append_audit_event(
                state,
                claims["tenant_id"],
                "orders.list",
                claims["sub"],
                "allow",
                f"count={len(orders)}",
            )
            self._json(
                200,
                {
                    "tenant_id": claims["tenant_id"],
                    "count": len(orders),
                    "orders": orders,
                    "audit_entry_hash": audit["entry_hash"],
                },
            )
            return

        if path == "/api/v1/orders/search":
            claims = self._authenticate(state)
            if claims is None:
                return
            requested_tenant = qs.get("tenant_id", [None])[0]
            if requested_tenant is not None and requested_tenant != claims["tenant_id"]:
                append_audit_event(
                    state,
                    claims["tenant_id"],
                    "orders.search",
                    claims["sub"],
                    "deny",
                    "cross_tenant_override_attempt",
                )
                self._json(403, {"error": "cross_tenant_access_forbidden"})
                return
            query = qs.get("q", [""])[0]
            self._execute_search(state, claims, query, 10)
            return

        if path == "/api/v1/audit/chain":
            claims = self._authenticate(state)
            if claims is None:
                return
            tenant_id = claims["tenant_id"]
            with state["lock"]:
                entries = list(state["audit_chains"].get(tenant_id, []))
            valid = verify_audit_chain(entries)
            self._json(
                200,
                {
                    "tenant_id": tenant_id,
                    "chain_valid": valid,
                    "length": len(entries),
                    "head_hash": entries[-1]["entry_hash"] if entries else GENESIS_HASH,
                    "entries": entries,
                },
            )
            return

        self._json(404, {"error": "not_found"})

    def _execute_search(self, state: dict, claims: dict, query: str, limit: int) -> None:
        try:
            orders = search_orders(state, claims["tenant_id"], query, limit)
        except ValueError as exc:
            self._json(422, {"error": str(exc)})
            return
        audit = append_audit_event(
            state,
            claims["tenant_id"],
            "orders.search",
            claims["sub"],
            "allow",
            f"count={len(orders)}",
        )
        self._json(
            200,
            {
                "query_mode": "parameterized-binding",
                "tenant_id": claims["tenant_id"],
                "count": len(orders),
                "orders": orders,
                "audit_entry_hash": audit["entry_hash"],
            },
        )

    def do_POST(self) -> None:  # noqa: N802
        state = _get_state(self.server)
        raw_body = self._read_raw()

        if self.path == "/api/v1/events/webhook":
            status, payload = verify_and_record_webhook(state, self.headers, raw_body)
            if status != 200:
                append_audit_event(
                    state,
                    "system",
                    "webhook.rejected",
                    "webhook-client",
                    "deny",
                    payload.get("error", "rejected"),
                )
            self._json(status, payload)
            return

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
            if user is None or not isinstance(api_key, str) or not hmac.compare_digest(api_key, user["api_key"]):
                append_audit_event(state, "system", "auth.token", str(username), "deny", "invalid_credentials")
                self._json(401, {"error": "invalid_credentials"})
                return
            token = issue_token(username, user["tenant_id"], user["role"])
            audit = append_audit_event(
                state,
                user["tenant_id"],
                "auth.token_issued",
                username,
                "allow",
                "token_issued",
            )
            self._json(
                200,
                {
                    "access_token": token,
                    "token_type": "Bearer",
                    "tenant_id": user["tenant_id"],
                    "audit_entry_hash": audit["entry_hash"],
                },
            )
            return

        if self.path == "/api/v1/orders/search":
            claims = self._authenticate(state)
            if claims is None:
                return
            if "tenant_id" in body and body["tenant_id"] != claims["tenant_id"]:
                append_audit_event(
                    state,
                    claims["tenant_id"],
                    "orders.search",
                    claims["sub"],
                    "deny",
                    "cross_tenant_override_attempt",
                )
                self._json(403, {"error": "cross_tenant_access_forbidden"})
                return
            extra = sorted(set(body.keys()) - ALLOWED_SEARCH_FIELDS)
            if extra:
                self._json(422, {"error": f"extra_fields_forbidden:{','.join(extra)}"})
                return
            query = body.get("query")
            limit = body.get("limit", 10)
            if not isinstance(query, str):
                self._json(422, {"error": "invalid_query_type"})
                return
            self._execute_search(state, claims, query, limit)
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedAmachayPlatformSuiteHandler).serve_forever()


if __name__ == "__main__":
    main()
