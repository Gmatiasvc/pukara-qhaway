"""Chaski Broker endurecido — token HMAC-SHA256 de principal y matriz ACL estricta por prefijo."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import threading
import time
from urllib.parse import parse_qs, urlsplit

HMAC_KEY = os.environ.get("CHASKI_BROKER_HMAC_KEY", "pq_demo_41_chaski_broker_hmac_2026").encode("utf-8")
MAX_BODY_BYTES = 32768
TOPIC_NAME_RE = re.compile(r"^events\.[a-z0-9_]+\.[a-z0-9_-]+$")
_INIT_LOCK = threading.Lock()

PRINCIPAL_SECRETS = {
    "tenant_a": "pq_demo_41_tenant_a_secret",
    "tenant_b": "pq_demo_41_tenant_b_secret",
}

TOPIC_ACL: dict[str, dict[str, tuple[str, ...]]] = {
    "tenant_a": {
        "publish": ("events.tenant_a.", "events.public."),
        "consume": ("events.tenant_a.", "events.public."),
    },
    "tenant_b": {
        "publish": ("events.tenant_b.", "events.public."),
        "consume": ("events.tenant_b.", "events.public."),
    },
}


def issue_principal_token(principal: str, ttl_seconds: int = 600, now: int | None = None) -> str:
    """Emite un token HMAC-SHA256 acotado temporalmente para un principal conocido."""
    if principal not in TOPIC_ACL:
        raise ValueError("unknown_principal")
    ts = int(time.time()) if now is None else now
    payload = {"sub": principal, "exp": ts + ttl_seconds}
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(HMAC_KEY, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_principal_token(token: str, now: int | None = None) -> str | None:
    """Valida firma HMAC-SHA256, expiración y existencia del principal en la matriz ACL."""
    if not isinstance(token, str) or token.count(".") != 1:
        return None
    b64, sig = token.split(".", 1)
    expected = hmac.new(HMAC_KEY, b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return None
    try:
        padded = b64 + "=" * (-len(b64) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(claims, dict):
        return None
    sub = claims.get("sub")
    exp = claims.get("exp")
    ts = int(time.time()) if now is None else now
    if (
        not isinstance(sub, str)
        or sub not in TOPIC_ACL
        or not isinstance(exp, int)
        or isinstance(exp, bool)
        or exp <= ts
    ):
        return None
    return sub


def authorize_topic(principal: str, action: str, topic: str) -> None:
    """Valida formato canónico de tópico y pertenencia estricta a los prefijos del principal."""
    if not isinstance(topic, str) or not TOPIC_NAME_RE.fullmatch(topic):
        raise ValueError("invalid_topic_name")
    allowed_prefixes = TOPIC_ACL.get(principal, {}).get(action, ())
    if not any(topic.startswith(prefix) for prefix in allowed_prefixes):
        raise PermissionError("topic_acl_denied")


class _BrokerStore:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.topics: dict[str, list[dict]] = {
            "events.public.announcements": [
                {
                    "offset": 0,
                    "publisher": "chaski-system",
                    "payload": {"notice": "Mantenimiento programado 02:00 UTC"},
                }
            ],
            "events.tenant_a.orders": [
                {
                    "offset": 0,
                    "publisher": "tenant_a_checkout",
                    "payload": {"order_id": "ORD-4101", "status": "confirmed"},
                }
            ],
            "events.tenant_b.payroll": [
                {
                    "offset": 0,
                    "publisher": "tenant_b_hr",
                    "payload": {"batch": "2026-Q4", "settlement_ref": "pq_demo_41_rotated_payroll_ref"},
                }
            ],
        }


def _get_store(server: object) -> _BrokerStore:
    with _INIT_LOCK:
        store = getattr(server, "_broker_store", None)
        if store is None:
            store = _BrokerStore()
            setattr(server, "_broker_store", store)
        return store


class PatchedChaskiBrokerHandler(BaseHTTPRequestHandler):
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

    def _authenticate(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        return verify_principal_token(auth.removeprefix("Bearer ").strip())

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path

        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "chaski-broker",
                    "isolation_mode": "hmac-principal-topic-acl",
                },
            )
            return

        if path == "/":
            self._json(
                200,
                {
                    "service": "chaski-broker",
                    "endpoints": [
                        "/health",
                        "/api/v1/broker/token",
                        "/api/v1/broker/topics",
                        "/api/v1/broker/publish",
                        "/api/v1/broker/consume?topic=...",
                    ],
                    "auth": "Bearer HMAC-SHA256 principal token required",
                },
            )
            return

        principal = self._authenticate()
        if principal is None:
            self._json(401, {"error": "unauthorized"})
            return

        store = _get_store(self.server)

        if path == "/api/v1/broker/topics":
            allowed_prefixes = TOPIC_ACL[principal]["consume"]
            with store.lock:
                visible = sorted(
                    t for t in store.topics.keys() if any(t.startswith(prefix) for prefix in allowed_prefixes)
                )
            self._json(200, {"principal": principal, "topics": visible})
            return

        if path == "/api/v1/broker/consume":
            query = parse_qs(parsed.query, keep_blank_values=True)
            topic = (query.get("topic") or [""])[0].strip()
            if not topic:
                self._json(400, {"error": "missing_topic"})
                return
            try:
                authorize_topic(principal, "consume", topic)
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
                return
            except PermissionError as exc:
                self._json(403, {"error": str(exc)})
                return

            with store.lock:
                if topic not in store.topics:
                    self._json(404, {"error": "topic_not_found"})
                    return
                messages = list(store.topics[topic])

            self._json(
                200,
                {
                    "principal": principal,
                    "topic": topic,
                    "count": len(messages),
                    "messages": messages,
                },
            )
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path

        if path == "/api/v1/broker/token":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            principal = body.get("principal")
            secret = body.get("secret")
            if not isinstance(principal, str) or not isinstance(secret, str):
                self._json(400, {"error": "invalid_credentials_payload"})
                return
            expected = PRINCIPAL_SECRETS.get(principal, "pq_demo_41_dummy_secret")
            if not hmac.compare_digest(expected.encode("utf-8"), secret.encode("utf-8")) or principal not in PRINCIPAL_SECRETS:
                self._json(401, {"error": "invalid_credentials"})
                return
            self._json(200, {"principal": principal, "token": issue_principal_token(principal)})
            return

        if path != "/api/v1/broker/publish":
            self._json(404, {"error": "not_found"})
            return

        principal = self._authenticate()
        if principal is None:
            self._json(401, {"error": "unauthorized"})
            return

        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        topic = body.get("topic")
        if not isinstance(topic, str) or not topic.strip():
            self._json(400, {"error": "missing_topic"})
            return
        if "payload" not in body:
            self._json(400, {"error": "missing_payload"})
            return

        topic_name = topic.strip()
        try:
            authorize_topic(principal, "publish", topic_name)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        except PermissionError as exc:
            self._json(403, {"error": str(exc)})
            return

        store = _get_store(self.server)
        with store.lock:
            queue = store.topics.setdefault(topic_name, [])
            offset = len(queue)
            queue.append(
                {
                    "offset": offset,
                    "publisher": principal,
                    "payload": body["payload"],
                }
            )

        self._json(201, {"status": "published", "principal": principal, "topic": topic_name, "offset": offset})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedChaskiBrokerHandler).serve_forever()


if __name__ == "__main__":
    main()
