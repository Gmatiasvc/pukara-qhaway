"""Kuntur Hooks endurecido — firma HMAC-SHA256, ventana <= 300s y caché thread-safe de nonces."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import threading
import time
from urllib.parse import urlsplit

WEBHOOK_SECRET = os.environ.get("KUNTUR_WEBHOOK_SECRET", "pq_demo_42_kuntur_webhook_secret_2026")
MAX_TIMESTAMP_SKEW_SECONDS = 300
MAX_BODY_BYTES = 65536
MAX_NONCE_CACHE = 10000
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{12,128}$")
HEX_SIG_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_EVENT_TYPES = frozenset({"invoice.paid", "payout.settled", "refund.issued"})
_INIT_LOCK = threading.Lock()


def sign_webhook(
    ts: int | str,
    nonce: str,
    raw_body: str | bytes,
    secret: str = WEBHOOK_SECRET,
) -> str:
    """Calcula HMAC-SHA256(secret, f'{ts}.{nonce}.{raw_body}') en hexadecimal."""
    body_text = raw_body.decode("utf-8") if isinstance(raw_body, bytes) else raw_body
    signing_input = f"{ts}.{nonce}.{body_text}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()


class _HardenedWebhookStore:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.used_nonces: dict[str, int] = {}
        self.events: list[dict] = []


def _get_store(server: object) -> _HardenedWebhookStore:
    with _INIT_LOCK:
        store = getattr(server, "_webhook_store", None)
        if store is None:
            store = _HardenedWebhookStore()
            setattr(server, "_webhook_store", store)
        return store


def _prune_expired_nonces(store: _HardenedWebhookStore, now_ts: int) -> None:
    cutoff = now_ts - MAX_TIMESTAMP_SKEW_SECONDS
    expired = [nonce for nonce, recorded_ts in store.used_nonces.items() if recorded_ts < cutoff]
    for nonce in expired:
        del store.used_nonces[nonce]
    if len(store.used_nonces) >= MAX_NONCE_CACHE:
        oldest = sorted(store.used_nonces.items(), key=lambda kv: kv[1])[: len(store.used_nonces) - MAX_NONCE_CACHE + 1]
        for nonce, _ in oldest:
            del store.used_nonces[nonce]


def process_signed_webhook(
    store: _HardenedWebhookStore,
    headers: dict[str, str],
    raw_body_bytes: bytes,
    now: int | None = None,
) -> tuple[int, dict]:
    """Valida firma HMAC-SHA256, ventana temporal <= 300s y unicidad del nonce."""
    norm_headers = {k.lower(): v.strip() for k, v in headers.items()}
    ts_raw = norm_headers.get("x-webhook-timestamp", "")
    nonce = norm_headers.get("x-webhook-nonce", "")
    sig_raw = norm_headers.get("x-webhook-signature", "")

    if not ts_raw or not nonce or not sig_raw:
        return 401, {"error": "missing_integrity_headers"}

    if not ts_raw.isascii() or not ts_raw.isdigit():
        return 400, {"error": "invalid_timestamp"}

    ts = int(ts_raw)
    now_ts = int(time.time()) if now is None else now
    if abs(now_ts - ts) > MAX_TIMESTAMP_SKEW_SECONDS:
        return 401, {"error": "timestamp_outside_window"}

    if not NONCE_RE.fullmatch(nonce):
        return 400, {"error": "invalid_nonce_format"}

    try:
        raw_body = raw_body_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return 400, {"error": "invalid_utf8_body"}

    sig_norm = sig_raw[7:] if sig_raw.startswith("sha256=") else sig_raw
    sig_lower = sig_norm.lower()
    if not HEX_SIG_RE.fullmatch(sig_lower):
        return 401, {"error": "invalid_signature_format"}

    expected_sig = sign_webhook(ts_raw, nonce, raw_body)
    if not hmac.compare_digest(expected_sig, sig_lower):
        return 401, {"error": "invalid_hmac_signature"}

    try:
        payload = json.loads(raw_body)
    except json.JSONDecodeError:
        return 400, {"error": "invalid_json"}

    if not isinstance(payload, dict):
        return 400, {"error": "payload_must_be_object"}

    event_id = payload.get("event_id")
    event_type = payload.get("event_type")
    if not isinstance(event_id, str) or not event_id.strip() or len(event_id) > 64:
        return 400, {"error": "invalid_event_id"}
    if not isinstance(event_type, str) or event_type not in ALLOWED_EVENT_TYPES:
        return 400, {"error": "unsupported_event_type"}

    with store.lock:
        _prune_expired_nonces(store, now_ts)
        if nonce in store.used_nonces:
            return 409, {"error": "duplicate_nonce_replay"}
        store.used_nonces[nonce] = ts
        store.events.append(
            {
                "event_id": event_id,
                "event_type": event_type,
                "amount": payload.get("amount", 0),
                "currency": payload.get("currency", "PEN"),
                "timestamp": ts,
            }
        )

    return 200, {
        "status": "accepted",
        "event_id": event_id,
        "event_type": event_type,
        "integrity": "verified-hmac-ts-nonce",
    }


class PatchedKunturHooksHandler(BaseHTTPRequestHandler):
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
        path = urlsplit(self.path).path

        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "kuntur-hooks",
                    "webhook_policy": "hmac-sha256-timestamp-nonce",
                    "max_skew_seconds": MAX_TIMESTAMP_SKEW_SECONDS,
                },
            )
            return

        if path == "/":
            self._json(
                200,
                {
                    "service": "kuntur-hooks",
                    "endpoints": [
                        "/health",
                        "/api/v1/webhooks/events",
                        "/api/v1/webhooks/dispatch",
                    ],
                    "required_headers": [
                        "X-Webhook-Timestamp",
                        "X-Webhook-Nonce",
                        "X-Webhook-Signature",
                    ],
                    "max_skew_seconds": MAX_TIMESTAMP_SKEW_SECONDS,
                },
            )
            return

        if path == "/api/v1/webhooks/events":
            store = _get_store(self.server)
            with store.lock:
                events = list(store.events)
            self._json(200, {"count": len(events), "events": events})
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if urlsplit(self.path).path != "/api/v1/webhooks/dispatch":
            self._json(404, {"error": "not_found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            self._json(400, {"error": "invalid_content_length"})
            return
        if length <= 0 or length > MAX_BODY_BYTES:
            self._json(413 if length > MAX_BODY_BYTES else 400, {"error": "invalid_body_length"})
            return

        raw_body_bytes = self.rfile.read(length)
        headers_dict = {k: v for k, v in self.headers.items()}
        status, resp = process_signed_webhook(_get_store(self.server), headers_dict, raw_body_bytes)
        self._json(status, resp)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedKunturHooksHandler).serve_forever()


if __name__ == "__main__":
    main()
