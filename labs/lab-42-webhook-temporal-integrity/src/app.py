"""Kuntur Hooks — escenario vulnerable sin firma HMAC, ventana temporal ni control anti-replay."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
from urllib.parse import urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_42_webhook_temporal_integrity}")
ALLOWED_EVENT_TYPES = frozenset({"invoice.paid", "payout.settled", "refund.issued"})
_INIT_LOCK = threading.Lock()


class _WebhookStore:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.events: list[dict] = []
        self.delivery_counts: dict[str, int] = {}


def _get_store(server: object) -> _WebhookStore:
    with _INIT_LOCK:
        store = getattr(server, "_webhook_store", None)
        if store is None:
            store = _WebhookStore()
            setattr(server, "_webhook_store", store)
        return store


class KunturHooksHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_raw_and_json(self) -> tuple[str | None, dict | None]:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw_bytes = self.rfile.read(length) if length > 0 else b"{}"
            raw_body = raw_bytes.decode("utf-8")
            data = json.loads(raw_body or "{}")
            return raw_body, (data if isinstance(data, dict) else None)
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return None, None

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path

        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "kuntur-hooks",
                    "webhook_policy": "unsigned-no-replay-protection",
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
                    "supported_event_types": sorted(ALLOWED_EVENT_TYPES),
                    "integrity_headers_expected": [
                        "X-Webhook-Timestamp",
                        "X-Webhook-Nonce",
                        "X-Webhook-Signature",
                    ],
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

        raw_body, body = self._read_raw_and_json()
        if raw_body is None or body is None:
            self._json(400, {"error": "invalid_json"})
            return

        event_id = body.get("event_id")
        event_type = body.get("event_type")
        if not isinstance(event_id, str) or not event_id.strip():
            self._json(400, {"error": "missing_event_id"})
            return
        if not isinstance(event_type, str) or event_type not in ALLOWED_EVENT_TYPES:
            self._json(400, {"error": "unsupported_event_type"})
            return

        sig_present = bool((self.headers.get("X-Webhook-Signature") or "").strip())
        store = _get_store(self.server)

        # Defecto: ignora firma HMAC, expiración temporal y reutilización de nonce/event_id
        with store.lock:
            count = store.delivery_counts.get(event_id, 0) + 1
            store.delivery_counts[event_id] = count
            record = {
                "event_id": event_id,
                "event_type": event_type,
                "amount": body.get("amount", 0),
                "currency": body.get("currency", "PEN"),
                "delivery_count": count,
            }
            store.events.append(record)

        resp: dict[str, object] = {
            "status": "accepted",
            "event_id": event_id,
            "event_type": event_type,
            "delivery_count": count,
            "signature_verified": False,
            "replay_accepted": count > 1,
        }
        if event_type == "payout.settled" and (not sig_present or count > 1):
            resp["audit_warning"] = "financial_webhook_accepted_without_temporal_integrity"
            resp["flag"] = FLAG

        self._json(200, resp)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), KunturHooksHandler).serve_forever()


if __name__ == "__main__":
    main()
