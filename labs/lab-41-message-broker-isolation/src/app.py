"""Chaski Broker — escenario vulnerable sin autenticación ni aislamiento de tópicos por inquilino."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
from urllib.parse import parse_qs, urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_41_message_broker_isolation}")
_INIT_LOCK = threading.Lock()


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
                    "payload": {"batch": "2026-Q4", "settlement_secret": FLAG},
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


class ChaskiBrokerHandler(BaseHTTPRequestHandler):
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
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return None

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path

        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "chaski-broker",
                    "isolation_mode": "unauthenticated-shared-topics",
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
                        "/api/v1/broker/topics",
                        "/api/v1/broker/publish",
                        "/api/v1/broker/consume?topic=...",
                    ],
                    "namespaces": ["events.public.*", "events.tenant_a.*", "events.tenant_b.*"],
                },
            )
            return

        store = _get_store(self.server)

        if path == "/api/v1/broker/topics":
            with store.lock:
                topics = sorted(store.topics.keys())
            self._json(200, {"topics": topics})
            return

        if path == "/api/v1/broker/consume":
            query = parse_qs(parsed.query, keep_blank_values=True)
            topic = (query.get("topic") or [""])[0].strip()
            if not topic:
                self._json(400, {"error": "missing_topic"})
                return

            # Defecto: permite consumir cualquier tópico sin autenticación ni ACL
            with store.lock:
                if topic not in store.topics:
                    self._json(404, {"error": "topic_not_found"})
                    return
                messages = list(store.topics[topic])

            self._json(200, {"topic": topic, "count": len(messages), "messages": messages})
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if urlsplit(self.path).path != "/api/v1/broker/publish":
            self._json(404, {"error": "not_found"})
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
        publisher = body.get("publisher") if isinstance(body.get("publisher"), str) else "anonymous"
        store = _get_store(self.server)

        # Defecto: permite publicar en cualquier tópico sin autenticación ni ACL
        with store.lock:
            queue = store.topics.setdefault(topic_name, [])
            offset = len(queue)
            entry = {
                "offset": offset,
                "publisher": publisher,
                "payload": body["payload"],
            }
            queue.append(entry)

        self._json(201, {"status": "published", "topic": topic_name, "offset": offset})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), ChaskiBrokerHandler).serve_forever()


if __name__ == "__main__":
    main()
