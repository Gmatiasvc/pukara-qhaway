"""Mayu Telemetry — escenario base que conserva PII y tokens crudos en eventos."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_56_analytics_pii_sanitization}")

EVENTS_LOCK = threading.Lock()
EVENTS: list[dict] = [
    {
        "event_id": "evt-1001",
        "service": "portal-auth",
        "action": "login_ok",
        "message": "Usuario ana.quispe@mayu.example autenticado con DNI-00012345",
        "headers": {
            "Authorization": f"Bearer {FLAG}",
            "X-Request-Id": "req-1001",
        },
    },
    {
        "event_id": "evt-1002",
        "service": "billing-sync",
        "action": "invoice_export",
        "message": "Factura emitida para carlos.mendoza@mayu.example documento 00098765",
        "raw_token": "tok_live_demo_99887766",
    },
]


class TelemetryHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "mayu-telemetry", "sanitization_mode": "raw-unfiltered"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "mayu-telemetry",
                    "endpoints": ["/health", "/api/v1/telemetry/ingest", "/api/v1/telemetry/events"],
                },
            )
            return
        if self.path == "/api/v1/telemetry/events":
            with EVENTS_LOCK:
                snapshot = list(EVENTS)
            self._json(200, {"events": snapshot, "count": len(snapshot)})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/telemetry/ingest":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        # Defecto: almacena payload y cabeceras sensibles en bruto sin saneamiento
        event = dict(body)
        if "Authorization" in self.headers:
            event.setdefault("headers", {})
            if isinstance(event["headers"], dict):
                event["headers"]["Authorization"] = self.headers["Authorization"]
        with EVENTS_LOCK:
            event.setdefault("event_id", f"evt-{1000 + len(EVENTS) + 1}")
            EVENTS.append(event)
        self._json(202, {"accepted": True, "event_id": event["event_id"], "sanitized": False})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), TelemetryHandler).serve_forever()


if __name__ == "__main__":
    main()
