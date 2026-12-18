"""Qhawariy SIEMEngine — escenario base con texto libre sin correlación ni redacción."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_91_telemetry_detection_engineering}")
FAILURE_THRESHOLD = 5
_STATE_INIT_LOCK = threading.Lock()


def _get_state(server) -> dict:
    with _STATE_INIT_LOCK:
        if not hasattr(server, "_siem_state"):
            server._siem_state = {
                "lock": threading.Lock(),
                "logs": [],
                "failed_events_observed": 0,
            }
        return server._siem_state


def _looks_like_failure(raw_entry: str) -> bool:
    lowered = raw_entry.lower()
    return any(marker in lowered for marker in ("fail", "401", "403", "denied", "unauthorized"))


class QhawariySIEMHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_body_text(self) -> str:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return ""
        return self.rfile.read(length).decode("utf-8", errors="replace")

    def do_GET(self) -> None:  # noqa: N802
        state = _get_state(self.server)
        if self.path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "qhawariy-siemengine",
                    "telemetry_mode": "unstructured-plaintext-only",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "qhawariy-siemengine",
                    "endpoints": [
                        "/health",
                        "/api/v1/siem/ingest",
                        "/api/v1/siem/alerts",
                        "/api/v1/siem/logs",
                    ],
                    "telemetry_mode": "unstructured-plaintext-only",
                    "correlation_rules": "none",
                },
            )
            return
        if self.path == "/api/v1/siem/logs":
            with state["lock"]:
                logs = list(state["logs"])
            self._json(200, {"logs": logs, "count": len(logs), "redacted": False})
            return
        if self.path == "/api/v1/siem/alerts":
            with state["lock"]:
                total_logs = len(state["logs"])
                missed = state["failed_events_observed"]
            response: dict = {
                "alerts": [],
                "count": 0,
                "total_logs": total_logs,
                "telemetry_mode": "unstructured-plaintext-only",
            }
            if missed >= FAILURE_THRESHOLD:
                response["detection_gap_diagnostic"] = {
                    "burst_ignored": True,
                    "missed_failure_events": missed,
                    "unstructured_plaintext_logs": True,
                    "audit_marker": FLAG,
                }
            self._json(200, response)
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/siem/ingest":
            self._json(404, {"error": "not_found"})
            return

        raw_text = self._read_body_text().strip()
        if not raw_text:
            self._json(400, {"error": "empty_event"})
            return

        # Defecto: acepta texto libre sin esquema JSON, sin correlation_id y sin redacción
        state = _get_state(self.server)
        with state["lock"]:
            state["logs"].append(raw_text)
            if _looks_like_failure(raw_text):
                state["failed_events_observed"] += 1
            total = len(state["logs"])

        self._json(
            200,
            {
                "ingested": True,
                "format": "free-text",
                "stored_entry": raw_text,
                "total_logs": total,
                "alerts_generated": 0,
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), QhawariySIEMHandler).serve_forever()


if __name__ == "__main__":
    main()
