"""Quipu AuditChain — escenario base con bitácora mutable sin encadenamiento SHA-256."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_86_incident_timeline_reconstruction}")


class MutableTimeline:
    def __init__(self) -> None:
        self.entries = [
            {"id": 1, "ts": 1700000100, "macb": "M.C.", "event": "service_boot"},
            {"id": 2, "ts": 1700000200, "macb": "..C.", "event": "config_loaded"},
        ]

    def append(self, ts: int, macb: str, event: str) -> dict:
        entry = {"id": len(self.entries) + 1, "ts": ts, "macb": macb, "event": event}
        self.entries.append(entry)
        return entry

    def modify(self, entry_id: int, ts: int, event: str) -> dict | None:
        for item in self.entries:
            if item["id"] == entry_id:
                item["ts"] = ts
                item["event"] = event
                return item
        return None


class AuditChainHandler(BaseHTTPRequestHandler):
    timeline = MutableTimeline()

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
            self._json(200, {"status": "ok", "service": "quipu-auditchain", "mode": "mutable-unchained"})
            return
        if self.path == "/":
            self._json(200, {"service": "quipu-auditchain", "entries": len(self.timeline.entries)})
            return
        if self.path == "/api/v1/timeline/verify":
            self._json(
                200,
                {
                    "integrity_mode": "unchained",
                    "entries": self.timeline.entries,
                    "audit_diag_flag": FLAG,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        if self.path == "/api/v1/timeline/append":
            entry = self.timeline.append(int(body.get("ts", 0)), str(body.get("macb", "....")), str(body.get("event", "")))
            self._json(200, {"entry": entry})
            return
        if self.path == "/api/v1/timeline/modify":
            updated = self.timeline.modify(int(body.get("id", 0)), int(body.get("ts", 0)), str(body.get("event", "")))
            if updated is None:
                self._json(404, {"error": "entry_not_found"})
                return
            self._json(200, {"modified": updated, "flag": FLAG})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), AuditChainHandler).serve_forever()


if __name__ == "__main__":
    main()
