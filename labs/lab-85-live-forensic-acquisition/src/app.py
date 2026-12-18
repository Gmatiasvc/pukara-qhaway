"""Qhawariy EvidenceCollector — escenario base con adquisición mutable y sin orden RFC 3227."""

import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_85_live_forensic_acquisition}")

INITIAL_LIVE_STATE = {
    "volatile_memory": {"sample": "heap_region_01", "mutations": 0},
    "process_fds": {"sample": "fd_table_pid_412", "mutations": 0},
    "network_sockets": {"sample": "tcp_state_snapshot", "mutations": 0},
    "disk_logs": {"sample": "journal_segment_09", "mutations": 0},
}


class EvidenceStore:
    def __init__(self) -> None:
        self.live_state = copy.deepcopy(INITIAL_LIVE_STATE)
        self.last_bundle: dict | None = None

    def collect_mutable(self, requested_order: list[str]) -> dict:
        captured = []
        # Defecto: recorre orden arbitrario y muta el estado vivo durante la lectura
        for key in requested_order:
            if key in self.live_state:
                self.live_state[key]["mutations"] += 1
                captured.append({"artifact": key, "data": self.live_state[key]["sample"], "sha256": None})
        self.last_bundle = {
            "mode": "mutable-adhoc",
            "order": requested_order,
            "source_mutations": sum(v["mutations"] for v in self.live_state.values()),
            "captured": captured,
            "custody_signed": False,
            "diag_token": FLAG,
        }
        return self.last_bundle


STORE = EvidenceStore()


class EvidenceCollectorHandler(BaseHTTPRequestHandler):
    store = STORE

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
            self._json(200, {"status": "ok", "service": "qhawariy-evidence-collector", "policy": "mutable-adhoc"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "qhawariy-evidence-collector",
                    "artifacts": sorted(INITIAL_LIVE_STATE.keys()),
                    "endpoints": ["/health", "/api/v1/forensics/collect", "/api/v1/forensics/bundle"],
                },
            )
            return
        if self.path == "/api/v1/forensics/bundle":
            if self.store.last_bundle is None:
                self.store.collect_mutable(["disk_logs", "volatile_memory"])
            self._json(200, self.store.last_bundle or {})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/forensics/collect":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        order = body.get("order") or ["disk_logs", "volatile_memory"]
        if not isinstance(order, list) or not all(isinstance(x, str) for x in order):
            self._json(400, {"error": "invalid_order_list"})
            return
        bundle = self.store.collect_mutable(order)
        self._json(200, bundle)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), EvidenceCollectorHandler).serve_forever()


if __name__ == "__main__":
    main()
