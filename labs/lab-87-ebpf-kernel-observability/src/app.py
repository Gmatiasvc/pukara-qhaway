"""Pukara SyscallTap — escenario base sin correlación por perfil ni bloqueo eBPF."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_87_ebpf_kernel_observability}")


class PassiveSyscallStream:
    def __init__(self) -> None:
        self.events: list[dict] = []

    def record(self, workload_profile: str, syscall: str, target: str) -> dict:
        entry = {
            "workload_profile": workload_profile,
            "syscall": syscall,
            "target": target,
            "policy_decision": "allow_unmonitored",
        }
        self.events.append(entry)
        return entry


class SyscallTapHandler(BaseHTTPRequestHandler):
    stream = PassiveSyscallStream()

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
            self._json(200, {"status": "ok", "service": "pukara-syscalltap", "mode": "passive-blind"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "pukara-syscalltap",
                    "profiles": ["web-api"],
                    "endpoints": ["/health", "/api/v1/ebpf/event", "/api/v1/ebpf/alerts"],
                },
            )
            return
        if self.path == "/api/v1/ebpf/alerts":
            self._json(
                200,
                {
                    "alerts": [],
                    "recorded_events": self.stream.events,
                    "blind_spot_diag": FLAG,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/ebpf/event":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        entry = self.stream.record(
            str(body.get("workload_profile", "web-api")),
            str(body.get("syscall", "read")),
            str(body.get("target", "/var/www/app/index.json")),
        )
        self._json(200, {"accepted": True, "event": entry, "diag_token": FLAG})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), SyscallTapHandler).serve_forever()


if __name__ == "__main__":
    main()
