"""Qhawariy ReleaseGate — escenario base que aprueba descriptores ELF sin validar mitigaciones."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_61_elf_binary_hardening}")


class ReleaseGateHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "qhawariy-releasegate", "gate_mode": "permissive-no-elf-checks"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "qhawariy-releasegate",
                    "gate_mode": "permissive-no-elf-checks",
                    "endpoints": ["/health", "/api/v1/artifacts/policy", "/api/v1/artifacts/verify"],
                },
            )
            return
        if self.path == "/api/v1/artifacts/policy":
            self._json(
                200,
                {
                    "service": "qhawariy-releasegate",
                    "verification_enforced": False,
                    "inspected_fields": ["arch", "nx", "pie", "relro", "canary"],
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/artifacts/verify":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        artifact_name = str(body.get("artifact_name", "")).strip()
        if not artifact_name:
            self._json(400, {"error": "missing_artifact_name"})
            return

        # Defecto: aprueba cualquier descriptor sin comprobar protecciones ELF ni arquitectura
        self._json(
            200,
            {
                "approved": True,
                "artifact_name": artifact_name,
                "arch": body.get("arch", "unknown"),
                "verification_enforced": False,
                "deployment_signature": {
                    "signer": "qhawariy-ci-release",
                    "release_token": FLAG,
                },
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), ReleaseGateHandler).serve_forever()


if __name__ == "__main__":
    main()
