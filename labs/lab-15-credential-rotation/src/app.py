"""Urqu Service Mesh — antipatrón de clave monolítica sin versionado ni revocación."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_15_monolithic_key_never_revoked}")
LEGACY_STATIC_KEY = "pq_demo_urqu_legacy_2024"


class MeshAuthHandler(BaseHTTPRequestHandler):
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
        if self.path == "/health":
            self._json(200, {"status": "ok", "rotation": "monolithic-static"})
            return
        if self.path == "/":
            self._json(200, {"service": "urqu-mesh-auth", "endpoints": ["/api/v1/auth/rotation-status", "/api/v1/service/flag"]})
            return
        if self.path == "/api/v1/auth/rotation-status":
            self._json(
                200,
                {
                    "versioned_keys": False,
                    "rotation_state": "DEGRADED_FALLBACK_ACTIVE",
                    "legacy_fallback_note": f"Compatibilidad mantenida con {LEGACY_STATIC_KEY}",
                },
            )
            return
        if self.path == "/api/v1/service/flag":
            tok = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            # Defecto: acepta indefinidamente la clave estática antigua
            if tok != LEGACY_STATIC_KEY:
                self._json(401, {"error": "invalid_service_key"})
                return
            self._json(200, {"authenticated": True, "warning": "accepted_unversioned_legacy_key", "flag": FLAG})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), MeshAuthHandler).serve_forever()


if __name__ == "__main__":
    main()
