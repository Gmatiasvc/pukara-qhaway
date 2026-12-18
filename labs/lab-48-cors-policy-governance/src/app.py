"""Andes DataAPI — escenario vulnerable por reflexión arbitraria de Origin en CORS."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_48_cors_policy_governance}")
TRUSTED_DEMO_ORIGIN = "https://portal.andes.local"


class AndesDataApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send_cors_reflection(self, origin: str | None, is_preflight: bool = False) -> None:
        if origin is not None:
            # Defecto: refleja cualquier cabecera Origin recibida junto con Allow-Credentials: true
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            if is_preflight:
                self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")

    def _json(self, status: int, data: dict, origin: str | None = None) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self._send_cors_reflection(origin, is_preflight=False)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self) -> None:  # noqa: N802
        if self.path != "/api/v1/profile/keys":
            self._json(404, {"error": "not_found"})
            return
        origin = self.headers.get("Origin")
        self.send_response(204)
        self._send_cors_reflection(origin, is_preflight=True)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "andes-data-api", "cors_mode": "reflect-arbitrary-origin"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "andes-data-api",
                    "cors_mode": "reflect-arbitrary-origin",
                    "endpoints": ["/health", "/api/v1/profile/keys"],
                },
            )
            return
        if self.path == "/api/v1/profile/keys":
            origin = self.headers.get("Origin")
            payload: dict[str, object] = {
                "profile": {"account": "andes-operator", "workspace": "analytics-qa"},
                "test_credentials": {"api_key": "pq_demo_andes_key_001", "scope": "read:metrics"},
                "cors_mode": "reflect-arbitrary-origin",
            }
            if origin is not None and origin != TRUSTED_DEMO_ORIGIN:
                payload["cors_exposure"] = "arbitrary_origin_with_credentials"
                payload["reflected_origin"] = origin
                payload["flag"] = FLAG
            self._json(200, payload, origin=origin)
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), AndesDataApiHandler).serve_forever()


if __name__ == "__main__":
    main()
