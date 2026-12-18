"""Andes DataAPI endurecido — lista blanca estática exacta de orígenes CORS y Vary: Origin."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json

ALLOWED_ORIGINS = {"https://portal.andes.local"}


class PatchedAndesDataApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _is_origin_allowed(self, origin: str | None) -> bool:
        return origin is not None and origin in ALLOWED_ORIGINS

    def _send_strict_cors(self, origin: str | None, is_preflight: bool = False) -> None:
        self.send_header("Vary", "Origin")
        if self._is_origin_allowed(origin):
            self.send_header("Access-Control-Allow-Origin", origin)  # type: ignore[arg-type]
            self.send_header("Access-Control-Allow-Credentials", "true")
            if is_preflight:
                self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")

    def _json(self, status: int, data: dict, origin: str | None = None, include_cors: bool = False) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        if include_cors:
            self._send_strict_cors(origin, is_preflight=False)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self) -> None:  # noqa: N802
        if self.path != "/api/v1/profile/keys":
            self._json(404, {"error": "not_found"})
            return
        origin = self.headers.get("Origin")
        if origin is not None and not self._is_origin_allowed(origin):
            self._json(403, {"error": "cors_origin_forbidden"}, origin=origin, include_cors=True)
            return
        self.send_response(204)
        self._send_strict_cors(origin, is_preflight=True)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "andes-data-api", "cors_mode": "exact-allowlist"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "andes-data-api",
                    "cors_mode": "exact-allowlist",
                    "allowed_origins": sorted(ALLOWED_ORIGINS),
                    "endpoints": ["/health", "/api/v1/profile/keys"],
                },
            )
            return
        if self.path == "/api/v1/profile/keys":
            origin = self.headers.get("Origin")
            if origin is not None and not self._is_origin_allowed(origin):
                self._json(403, {"error": "cors_origin_forbidden"}, origin=origin, include_cors=True)
                return
            payload = {
                "profile": {"account": "andes-operator", "workspace": "analytics-qa"},
                "test_credentials": {"api_key": "pq_demo_andes_key_001", "scope": "read:metrics"},
                "cors_mode": "exact-allowlist",
            }
            self._json(200, payload, origin=origin, include_cors=True)
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedAndesDataApiHandler).serve_forever()


if __name__ == "__main__":
    main()
