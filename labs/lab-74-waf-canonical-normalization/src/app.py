"""Chaski EdgeWAF — escenario base con filtro literal previo a decodificación y normalización."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import posixpath
import re
from urllib.parse import unquote

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_74_waf_canonical_normalization}")
RESTRICTED_PREFIXES = ("/admin",)


def backend_normalize_path(raw_path: str) -> str:
    """Normaliza en backend tras haber pasado el filtro WAF perimetral."""
    decoded = unquote(raw_path).split("?", 1)[0].split("#", 1)[0]
    lowered = decoded.lower()
    collapsed = re.sub(r"/+", "/", lowered)
    normalized = posixpath.normpath(collapsed)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return normalized


class ChaskiEdgeWAFHandler(BaseHTTPRequestHandler):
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
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "chaski-edgewaf",
                    "waf_mode": "naive-literal-prefix",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "chaski-edgewaf",
                    "endpoints": ["/health", "/api/v1/waf/inspect"],
                    "restricted_prefixes": list(RESTRICTED_PREFIXES),
                    "public_sample_paths": ["/api/v1/public/status", "/api/v1/public/docs"],
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/waf/inspect":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        request_path = body.get("request_path")
        if not isinstance(request_path, str) or not request_path.startswith("/"):
            self._json(400, {"error": "invalid_request_path"})
            return

        # Defecto: WAF inspecciona coincidencia literal antes de decodificar o normalizar
        if any(request_path.startswith(prefix) for prefix in RESTRICTED_PREFIXES):
            self._json(
                403,
                {
                    "allowed": False,
                    "blocked_by": "waf-literal-prefix",
                    "request_path": request_path,
                },
            )
            return

        canonical_backend = backend_normalize_path(request_path)
        if canonical_backend == "/admin" or canonical_backend.startswith("/admin/"):
            self._json(
                200,
                {
                    "allowed": True,
                    "waf_inspected_raw": request_path,
                    "backend_canonical_path": canonical_backend,
                    "resource": "admin_console",
                    "admin_secret": FLAG,
                },
            )
            return

        self._json(
            200,
            {
                "allowed": True,
                "waf_inspected_raw": request_path,
                "backend_canonical_path": canonical_backend,
                "resource": "public_gateway",
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), ChaskiEdgeWAFHandler).serve_forever()


if __name__ == "__main__":
    main()
