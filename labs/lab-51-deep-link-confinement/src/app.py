"""Chaski MobileRouter — escenario base con despacho permisivo de esquemas personalizados."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import urllib.parse

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_51_deep_link_confinement}")
PUBLIC_ROUTES = ["/v1/receipts", "/v1/profile", "/v1/notifications"]
SENSITIVE_ROUTES = {"/internal/export-token", "/admin/export"}


def _extract_route(parsed: urllib.parse.SplitResult) -> str:
    scheme = parsed.scheme.lower()
    if scheme in ("http", "https"):
        return parsed.path or "/"
    if parsed.netloc and parsed.path:
        return f"/{parsed.netloc}{parsed.path}"
    if parsed.netloc:
        return f"/{parsed.netloc}"
    return parsed.path or "/"


class ChaskiMobileRouterHandler(BaseHTTPRequestHandler):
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
                    "service": "chaski-mobilerouter",
                    "deeplink_mode": "unconfined-custom-scheme",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "chaski-mobilerouter",
                    "endpoints": [
                        "/health",
                        "/api/v1/deeplink/routes",
                        "/api/v1/deeplink/dispatch",
                    ],
                    "accepted_schemes": ["apaychay://", "http://", "https://"],
                    "public_routes": PUBLIC_ROUTES,
                },
            )
            return
        if self.path == "/api/v1/deeplink/routes":
            self._json(
                200,
                {
                    "public_routes": PUBLIC_ROUTES,
                    "internal_actions": ["export_session"],
                    "domain_verification_required": False,
                },
            )
            return
        if self.path == "/.well-known/assetlinks.json":
            self._json(200, {"verified": False, "enforced": False, "targets": []})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/deeplink/dispatch":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        uri = body.get("uri")
        if not isinstance(uri, str) or not uri.strip():
            self._json(400, {"error": "missing_uri"})
            return

        parsed = urllib.parse.urlsplit(uri.strip())
        if not parsed.scheme:
            self._json(400, {"error": "missing_scheme"})
            return

        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        route = _extract_route(parsed)
        action = str(body.get("action") or qs.get("action", ["view"])[0])
        next_url = body.get("next_url") or qs.get("next_url", [None])[0]

        # Defecto: acepta apaychay://, next_url y acciones sensibles sin verificar dominio ni firma
        is_sensitive = (
            route in SENSITIVE_ROUTES
            or action == "export_session"
            or isinstance(next_url, str) and bool(next_url.strip())
        )
        response = {
            "dispatched": True,
            "scheme": parsed.scheme.lower(),
            "host": parsed.netloc,
            "route": route,
            "action": action,
            "next_url": next_url,
            "verified_app_link": False,
        }
        if is_sensitive:
            response["session_bridge_token"] = FLAG
        self._json(200, response)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), ChaskiMobileRouterHandler).serve_forever()


if __name__ == "__main__":
    main()
