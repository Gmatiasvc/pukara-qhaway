"""Llanthu Portal endurecido — CSP estricta con nonce por respuesta, X-Frame-Options y escape HTML."""

import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import urllib.parse


def build_strict_csp(nonce: str) -> str:
    """Construye la cabecera Content-Security-Policy estricta con nonce efímero."""
    return (
        f"default-src 'self'; "
        f"script-src 'nonce-{nonce}' 'strict-dynamic'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'"
    )


def render_portal_confined(notice: str, user: str, nonce: str) -> str:
    """Renderiza página HTML escapando parámetros reflejados y autorizando script por nonce."""
    safe_notice = html.escape(notice, quote=True)
    safe_user = html.escape(user, quote=True)
    safe_nonce = html.escape(nonce, quote=True)
    return (
        "<!doctype html>\n"
        "<html lang=\"es\">\n"
        "<head><meta charset=\"utf-8\"><title>Llanthu Portal</title></head>\n"
        "<body>\n"
        f"<header><h1>Llanthu Portal — {safe_user}</h1></header>\n"
        f"<section class=\"notice\">{safe_notice}</section>\n"
        f"<script nonce=\"{safe_nonce}\">document.documentElement.dataset.portalReady = '1';</script>\n"
        "</body>\n"
        "</html>\n"
    )


class PatchedLlanthuPortalHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _html(self, status: int, body: str, csp_header: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", csp_header)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if path == "/health":
            self._json(200, {"status": "ok", "service": "llanthu-portal", "csp_mode": "strict-nonce-csp"})
            return
        if path == "/":
            self._json(
                200,
                {
                    "service": "llanthu-portal",
                    "csp_mode": "strict-nonce-csp",
                    "endpoints": ["/health", "/page", "/api/v1/csp/audit"],
                },
            )
            return
        if path == "/api/v1/csp/audit":
            self._json(
                200,
                {
                    "service": "llanthu-portal",
                    "csp_enforced": True,
                    "nonce_per_response": True,
                    "x_frame_options": "DENY",
                    "policy_directives": [
                        "default-src 'self'",
                        "script-src 'nonce-<ephemeral>' 'strict-dynamic'",
                        "object-src 'none'",
                        "base-uri 'none'",
                        "frame-ancestors 'none'",
                    ],
                },
            )
            return
        if path == "/page":
            notice = qs.get("notice", ["Operación nominal del portal"])[0]
            user = qs.get("user", ["analista"])[0]
            nonce = secrets.token_urlsafe(16)
            csp = build_strict_csp(nonce)
            self._html(200, render_portal_confined(notice, user, nonce), csp)
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedLlanthuPortalHandler).serve_forever()


if __name__ == "__main__":
    main()
