"""Llanthu Portal — escenario vulnerable sin CSP restrictiva basada en nonce ni X-Frame-Options."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import urllib.parse

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_46_dom_csp_confinement}")


def render_portal_unconfined(notice: str, user: str) -> str:
    """Renderiza página HTML reflejando parámetros sin escape ni nonce CSP."""
    return (
        "<!doctype html>\n"
        "<html lang=\"es\">\n"
        "<head><meta charset=\"utf-8\"><title>Llanthu Portal</title></head>\n"
        "<body>\n"
        f"<header><h1>Llanthu Portal — {user}</h1></header>\n"
        f"<section class=\"notice\">{notice}</section>\n"
        "<script>document.documentElement.dataset.portalReady = '1';</script>\n"
        "</body>\n"
        "</html>\n"
    )


class LlanthuPortalHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _html(self, status: int, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        # Defecto: omite Content-Security-Policy restrictiva y X-Frame-Options
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if path == "/health":
            self._json(200, {"status": "ok", "service": "llanthu-portal", "csp_mode": "unconfined-no-csp"})
            return
        if path == "/":
            self._json(
                200,
                {
                    "service": "llanthu-portal",
                    "csp_mode": "unconfined-no-csp",
                    "endpoints": ["/health", "/page", "/api/v1/csp/audit"],
                },
            )
            return
        if path == "/api/v1/csp/audit":
            self._json(
                200,
                {
                    "service": "llanthu-portal",
                    "csp_enforced": False,
                    "csp_header": None,
                    "x_frame_options": None,
                    "nonce_per_response": False,
                    "flag": FLAG,
                },
            )
            return
        if path == "/page":
            notice = qs.get("notice", ["Operación nominal del portal"])[0]
            user = qs.get("user", ["analista"])[0]
            self._html(200, render_portal_unconfined(notice, user))
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), LlanthuPortalHandler).serve_forever()


if __name__ == "__main__":
    main()
