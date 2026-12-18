"""Qhawariy Viewer — escenario vulnerable por interpolación sin codificación contextual."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import urllib.parse

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_45_contextual_output_encoding}")


def render_card_raw(title: str, link: str) -> str:
    """Construye tarjeta HTML interpolando texto y URL sin escape contextual."""
    embedded = json.dumps(
        {
            "title": title,
            "link": link,
            "policy_mode": "raw-interpolation",
        },
        ensure_ascii=False,
    )
    return (
        "<!doctype html>\n"
        "<html lang=\"es\">\n"
        "<head><meta charset=\"utf-8\"><title>Qhawariy Card</title></head>\n"
        "<body>\n"
        f"<article class=\"card\" data-title=\"{title}\">\n"
        f"  <h2>{title}</h2>\n"
        f"  <a href=\"{link}\">Abrir recurso</a>\n"
        "</article>\n"
        f"<script id=\"card-state\" type=\"application/json\">{embedded}</script>\n"
        "</body>\n"
        "</html>\n"
    )


class QhawariyViewerHandler(BaseHTTPRequestHandler):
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
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if path == "/health":
            self._json(200, {"status": "ok", "service": "qhawariy-viewer", "policy_mode": "raw-interpolation"})
            return
        if path == "/":
            self._json(
                200,
                {
                    "service": "qhawariy-viewer",
                    "policy_mode": "raw-interpolation",
                    "endpoints": ["/health", "/api/v1/card", "/api/v1/config/debug"],
                },
            )
            return
        if path == "/api/v1/config/debug":
            self._json(
                200,
                {
                    "service": "qhawariy-viewer",
                    "policy_mode": "raw-interpolation",
                    "html_escape": False,
                    "allowed_schemes": "*",
                    "flag": FLAG,
                },
            )
            return
        if path == "/api/v1/card":
            title = qs.get("title", ["Documento Técnico"])[0]
            link = qs.get("link", ["https://viewer.qhawariy.local/docs/1"])[0]
            self._html(200, render_card_raw(title, link))
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), QhawariyViewerHandler).serve_forever()


if __name__ == "__main__":
    main()
