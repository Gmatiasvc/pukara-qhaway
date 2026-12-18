"""Qhawariy Viewer endurecido — escape contextual HTML, JSON seguro y validación de esquema URL."""

import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import urllib.parse

ALLOWED_SCHEMES = {"https", "http"}


def validate_safe_link(raw_link: str) -> str:
    """Valida que la URL use únicamente esquema http o https sin caracteres de control."""
    cleaned = raw_link.strip()
    if not cleaned or any(ord(ch) < 32 for ch in cleaned):
        raise ValueError("invalid_link_control_chars")
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES or not parsed.netloc:
        raise ValueError("disallowed_url_scheme")
    return cleaned


def safe_json_dumps(data: dict) -> str:
    """Serializa JSON neutralizando delimitadores HTML dentro de etiquetas script."""
    encoded = json.dumps(data, ensure_ascii=True)
    return (
        encoded.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("/", "\\/")
    )


def render_card_safe(title: str, link: str) -> str:
    """Renderiza la tarjeta aplicando escape contextual por cada frontera sintáctica."""
    validated_link = validate_safe_link(link)
    safe_title = html.escape(title, quote=True)
    safe_link = html.escape(validated_link, quote=True)
    safe_embedded = safe_json_dumps(
        {
            "title": title,
            "link": validated_link,
            "policy_mode": "contextual-encoding",
        }
    )
    return (
        "<!doctype html>\n"
        "<html lang=\"es\">\n"
        "<head><meta charset=\"utf-8\"><title>Qhawariy Card</title></head>\n"
        "<body>\n"
        f"<article class=\"card\" data-title=\"{safe_title}\">\n"
        f"  <h2>{safe_title}</h2>\n"
        f"  <a href=\"{safe_link}\" rel=\"noopener noreferrer\">Abrir recurso</a>\n"
        "</article>\n"
        f"<script id=\"card-state\" type=\"application/json\">{safe_embedded}</script>\n"
        "</body>\n"
        "</html>\n"
    )


class PatchedQhawariyViewerHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _html(self, status: int, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if path == "/health":
            self._json(200, {"status": "ok", "service": "qhawariy-viewer", "policy_mode": "contextual-encoding"})
            return
        if path == "/":
            self._json(
                200,
                {
                    "service": "qhawariy-viewer",
                    "policy_mode": "contextual-encoding",
                    "allowed_schemes": sorted(ALLOWED_SCHEMES),
                    "endpoints": ["/health", "/api/v1/card", "/api/v1/config/debug"],
                },
            )
            return
        if path == "/api/v1/config/debug":
            self._json(
                200,
                {
                    "service": "qhawariy-viewer",
                    "policy_mode": "contextual-encoding",
                    "html_escape": True,
                    "allowed_schemes": sorted(ALLOWED_SCHEMES),
                },
            )
            return
        if path == "/api/v1/card":
            title = qs.get("title", ["Documento Técnico"])[0]
            link = qs.get("link", ["https://viewer.qhawariy.local/docs/1"])[0]
            try:
                rendered = render_card_safe(title, link)
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
                return
            self._html(200, rendered)
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedQhawariyViewerHandler).serve_forever()


if __name__ == "__main__":
    main()
