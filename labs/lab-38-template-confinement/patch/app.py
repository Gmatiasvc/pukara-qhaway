"""Chaski Mailer endurecido — plantillas fijas por template_id y lista blanca de campos con escape HTML."""

import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re

TEMPLATE_RE = re.compile(r"\{\{([a-zA-Z0-9_.]+)\}\}")
ALLOWED_FIELDS = {"recipient_name", "ticket_id"}

FIXED_TEMPLATES = {
    "ticket_created": "<p>Hola {{recipient_name}}, tu ticket {{ticket_id}} fue registrado.</p>",
    "ticket_resolved": "<p>Hola {{recipient_name}}, tu ticket {{ticket_id}} fue resuelto.</p>",
}


def render_confined(template_id: object, payload: dict) -> str:
    """Renderiza únicamente plantillas fijas del servidor sobre claves permitidas escapadas."""
    if "template" in payload:
        raise ValueError("client_templates_forbidden")
    if not isinstance(template_id, str) or template_id not in FIXED_TEMPLATES:
        raise ValueError("invalid_template_id")

    safe_context: dict[str, str] = {}
    for field in ALLOWED_FIELDS:
        raw_val = payload.get(field, "")
        if not isinstance(raw_val, str):
            raise ValueError(f"invalid_field_type:{field}")
        safe_context[field] = html.escape(raw_val.strip()[:120], quote=True)

    def _substitute(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in ALLOWED_FIELDS:
            return ""
        return safe_context.get(key, "")

    return TEMPLATE_RE.sub(_substitute, FIXED_TEMPLATES[template_id])


class PatchedChaskiMailerHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "chaski-mailer", "template_mode": "confined-server-templates"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "chaski-mailer",
                    "endpoints": ["/health", "/api/v1/notifications/templates", "/api/v1/notifications/render"],
                    "template_ids": sorted(FIXED_TEMPLATES.keys()),
                    "allowed_fields": sorted(ALLOWED_FIELDS),
                },
            )
            return
        if self.path == "/api/v1/notifications/templates":
            self._json(200, {"templates": FIXED_TEMPLATES})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/notifications/render":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        template_id = body.get("template_id")
        try:
            rendered = render_confined(template_id, body)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, {"template_id": template_id, "rendered": rendered, "mode": "confined"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedChaskiMailerHandler).serve_forever()


if __name__ == "__main__":
    main()
