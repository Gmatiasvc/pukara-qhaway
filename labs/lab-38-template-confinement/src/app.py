"""Chaski Mailer — escenario vulnerable por renderizado de plantillas provistas por el cliente."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_38_template_confinement}")
TEMPLATE_RE = re.compile(r"\{\{([a-zA-Z0-9_.]+)\}\}")

FIXED_TEMPLATES = {
    "ticket_created": "<p>Hola {{recipient_name}}, tu ticket {{ticket_id}} fue registrado.</p>",
    "ticket_resolved": "<p>Hola {{recipient_name}}, tu ticket {{ticket_id}} fue resuelto.</p>",
}


def resolve_path(context: dict, dotted_path: str) -> str:
    """Resuelve rutas con punto sobre el diccionario de contexto."""
    cur: object = context
    for segment in dotted_path.split("."):
        if isinstance(cur, dict) and segment in cur:
            cur = cur[segment]
        else:
            return ""
    return str(cur)


def render_unconfined(template: str, context: dict) -> str:
    return TEMPLATE_RE.sub(lambda match: resolve_path(context, match.group(1)), template)


class ChaskiMailerHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "chaski-mailer", "template_mode": "unconfined-client-template"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "chaski-mailer",
                    "endpoints": ["/health", "/api/v1/notifications/templates", "/api/v1/notifications/render"],
                    "template_ids": sorted(FIXED_TEMPLATES.keys()),
                    "context_sample_keys": ["recipient_name", "ticket_id", "ctx.service"],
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

        template = body.get("template")
        if template is None and isinstance(body.get("template_id"), str):
            template = FIXED_TEMPLATES.get(body["template_id"])
        if not isinstance(template, str) or not template:
            self._json(400, {"error": "missing_template"})
            return

        # Defecto: mezcla datos del cliente con el contexto interno de ejecución
        context = {
            "recipient_name": str(body.get("recipient_name", "Usuario")),
            "ticket_id": str(body.get("ticket_id", "TCK-100")),
            "ctx": {
                "service": "Chaski Mailer",
                "channel": "email",
                "runtime_secret": FLAG,
            },
        }
        rendered = render_unconfined(template, context)
        self._json(200, {"rendered": rendered, "mode": "client-template"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), ChaskiMailerHandler).serve_forever()


if __name__ == "__main__":
    main()
