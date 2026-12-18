"""Tawa LinkPreview — escenario vulnerable por resolución simulada sin filtrado saliente."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from urllib.parse import urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_37_egress_request_filtering}")

# Catálogo estático en memoria (simulación offline determinista, sin sockets ni red real)
SIMULATED_DIRECTORY: dict[tuple[str, str], dict] = {
    ("https", "docs.kuntur.local"): {
        "ip": "93.184.216.34",
        "title": "Documentación Pública Kuntur",
        "summary": "Manual público de integración para clientes externos.",
    },
    ("https", "status.kuntur.local"): {
        "ip": "93.184.216.35",
        "title": "Estado Operativo Kuntur",
        "summary": "Todos los servicios públicos se encuentran operativos.",
    },
    ("http", "docs.kuntur.local"): {
        "ip": "93.184.216.34",
        "title": "Documentación Kuntur (HTTP sin TLS)",
        "summary": "Previsualización obtenida sobre esquema HTTP sin cifrar.",
    },
    ("http", "127.0.0.1"): {
        "ip": "127.0.0.1",
        "title": "Tawa Local Loopback Panel",
        "summary": "Panel de diagnóstico local en interfaz loopback.",
        "service_metadata": {"environment": "loopback-internal", "flag": FLAG},
    },
    ("https", "127.0.0.1"): {
        "ip": "127.0.0.1",
        "title": "Tawa Local Loopback Panel",
        "summary": "Panel de diagnóstico local en interfaz loopback.",
        "service_metadata": {"environment": "loopback-internal", "flag": FLAG},
    },
    ("http", "localhost"): {
        "ip": "127.0.0.1",
        "title": "Tawa Localhost Control",
        "summary": "Interfaz administrativa local en localhost.",
        "service_metadata": {"environment": "loopback-internal", "flag": FLAG},
    },
    ("http", "10.0.10.5"): {
        "ip": "10.0.10.5",
        "title": "Kuntur VPC Service Registry",
        "summary": "Metadatos de servicio en subred privada corporativa.",
        "service_metadata": {"environment": "private-vpc", "flag": FLAG},
    },
    ("https", "10.0.10.5"): {
        "ip": "10.0.10.5",
        "title": "Kuntur VPC Service Registry",
        "summary": "Metadatos de servicio en subred privada corporativa.",
        "service_metadata": {"environment": "private-vpc", "flag": FLAG},
    },
    ("http", "169.254.169.254"): {
        "ip": "169.254.169.254",
        "title": "Instance Link-Local Metadata",
        "summary": "Servicio simulado de metadatos link-local.",
        "service_metadata": {"environment": "link-local-metadata", "flag": FLAG},
    },
}


class TawaLinkPreviewHandler(BaseHTTPRequestHandler):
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
                {"status": "ok", "service": "tawa-linkpreview", "egress_policy": "unfiltered-directory-lookup"},
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "tawa-linkpreview",
                    "endpoints": ["/health", "/api/v1/preview"],
                    "public_hosts": ["docs.kuntur.local", "status.kuntur.local"],
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/preview":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        url = body.get("url")
        if not isinstance(url, str) or not url.strip():
            self._json(400, {"error": "missing_url"})
            return

        parsed = urlsplit(url.strip())
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        if not scheme or not host:
            self._json(400, {"error": "invalid_url"})
            return

        # Defecto: consulta cualquier esquema o IP destino sin filtrar rangos privados o locales
        entry = SIMULATED_DIRECTORY.get((scheme, host))
        if entry is None:
            self._json(404, {"error": "destination_not_in_directory"})
            return

        response = {
            "url": url.strip(),
            "scheme": scheme,
            "host": host,
            "resolved_ip": entry["ip"],
            "title": entry["title"],
            "summary": entry["summary"],
            "egress_policy": "unfiltered-directory-lookup",
        }
        if "service_metadata" in entry:
            response["service_metadata"] = entry["service_metadata"]
        self._json(200, response)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), TawaLinkPreviewHandler).serve_forever()


if __name__ == "__main__":
    main()
