"""Servicio HTTP de conciliación (IntiPay FinTech S.A.) — escenario vulnerable Lab 01."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

PORT = int(os.environ.get("API_PORT", "8000"))

INDEX_HTML = """<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <title>IntiPay — Pasarela de Conciliación B2B</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 720px; margin: 3rem auto; padding: 0 1.25rem; color: #0f172a; }
    .badge { display: inline-block; background: #fee2e2; color: #991b1b; padding: 0.2rem 0.55rem; border-radius: 4px; font-size: 0.8rem; font-weight: 600; }
    code { background: #f1f5f9; padding: 0.15rem 0.35rem; border-radius: 4px; }
  </style>
</head>
<body>
  <span class="badge">QA-LAN</span>
  <h1>IntiPay FinTech · Motor de Conciliación</h1>
  <p>Estado operativo de la pasarela B2B. Consulte <code>/api/v1/status</code> para telemetría básica de disponibilidad.</p>
</body>
</html>
"""


class IntiPayHandler(BaseHTTPRequestHandler):
    server_version = "IntiPay-App/2.4.1"
    sys_version = "Python/3.12.2"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send_leak_headers(self) -> None:
        # Fuga intencional: versión de runtime y ubicación del demonio interno de telemetría
        self.send_header("X-Powered-By", "IntiPay-Gateway/2.4.1 (Python/3.12.2)")
        self.send_header("X-Telemetry-Node", "tcp://0.0.0.0:9101 (daemon metrics_v2)")

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/" or self.path == "/index.html":
            body = INDEX_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._send_leak_headers()
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/api/v1/status":
            payload = json.dumps(
                {
                    "service": "intipay-reconciliation",
                    "status": "operational",
                    "telemetry_sync": "active",
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self._send_leak_headers()
            self.end_headers()
            self.wfile.write(payload)
            return

        if self.path == "/health":
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self._send_leak_headers()
        self.end_headers()
        self.wfile.write(b'{"error":"not_found"}')


def main() -> None:
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), IntiPayHandler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
