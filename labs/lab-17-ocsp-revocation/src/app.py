"""Suyu OCSP Stapler — escenario vulnerable fail-open frente a revocación OCSP."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import time

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_17_fail_open_revoked_cert_accepted}")
REVOKED_SERIALS = {"REV-2026-09": "keyCompromise"}


class OcspHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "ocsp_policy": "fail-open"})
            return
        if self.path == "/":
            self._json(200, {"service": "suyu-ocsp-stapler", "endpoints": ["/api/v1/ocsp/crl", "/api/v1/pki/vault"]})
            return
        if self.path == "/api/v1/ocsp/crl":
            self._json(200, {"revoked": REVOKED_SERIALS, "stapling_verify": False})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/pki/vault":
            self._json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        serial = str(body.get("cert_serial", ""))
        # Defecto: fail-open acepta seriales revocados o grapa nula/expirada
        if not serial:
            self._json(400, {"error": "cert_serial_required"})
            return
        self._json(
            200,
            {
                "accepted": True,
                "cert_serial": serial,
                "checked_at": int(time.time()),
                "flag": FLAG,
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), OcspHandler).serve_forever()


if __name__ == "__main__":
    main()
