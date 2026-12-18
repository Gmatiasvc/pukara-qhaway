"""Ayllu Edge TLS Policy — escenario vulnerable a downgrade TLS 1.0 y ausencia de HSTS."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_18_tls10_static_rsa_and_no_hsts}")
ALLOWED_LEGACY = {"TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
WEAK_CIPHERS = {"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_AES_256_GCM_SHA384"}


class TlsEdgeHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        # Defecto: omite cabecera Strict-Transport-Security
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "tls_policy": "legacy-permissive"})
            return
        if self.path in ("/", "/api/v1/edge/policy"):
            self._json(200, {"protocols": sorted(ALLOWED_LEGACY), "hsts_enabled": False, "negotiate_endpoint": "/api/v1/edge/negotiate"})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/edge/negotiate":
            self._json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        proto = str(body.get("protocol", ""))
        cipher = str(body.get("cipher", ""))
        if proto not in ALLOWED_LEGACY or cipher not in WEAK_CIPHERS:
            self._json(400, {"error": "unsupported_handshake"})
            return
        res = {"negotiated": proto, "cipher": cipher}
        if proto in ("TLSv1.0", "TLSv1.1") or cipher.startswith("TLS_RSA_"):
            res["downgrade_confirmed"] = True
            res["flag"] = FLAG
        self._json(200, res)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), TlsEdgeHandler).serve_forever()


if __name__ == "__main__":
    main()
