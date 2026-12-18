"""Ayllu Edge TLS Policy endurecido — solo TLS 1.3 con AEAD/ECDHE y HSTS estricto."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json

TLS13_SUITES = {"TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}
HSTS_VALUE = "max-age=31536000; includeSubDomains; preload"


class PatchedTlsEdgeHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Strict-Transport-Security", HSTS_VALUE)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "tls_policy": "tls13-only"})
            return
        if self.path in ("/", "/api/v1/edge/policy"):
            self._json(200, {"protocols": ["TLSv1.3"], "hsts_enabled": True, "forward_secrecy": "mandatory"})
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
        if proto != "TLSv1.3" or cipher not in TLS13_SUITES:
            self._json(403, {"error": "insecure_protocol_or_cipher_rejected"})
            return
        self._json(200, {"negotiated": "TLSv1.3", "cipher": cipher, "forward_secrecy": True})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedTlsEdgeHandler).serve_forever()


if __name__ == "__main__":
    main()
