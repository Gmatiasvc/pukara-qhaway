"""Rumi Signer API — antipatrón de prefijo secreto SHA256(secret || msg) vulnerable a extensión."""

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from urllib.parse import parse_qs, urlparse

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_12_merkle_damgard_length_extension}")
SECRET_PREFIX = b"pq_demo_rumi_16b"  # exactamente 16 bytes
SAMPLE_DATA = b"role=viewer&file=readme.txt"


def sign_insecure(data: bytes) -> str:
    return hashlib.sha256(SECRET_PREFIX + data).hexdigest()


class SignerHandler(BaseHTTPRequestHandler):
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
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._json(200, {"status": "ok", "mac": "insecure-sha256-prefix"})
            return
        if parsed.path == "/":
            self._json(200, {"service": "rumi-signer", "endpoints": ["/api/v1/sign/sample", "/api/v1/files/download?data_hex=...&sig=..."]})
            return
        if parsed.path == "/api/v1/sign/sample":
            self._json(
                200,
                {
                    "data_hex": SAMPLE_DATA.hex(),
                    "data_ascii": SAMPLE_DATA.decode("ascii"),
                    "sig": sign_insecure(SAMPLE_DATA),
                    "key_len": len(SECRET_PREFIX),
                },
            )
            return
        if parsed.path == "/api/v1/files/download":
            qs = parse_qs(parsed.query)
            data_hex = (qs.get("data_hex") or [""])[0]
            sig = (qs.get("sig") or [""])[0]
            try:
                raw_data = bytes.fromhex(data_hex)
            except ValueError:
                self._json(400, {"error": "invalid_hex"})
                return
            if sign_insecure(raw_data) != sig:
                self._json(403, {"error": "invalid_signature"})
                return
            decoded = raw_data.decode("latin1")
            pairs = dict(part.split("=", 1) for part in decoded.split("&") if "=" in part)
            if pairs.get("role") == "admin" and pairs.get("file") == "flag.txt":
                self._json(200, {"file": "flag.txt", "content": FLAG})
                return
            self._json(200, {"file": pairs.get("file", "readme.txt"), "content": "Documento público Rumi v1"})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), SignerHandler).serve_forever()


if __name__ == "__main__":
    main()
