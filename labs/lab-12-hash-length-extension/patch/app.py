"""Rumi Signer API endurecido — HMAC-SHA256 con comparación en tiempo constante."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from urllib.parse import parse_qs, urlparse

SECRET_KEY = os.environ.get("RUMI_HMAC_SECRET", "pq_demo_rumi_hmac_key_32_bytes_2026").encode("utf-8")
SAMPLE_DATA = b"role=viewer&file=readme.txt"


def sign_hmac(data: bytes) -> str:
    return hmac.new(SECRET_KEY, data, hashlib.sha256).hexdigest()


def verify_hmac(data: bytes, sig: str) -> bool:
    expected = sign_hmac(data)
    return hmac.compare_digest(expected, sig.lower())


class PatchedSignerHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "mac": "hmac-sha256"})
            return
        if parsed.path == "/api/v1/sign/sample":
            self._json(200, {"data_hex": SAMPLE_DATA.hex(), "sig": sign_hmac(SAMPLE_DATA)})
            return
        if parsed.path == "/api/v1/files/download":
            qs = parse_qs(parsed.query)
            data_hex = (qs.get("data_hex") or [""])[0]
            sig = (qs.get("sig") or [""])[0]
            try:
                raw_data = bytes.fromhex(data_hex)
                text_data = raw_data.decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                self._json(400, {"error": "malformed_payload"})
                return
            if not verify_hmac(raw_data, sig):
                self._json(403, {"error": "invalid_hmac"})
                return
            self._json(200, {"verified_data": text_data})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedSignerHandler).serve_forever()


if __name__ == "__main__":
    main()
