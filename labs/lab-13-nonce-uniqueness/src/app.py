"""Anti-Counter Vault — antipatrón de nonce reinicializable compartido entre operaciones."""

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_13_reused_counter_nonce_xor}")
KEY = hashlib.sha256(b"pq_demo_vault_shared_key_2026").digest()
REUSED_NONCE = (1).to_bytes(12, "big")


def stream_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    blocks = []
    ctr = 0
    while sum(len(b) for b in blocks) < len(data):
        blocks.append(hashlib.sha256(key + nonce + ctr.to_bytes(4, "big")).digest())
        ctr += 1
    ks = b"".join(blocks)[: len(data)]
    return bytes(a ^ b for a, b in zip(data, ks))


TELEMETRY_CT = stream_xor(KEY, REUSED_NONCE, FLAG.encode("utf-8"))


class CryptoVaultHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "nonce_policy": "volatile-reset-counter"})
            return
        if self.path == "/":
            self._json(200, {"service": "anti-counter-vault", "endpoints": ["/api/v1/crypto/telemetry", "/api/v1/crypto/encrypt"]})
            return
        if self.path == "/api/v1/crypto/telemetry":
            self._json(200, {"nonce_hex": REUSED_NONCE.hex(), "ciphertext_hex": TELEMETRY_CT.hex()})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/crypto/encrypt":
            self._json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        pt = str(body.get("plaintext", "probe-message")).encode("utf-8")
        # Defecto: reutiliza el mismo contador fijo que al iniciar la réplica
        ct = stream_xor(KEY, REUSED_NONCE, pt)
        self._json(200, {"nonce_hex": REUSED_NONCE.hex(), "ciphertext_hex": ct.hex()})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), CryptoVaultHandler).serve_forever()


if __name__ == "__main__":
    main()
