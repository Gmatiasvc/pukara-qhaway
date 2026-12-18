"""Anti-Counter Vault endurecido — nonce CSPRNG único de 96 bits y límite de invocaciones."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

KEY = hashlib.sha256(os.environ.get("VAULT_MASTER_KEY", "pq_demo_vault_shared_key_2026").encode()).digest()
MAC_KEY = hashlib.sha256(b"mac:" + KEY).digest()
USED_NONCES: set[bytes] = set()
MAX_INVOCATIONS = 1 << 32
INVOCATIONS = 0


def _stream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    ctr = 0
    while sum(len(b) for b in blocks) < length:
        blocks.append(hashlib.sha256(key + nonce + ctr.to_bytes(4, "big")).digest())
        ctr += 1
    return b"".join(blocks)[:length]


def encrypt_aead(plaintext: bytes, aad: bytes = b"vault:v1") -> dict:
    global INVOCATIONS
    if INVOCATIONS >= MAX_INVOCATIONS:
        raise RuntimeError("Límite NIST SP 800-38D alcanzado; requiere rotación de clave")
    nonce = os.urandom(12)
    while nonce in USED_NONCES:
        nonce = os.urandom(12)
    USED_NONCES.add(nonce)
    INVOCATIONS += 1
    ks = _stream(KEY, nonce, len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, ks))
    tag = hmac.new(MAC_KEY, aad + nonce + ct, hashlib.sha256).digest()
    return {"nonce_hex": nonce.hex(), "ciphertext_hex": ct.hex(), "tag_hex": tag.hex()}


SEALED_TELEMETRY = encrypt_aead(b"telemetria_interna_protegida")


class PatchedCryptoVaultHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "nonce_policy": "csprng-96bit"})
            return
        if self.path == "/api/v1/crypto/telemetry":
            self._json(200, SEALED_TELEMETRY)
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/crypto/encrypt":
            self._json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        pt = str(body.get("plaintext", "probe-message")).encode("utf-8")
        self._json(200, encrypt_aead(pt))


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedCryptoVaultHandler).serve_forever()


if __name__ == "__main__":
    main()
