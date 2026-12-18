"""Killa Document KMS — antipatrón de cifrado por sobres sin AAD ni EncryptionContext."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_14_envelope_transplant_no_aad}")
KEK = hashlib.sha256(b"pq_demo_killa_kms_master_kek_2026").digest()


def _stream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    ctr = 0
    while sum(len(b) for b in blocks) < length:
        blocks.append(hashlib.sha256(key + nonce + ctr.to_bytes(4, "big")).digest())
        ctr += 1
    return b"".join(blocks)[:length]


def seal_without_aad(plaintext: bytes) -> dict:
    dek = os.urandom(32)
    wrap_nonce = os.urandom(12)
    wrap_ks = _stream(KEK, wrap_nonce, len(dek))
    wrapped_dek = wrap_nonce + bytes(a ^ b for a, b in zip(dek, wrap_ks))

    data_nonce = os.urandom(12)
    data_ks = _stream(dek, data_nonce, len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, data_ks))
    tag = hmac.new(dek, data_nonce + ct, hashlib.sha256).digest()
    return {
        "wrapped_dek_b64": base64.b64encode(wrapped_dek).decode(),
        "nonce_b64": base64.b64encode(data_nonce).decode(),
        "ciphertext_b64": base64.b64encode(ct).decode(),
        "tag_b64": base64.b64encode(tag).decode(),
    }


def unseal_without_aad(env: dict) -> bytes | None:
    try:
        wrapped = base64.b64decode(env["wrapped_dek_b64"])
        wrap_nonce, wrap_ct = wrapped[:12], wrapped[12:]
        wrap_ks = _stream(KEK, wrap_nonce, len(wrap_ct))
        dek = bytes(a ^ b for a, b in zip(wrap_ct, wrap_ks))

        nonce = base64.b64decode(env["nonce_b64"])
        ct = base64.b64decode(env["ciphertext_b64"])
        tag = base64.b64decode(env["tag_b64"])
        expected_tag = hmac.new(dek, nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            return None
        ks = _stream(dek, nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, ks))
    except Exception:
        return None


STORED_DOCS = [
    {"doc_id": "doc-public", "owner_tenant": "analista", "envelope": seal_without_aad(b"Manual operativo Killa KMS")},
    {"doc_id": "doc-flag", "owner_tenant": "admin", "envelope": seal_without_aad(FLAG.encode("utf-8"))},
]


class EnvelopeKmsHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "kms_aad": "unbound"})
            return
        if self.path == "/":
            self._json(200, {"service": "killa-document-kms", "endpoints": ["/api/v1/docs/envelopes", "/api/v1/docs/decrypt"]})
            return
        if self.path == "/api/v1/docs/envelopes":
            self._json(200, {"envelopes": STORED_DOCS})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/docs/decrypt":
            self._json(404, {"error": "not_found"})
            return
        tenant = self.headers.get("X-Tenant", "")
        if tenant != "analista":
            self._json(403, {"error": "valid_X-Tenant_analista_required"})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        env = body.get("envelope") or {}
        # Defecto: descifra cualquier sobre sin verificar que el AAD pertenezca al tenant
        pt = unseal_without_aad(env)
        if pt is None:
            self._json(400, {"error": "corrupt_envelope"})
            return
        self._json(200, {"tenant": tenant, "plaintext": pt.decode("utf-8", errors="replace")})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), EnvelopeKmsHandler).serve_forever()


if __name__ == "__main__":
    main()
