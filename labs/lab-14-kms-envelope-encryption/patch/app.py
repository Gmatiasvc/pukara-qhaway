"""Killa Document KMS endurecido — cifrado por sobres con DEK efímera y AAD vinculado."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

KEK = hashlib.sha256(os.environ.get("KILLA_KEK_SECRET", "pq_demo_killa_kms_master_kek_2026").encode()).digest()


def _stream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    ctr = 0
    while sum(len(b) for b in blocks) < length:
        blocks.append(hashlib.sha256(key + nonce + ctr.to_bytes(4, "big")).digest())
        ctr += 1
    return b"".join(blocks)[:length]


def build_aad(tenant: str, doc_id: str) -> bytes:
    return f"tenant={tenant}|doc_id={doc_id}".encode("utf-8")


def seal_with_aad(plaintext: bytes, tenant: str, doc_id: str) -> dict:
    aad = build_aad(tenant, doc_id)
    dek = os.urandom(32)
    wrap_nonce = os.urandom(12)
    wrap_ks = _stream(KEK, wrap_nonce, len(dek))
    wrapped_ct = bytes(a ^ b for a, b in zip(dek, wrap_ks))
    wrap_tag = hmac.new(KEK, aad + wrap_nonce + wrapped_ct, hashlib.sha256).digest()

    data_nonce = os.urandom(12)
    data_ks = _stream(dek, data_nonce, len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, data_ks))
    data_tag = hmac.new(dek, aad + data_nonce + ct, hashlib.sha256).digest()
    return {
        "wrapped_dek_b64": base64.b64encode(wrap_nonce + wrap_tag + wrapped_ct).decode(),
        "nonce_b64": base64.b64encode(data_nonce).decode(),
        "ciphertext_b64": base64.b64encode(ct).decode(),
        "tag_b64": base64.b64encode(data_tag).decode(),
    }


def unseal_with_aad(env: dict, tenant: str, doc_id: str) -> bytes | None:
    try:
        aad = build_aad(tenant, doc_id)
        wrapped = base64.b64decode(env["wrapped_dek_b64"])
        wrap_nonce, wrap_tag, wrap_ct = wrapped[:12], wrapped[12:44], wrapped[44:]
        exp_wrap_tag = hmac.new(KEK, aad + wrap_nonce + wrap_ct, hashlib.sha256).digest()
        if not hmac.compare_digest(wrap_tag, exp_wrap_tag):
            return None
        wrap_ks = _stream(KEK, wrap_nonce, len(wrap_ct))
        dek = bytes(a ^ b for a, b in zip(wrap_ct, wrap_ks))

        nonce = base64.b64decode(env["nonce_b64"])
        ct = base64.b64decode(env["ciphertext_b64"])
        tag = base64.b64decode(env["tag_b64"])
        exp_data_tag = hmac.new(dek, aad + nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, exp_data_tag):
            return None
        ks = _stream(dek, nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, ks))
    except Exception:
        return None


STORED_DOCS = [
    {"doc_id": "doc-public", "owner_tenant": "analista", "envelope": seal_with_aad(b"Manual operativo Killa KMS", "analista", "doc-public")},
    {"doc_id": "doc-flag", "owner_tenant": "admin", "envelope": seal_with_aad(b"CONFIDENCIAL_ADMIN", "admin", "doc-flag")},
]


class PatchedEnvelopeKmsHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "kms_aad": "enforced"})
            return
        if self.path == "/api/v1/docs/envelopes":
            self._json(200, {"envelopes": [d for d in STORED_DOCS if d["owner_tenant"] == "analista"]})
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
        doc_id = str(body.get("doc_id", "doc-public"))
        pt = unseal_with_aad(body.get("envelope") or {}, tenant, doc_id)
        if pt is None:
            self._json(403, {"error": "aad_context_mismatch"})
            return
        self._json(200, {"tenant": tenant, "doc_id": doc_id, "plaintext": pt.decode("utf-8", errors="replace")})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedEnvelopeKmsHandler).serve_forever()


if __name__ == "__main__":
    main()
