"""Chimpuy Trust Broker — antipatrón de validación incompleta de cadenas X.509."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import time

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_16_leaf_used_as_ca_bypass}")
ROOT_KEY = b"pq_demo_chimpuy_root_ca_key_2026"
LEAF_KEY = b"pq_demo_chimpuy_leaf_client_key"


def sign_cert(cert: dict, issuer_key: bytes) -> dict:
    body = json.dumps({k: cert[k] for k in ("subject", "issuer", "san", "is_ca", "not_after")}, sort_keys=True).encode()
    sig = hmac.new(issuer_key, body, hashlib.sha256).hexdigest()
    return {**cert, "sig": sig}


SAMPLE_CHAIN = [
    sign_cert({"subject": "guest.chimpuy.local", "issuer": "Chimpuy Leaf Signer", "san": "guest.chimpuy.local", "is_ca": False, "not_after": int(time.time()) + 86400}, LEAF_KEY),
    sign_cert({"subject": "Chimpuy Leaf Signer", "issuer": "Chimpuy Root CA", "san": "signer.chimpuy.local", "is_ca": False, "not_after": int(time.time()) + 86400}, ROOT_KEY),
]


def verify_chain_vulnerable(chain: list[dict]) -> bool:
    if not chain:
        return False
    now = int(time.time())
    # Defecto: solo verifica not_after sin basicConstraints.is_ca, firmas de cadena ni SAN
    return all(int(cert.get("not_after", 0)) > now for cert in chain)


class X509Handler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "x509": "incomplete-rfc5280"})
            return
        if self.path == "/":
            self._json(200, {"service": "chimpuy-x509-broker", "endpoints": ["/api/v1/tls/sample-chain", "/api/v1/tls/verify-cert"]})
            return
        if self.path == "/api/v1/tls/sample-chain":
            self._json(200, {"target_san": "admin.chimpuy.local", "sample_chain": SAMPLE_CHAIN})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/tls/verify-cert":
            self._json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        chain = body.get("chain") or []
        if not verify_chain_vulnerable(chain):
            self._json(403, {"error": "expired_or_empty_chain"})
            return
        leaf = chain[0]
        if leaf.get("san") == "admin.chimpuy.local":
            self._json(200, {"verified": True, "san": leaf.get("san"), "flag": FLAG})
            return
        self._json(200, {"verified": True, "san": leaf.get("san")})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), X509Handler).serve_forever()


if __name__ == "__main__":
    main()
