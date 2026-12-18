"""Chimpuy Trust Broker endurecido — validación completa RFC 5280 (Root Anchor, is_ca, SAN y vigencia)."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import time

ROOT_KEY = os.environ.get("CHIMPUY_ROOT_KEY", "pq_demo_chimpuy_root_ca_key_2026").encode("utf-8")
INTER_KEY = os.environ.get("CHIMPUY_INTER_KEY", "pq_demo_chimpuy_inter_ca_key_2026").encode("utf-8")
TRUSTED_ROOTS = {"Chimpuy Root CA": ROOT_KEY}
ISSUER_KEYS = {"Chimpuy Root CA": ROOT_KEY, "Chimpuy Intermediate CA": INTER_KEY}


def sign_cert(cert: dict, issuer_key: bytes) -> dict:
    body = json.dumps({k: cert[k] for k in ("subject", "issuer", "san", "is_ca", "key_usage", "not_after")}, sort_keys=True).encode()
    sig = hmac.new(issuer_key, body, hashlib.sha256).hexdigest()
    return {**cert, "sig": sig}


def _verify_sig(cert: dict, issuer_key: bytes) -> bool:
    try:
        body = json.dumps({k: cert[k] for k in ("subject", "issuer", "san", "is_ca", "key_usage", "not_after")}, sort_keys=True).encode()
        expected = hmac.new(issuer_key, body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, str(cert.get("sig", "")))
    except Exception:
        return False


def verify_chain_rfc5280(chain: list[dict], expected_san: str) -> tuple[bool, str]:
    if not isinstance(chain, list) or len(chain) < 2:
        return False, "incomplete_chain"
    now = int(time.time())
    leaf = chain[0]
    if leaf.get("is_ca") is not False:
        return False, "leaf_cannot_be_ca"
    if leaf.get("san") != expected_san:
        return False, "san_mismatch"
    for idx, cert in enumerate(chain):
        if int(cert.get("not_after", 0)) <= now:
            return False, "cert_expired"
        if idx > 0:
            if cert.get("is_ca") is not True or "keyCertSign" not in (cert.get("key_usage") or []):
                return False, "issuer_missing_ca_basic_constraints"
        issuer_name = cert.get("issuer", "")
        if idx + 1 < len(chain):
            if chain[idx + 1].get("subject") != issuer_name:
                return False, "issuer_chain_broken"
        elif issuer_name not in TRUSTED_ROOTS:
            return False, "untrusted_root_anchor"
        ikey = ISSUER_KEYS.get(issuer_name)
        if not ikey or not _verify_sig(cert, ikey):
            return False, "invalid_signature"
    return True, "ok"


class PatchedX509Handler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "x509": "strict-rfc5280"})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/tls/verify-cert":
            self._json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        ok, reason = verify_chain_rfc5280(body.get("chain") or [], "admin.chimpuy.local")
        if not ok:
            self._json(403, {"error": reason})
            return
        self._json(200, {"verified": True, "policy": "rfc5280-strict"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedX509Handler).serve_forever()


if __name__ == "__main__":
    main()
