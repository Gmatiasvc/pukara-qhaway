"""Tampu Federation Hub — escenario vulnerable a confusión de algoritmo JWKS y cabeceras dinámicas."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_09_jwks_alg_confusion_kid}")
PUBLIC_PEM_SIM = "-----BEGIN PUBLIC KEY-----\nPQ_DEMO_TAMPU_RSA2048_SPKI_PUBLIC_MATERIAL\n-----END PUBLIC KEY-----"
ASYM_PRIV_TAG = b"pq_demo_internal_asym_priv_tag_v1"

JWKS_DOC = {
    "keys": [
        {
            "kid": "tampu-rsa-2026",
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "public_pem": PUBLIC_PEM_SIM,
        }
    ]
}


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(txt: str) -> bytes:
    pad = "=" * ((4 - len(txt) % 4) % 4)
    return base64.urlsafe_b64decode(txt + pad)


def sign_hs256_with_key(header: dict, payload: dict, key_bytes: bytes) -> str:
    h_b = b64u_encode(json.dumps(header, separators=(",", ":")).encode())
    p_b = b64u_encode(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(key_bytes, f"{h_b}.{p_b}".encode("ascii"), hashlib.sha256).digest()
    return f"{h_b}.{p_b}.{b64u_encode(sig)}"


def verify_token_vulnerable(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) != 3 or not parts[2]:
        return None
    try:
        header = json.loads(b64u_decode(parts[0]).decode("utf-8"))
        payload = json.loads(b64u_decode(parts[1]).decode("utf-8"))
    except Exception:
        return None
    kid = header.get("kid", "tampu-rsa-2026")
    key_entry = next((k for k in JWKS_DOC["keys"] if k["kid"] == kid), None)
    if not key_entry:
        return None
    alg = str(header.get("alg", ""))
    # Defecto: permite alg="HS256" usando public_pem como clave simétrica compartida
    if alg == "HS256":
        secret = key_entry["public_pem"].encode("utf-8")
        expected = hmac.new(secret, f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest()
        if hmac.compare_digest(b64u_encode(expected), parts[2]):
            return payload
    elif alg == "RS256":
        expected = hmac.new(ASYM_PRIV_TAG, f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest()
        if hmac.compare_digest(b64u_encode(expected), parts[2]):
            return payload
    return None


class JwksHubHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "jwks": "unpinned-alg"})
            return
        if self.path == "/.well-known/jwks.json":
            self._json(200, JWKS_DOC)
            return
        if self.path == "/":
            self._json(200, {"service": "tampu-federation-hub", "endpoints": ["/.well-known/jwks.json", "/api/v1/federation/secret"]})
            return
        if self.path == "/api/v1/federation/secret":
            tok = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            claims = verify_token_vulnerable(tok)
            if not claims or claims.get("role") != "federation_admin":
                self._json(403, {"error": "federation_admin_required"})
                return
            self._json(200, {"federation": "ok", "flag": FLAG})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), JwksHubHandler).serve_forever()


if __name__ == "__main__":
    main()
