"""Tampu Federation Hub endurecido — keyring tipado por kid y rechazo de jku/x5u/jwk."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

PUBLIC_PEM_SIM = "-----BEGIN PUBLIC KEY-----\nPQ_DEMO_TAMPU_RSA2048_SPKI_PUBLIC_MATERIAL\n-----END PUBLIC KEY-----"
ASYM_PRIV_TAG = os.environ.get("TAMPU_ASYM_TAG", "pq_demo_internal_asym_priv_tag_v1").encode("utf-8")

FORBIDDEN_HEADER_KEYS = {"jku", "x5u", "jwk", "x5c"}
TRUSTED_KEYRING = {
    "tampu-rsa-2026": {
        "expected_alg": "RS256",
        "key_type": "asymmetric",
        "verify_secret": ASYM_PRIV_TAG,
    }
}


def b64u_decode(txt: str) -> bytes:
    pad = "=" * ((4 - len(txt) % 4) % 4)
    return base64.urlsafe_b64decode(txt + pad)


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def verify_token_strict(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) != 3 or not parts[2]:
        return None
    try:
        header = json.loads(b64u_decode(parts[0]).decode("utf-8"))
        payload = json.loads(b64u_decode(parts[1]).decode("utf-8"))
    except Exception:
        return None
    if FORBIDDEN_HEADER_KEYS.intersection(header.keys()):
        return None
    kid = header.get("kid")
    entry = TRUSTED_KEYRING.get(kid)
    if not entry:
        return None
    if header.get("alg") != entry["expected_alg"]:
        return None
    expected = hmac.new(entry["verify_secret"], f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest()
    if not hmac.compare_digest(b64u_encode(expected), parts[2]):
        return None
    return payload


class PatchedJwksHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "jwks": "strict-pinned-kid"})
            return
        if self.path == "/.well-known/jwks.json":
            self._json(200, {"keys": [{"kid": "tampu-rsa-2026", "kty": "RSA", "use": "sig", "alg": "RS256", "public_pem": PUBLIC_PEM_SIM}]})
            return
        if self.path == "/api/v1/federation/secret":
            tok = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            claims = verify_token_strict(tok)
            if not claims or claims.get("role") != "federation_admin":
                self._json(403, {"error": "federation_admin_required"})
                return
            self._json(200, {"federation": "ok", "mode": "strict-asymmetric"})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedJwksHandler).serve_forever()


if __name__ == "__main__":
    main()
