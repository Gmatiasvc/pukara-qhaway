"""Sayri API Gateway endurecido — lista blanca HS256, clave >= 256 bits, iss/aud/exp y JTI."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import time

SIGNING_KEY = os.environ.get(
    "JWT_SIGNING_SECRET",
    "pq_demo_256bit_jwt_hmac_signing_key_production_v1_2026",
).encode("utf-8")
if len(SIGNING_KEY) < 32:
    raise RuntimeError("JWT_SIGNING_SECRET debe tener al menos 32 bytes (256 bits)")

REVOKED_JTIS: set[str] = set()


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(txt: str) -> bytes:
    pad = "=" * ((4 - len(txt) % 4) % 4)
    return base64.urlsafe_b64decode(txt + pad)


def sign_hs256(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h_b = b64u_encode(json.dumps(header, separators=(",", ":")).encode())
    p_b = b64u_encode(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(SIGNING_KEY, f"{h_b}.{p_b}".encode("ascii"), hashlib.sha256).digest()
    return f"{h_b}.{p_b}.{b64u_encode(sig)}"


def verify_jwt_strict(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) != 3 or not parts[2]:
        return None
    try:
        header = json.loads(b64u_decode(parts[0]).decode("utf-8"))
        payload = json.loads(b64u_decode(parts[1]).decode("utf-8"))
    except Exception:
        return None
    if header.get("alg") != "HS256" or header.get("typ") != "JWT":
        return None
    expected = hmac.new(SIGNING_KEY, f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest()
    if not hmac.compare_digest(b64u_encode(expected), parts[2]):
        return None
    now = int(time.time())
    if not isinstance(payload.get("exp"), int) or payload["exp"] <= now:
        return None
    if payload.get("iss") != "sayri-auth" or payload.get("aud") != "sayri-api":
        return None
    jti = str(payload.get("jti", ""))
    if not jti or jti in REVOKED_JTIS:
        return None
    return payload


class PatchedJwtGatewayHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "jwt_mode": "strict-hs256"})
            return
        if self.path == "/api/v1/admin/vault":
            tok = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            claims = verify_jwt_strict(tok)
            if not claims or claims.get("role") != "admin":
                self._json(403, {"error": "admin_role_required"})
                return
            self._json(200, {"sub": claims.get("sub"), "role": "admin", "status": "verified"})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/auth/token":
            self._json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        if body.get("username") == "analista" and body.get("password") == "pq_demo_sayri_2026":
            now = int(time.time())
            tok = sign_hs256(
                {
                    "sub": "analista",
                    "role": "viewer",
                    "iss": "sayri-auth",
                    "aud": "sayri-api",
                    "jti": secrets.token_hex(12),
                    "iat": now,
                    "exp": now + 900,
                }
            )
            self._json(200, {"access_token": tok})
            return
        self._json(401, {"error": "invalid_credentials"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedJwtGatewayHandler).serve_forever()


if __name__ == "__main__":
    main()
