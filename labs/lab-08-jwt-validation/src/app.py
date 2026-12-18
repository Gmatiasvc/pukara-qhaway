"""Sayri API Gateway — escenario vulnerable a JWT alg:none y reclamos sin validar."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import time

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_08_jwt_alg_none_accepted}")
WEAK_SECRET = b"pq_demo_secret"


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(txt: str) -> bytes:
    pad = "=" * ((4 - len(txt) % 4) % 4)
    return base64.urlsafe_b64decode(txt + pad)


def sign_hs256(header: dict, payload: dict, secret: bytes = WEAK_SECRET) -> str:
    h_b = b64u_encode(json.dumps(header, separators=(",", ":")).encode())
    p_b = b64u_encode(json.dumps(payload, separators=(",", ":")).encode())
    msg = f"{h_b}.{p_b}".encode("ascii")
    sig = hmac.new(secret, msg, hashlib.sha256).digest()
    return f"{h_b}.{p_b}.{b64u_encode(sig)}"


def verify_jwt_vulnerable(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(b64u_decode(parts[0]).decode("utf-8"))
        payload = json.loads(b64u_decode(parts[1]).decode("utf-8"))
    except Exception:
        return None
    alg = str(header.get("alg", "")).lower()
    # Defecto: confía en alg=none sin verificar firma ni exp/iss/aud
    if alg == "none":
        return payload
    if alg == "hs256":
        expected = hmac.new(WEAK_SECRET, f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest()
        if hmac.compare_digest(b64u_encode(expected), parts[2]):
            return payload
    return None


class JwtGatewayHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "jwt_mode": "permissive"})
            return
        if self.path == "/":
            self._json(200, {"service": "sayri-api-gateway", "endpoints": ["/api/v1/auth/token", "/api/v1/admin/vault"]})
            return
        if self.path == "/api/v1/admin/vault":
            tok = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            claims = verify_jwt_vulnerable(tok)
            if not claims or claims.get("role") != "admin":
                self._json(403, {"error": "admin_role_required"})
                return
            self._json(200, {"sub": claims.get("sub"), "role": "admin", "flag": FLAG})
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
                {"alg": "HS256", "typ": "JWT"},
                {"sub": "analista", "role": "viewer", "iss": "sayri-auth", "aud": "sayri-api", "iat": now, "exp": now + 900},
            )
            self._json(200, {"access_token": tok})
            return
        self._json(401, {"error": "invalid_credentials"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), JwtGatewayHandler).serve_forever()


if __name__ == "__main__":
    main()
