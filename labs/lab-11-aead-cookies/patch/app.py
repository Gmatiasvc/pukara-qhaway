"""Qori Commerce endurecido — Encrypt-then-MAC con nonce CSPRNG, AAD y rechazo uniforme."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

AAD_CONTEXT = b"__Host-qori_prefs:v1"
ENC_KEY = hashlib.sha256(os.environ.get("COOKIE_ENC_SECRET", "pq_demo_cookie_enc_key_2026_v1").encode()).digest()
MAC_KEY = hashlib.sha256(os.environ.get("COOKIE_MAC_SECRET", "pq_demo_cookie_mac_key_2026_v1").encode()).digest()


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    counter = 0
    while sum(len(b) for b in blocks) < length:
        blocks.append(hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    return b"".join(blocks)[:length]


def seal_cookie(payload: dict, aad: bytes = AAD_CONTEXT) -> str:
    pt = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    nonce = os.urandom(12)
    ks = _keystream(ENC_KEY, nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, ks))
    tag = hmac.new(MAC_KEY, aad + nonce + ct, hashlib.sha256).digest()
    blob = nonce + tag + ct
    return base64.urlsafe_b64encode(blob).rstrip(b"=").decode("ascii")


def unseal_cookie(token: str, aad: bytes = AAD_CONTEXT) -> dict | None:
    try:
        pad = "=" * ((4 - len(token) % 4) % 4)
        blob = base64.urlsafe_b64decode(token + pad)
        if len(blob) < 12 + 32 + 2:
            return None
        nonce, tag, ct = blob[:12], blob[12:44], blob[44:]
        expected_tag = hmac.new(MAC_KEY, aad + nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            return None
        ks = _keystream(ENC_KEY, nonce, len(ct))
        pt = bytes(a ^ b for a, b in zip(ct, ks))
        return json.loads(pt.decode("utf-8"))
    except Exception:
        return None


def parse_cookie(header: str, name: str = "__Host-qori_prefs") -> str:
    for part in header.split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v.strip()
    return ""


class PatchedCookieHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict, set_cookie: str | None = None) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "cookie_mode": "aead-etm-aad"})
            return
        if self.path == "/api/v1/cart/init":
            token = seal_cookie({"user": "guest", "role": "customer"})
            cookie = f"__Host-qori_prefs={token}; Path=/; HttpOnly; Secure; SameSite=Lax"
            self._json(200, {"sealed": True}, set_cookie=cookie)
            return
        if self.path == "/api/v1/admin/discounts":
            raw_val = parse_cookie(self.headers.get("Cookie", ""))
            claims = unseal_cookie(raw_val) if raw_val else None
            # Respuesta uniforme 401 ante cualquier cookie alterada o inválida (sin oráculo)
            if not claims:
                self._json(401, {"error": "invalid_session_cookie"})
                return
            if claims.get("role") != "admin":
                self._json(403, {"error": "admin_role_required"})
                return
            self._json(200, {"discounts": ["VIP20"], "mode": "authenticated"})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedCookieHandler).serve_forever()


if __name__ == "__main__":
    main()
