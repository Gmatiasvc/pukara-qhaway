"""Qori Commerce — escenario vulnerable de cookie sin etiqueta AEAD/MAC."""

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_11_unauthenticated_cookie_tamper}")


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(txt: str) -> bytes:
    pad = "=" * ((4 - len(txt) % 4) % 4)
    return base64.urlsafe_b64decode(txt + pad)


def parse_cookie(header: str, name: str = "qori_prefs") -> str:
    for part in header.split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v.strip()
    return ""


class CookieHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "cookie_mode": "unauthenticated-b64"})
            return
        if self.path == "/":
            self._json(200, {"service": "qori-commerce", "endpoints": ["/api/v1/cart/init", "/api/v1/admin/discounts"]})
            return
        if self.path == "/api/v1/cart/init":
            token = b64u_encode(json.dumps({"user": "guest", "role": "customer"}).encode("utf-8"))
            self._json(200, {"cookie": token}, set_cookie=f"qori_prefs={token}; Path=/")
            return
        if self.path == "/api/v1/admin/discounts":
            raw_val = parse_cookie(self.headers.get("Cookie", ""))
            if not raw_val:
                self._json(401, {"error": "missing_cookie"})
                return
            try:
                claims = json.loads(b64u_decode(raw_val).decode("utf-8"))
            except Exception:
                # Defecto adicional: expone error de decodificación diferente (oráculo)
                self._json(400, {"error": "invalid_padding_or_json"})
                return
            if claims.get("role") != "admin":
                self._json(403, {"error": "admin_role_required"})
                return
            self._json(200, {"discounts": ["VIP20"], "flag": FLAG})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), CookieHandler).serve_forever()


if __name__ == "__main__":
    main()
