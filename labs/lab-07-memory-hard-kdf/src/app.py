"""Wanka Vault Gateway — escenario vulnerable: KDF débil + comparación no constante."""

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_07_non_constant_time_fast_kdf}")
RECOVERY_CODE = os.environ.get("RECOVERY_CODE", "PQ7-4a9c")

USERS = {
    "operador_qa": hashlib.md5(b"pq_demo_qa_pass").hexdigest(),
    "vault_admin": hashlib.md5(b"pq_demo_admin_pass").hexdigest(),
}


def non_constant_compare(candidate: str, expected: str) -> tuple[bool, int]:
    """Compara carácter a carácter y devuelve cuántos bytes iniciales coinciden."""
    matched = 0
    for c_ch, e_ch in zip(candidate, expected):
        if c_ch != e_ch:
            return False, matched
        matched += 1
    return len(candidate) == len(expected), matched


class VaultHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict, headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-KDF-Profile", "md5-single-round")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "kdf": "md5-1round"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "wanka-vault-gateway",
                    "endpoints": ["/api/v1/auth/login", "/api/v1/vault/recovery", "/api/v1/debug/recovery-policy"],
                },
            )
            return
        if self.path == "/api/v1/debug/recovery-policy":
            self._json(
                200,
                {
                    "target_account": "vault_admin",
                    "format": "PQ7-xxxx",
                    "hint_code": RECOVERY_CODE,
                    "warning": "Exposed debug policy endpoint",
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")

        if self.path == "/api/v1/auth/login":
            user = str(body.get("username", ""))
            pwd = str(body.get("password", ""))
            if user not in USERS:
                self._json(401, {"error": "user_not_found"})
                return
            if hashlib.md5(pwd.encode("utf-8")).hexdigest() != USERS[user]:
                self._json(401, {"error": "bad_password"})
                return
            self._json(200, {"authenticated": True, "user": user})
            return

        if self.path == "/api/v1/vault/recovery":
            user = str(body.get("username", ""))
            code = str(body.get("code", ""))
            if user != "vault_admin":
                self._json(401, {"error": "unknown_recovery_account"})
                return
            ok, matched = non_constant_compare(code, RECOVERY_CODE)
            if not ok:
                self._json(401, {"error": "invalid_recovery_code"}, {"X-Prefix-Matched": str(matched)})
                return
            self._json(200, {"recovered": True, "flag": FLAG})
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), VaultHandler).serve_forever()


if __name__ == "__main__":
    main()
