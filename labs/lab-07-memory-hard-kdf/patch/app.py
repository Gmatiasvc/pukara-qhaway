"""Wanka Vault Gateway endurecido — scrypt con trabajo ficticio y hmac.compare_digest."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

HMAC_KEY = os.environ.get("RECOVERY_HMAC_KEY", "pq_demo_internal_recovery_hmac_key_32b").encode("utf-8")
RECOVERY_DIGEST = hmac.new(
    HMAC_KEY,
    os.environ.get("RECOVERY_CODE", "PQ7-4a9c").encode("utf-8"),
    hashlib.sha256,
).digest()


def derive_scrypt(password: str, salt: bytes) -> str:
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_scrypt(password: str, encoded: str) -> bool:
    _, n_s, r_s, p_s, s_b64, dk_b64 = encoded.split("$")
    candidate = hashlib.scrypt(
        password.encode("utf-8"),
        salt=base64.b64decode(s_b64),
        n=int(n_s),
        r=int(r_s),
        p=int(p_s),
        dklen=32,
    )
    return hmac.compare_digest(candidate, base64.b64decode(dk_b64))


DUMMY_HASH = derive_scrypt("pq_demo_dummy_constant_work", b"pq_dummy_salt_16")
USERS = {
    "operador_qa": derive_scrypt("pq_demo_qa_pass", os.urandom(16)),
    "vault_admin": derive_scrypt("pq_demo_admin_pass", os.urandom(16)),
}


class PatchedVaultHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "kdf": "scrypt-constant-time"})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")

        if self.path == "/api/v1/auth/login":
            user = str(body.get("username", ""))
            pwd = str(body.get("password", ""))
            stored = USERS.get(user)
            if stored is None:
                verify_scrypt(pwd, DUMMY_HASH)
                self._json(401, {"error": "authentication_failed"})
                return
            if not verify_scrypt(pwd, stored):
                self._json(401, {"error": "authentication_failed"})
                return
            self._json(200, {"authenticated": True, "user": user})
            return

        if self.path == "/api/v1/vault/recovery":
            user = str(body.get("username", ""))
            code = str(body.get("code", ""))
            cand_digest = hmac.new(HMAC_KEY, code.encode("utf-8"), hashlib.sha256).digest()
            user_ok = hmac.compare_digest(user.encode("utf-8"), b"vault_admin")
            code_ok = hmac.compare_digest(cand_digest, RECOVERY_DIGEST)
            if not (user_ok and code_ok):
                self._json(401, {"error": "recovery_denied"})
                return
            self._json(200, {"recovered": True, "mode": "constant-time-hardened"})
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedVaultHandler).serve_forever()


if __name__ == "__main__":
    main()
