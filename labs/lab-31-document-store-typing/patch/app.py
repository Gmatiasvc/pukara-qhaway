"""Wari Docs endurecido — validación estricta de tipos escalares y comparación HMAC constante."""

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json

MAX_BODY_BYTES = 16384
MAX_USERNAME_LEN = 64
MAX_PASSWORD_LEN = 128
DUMMY_SECRET = "pq_demo_31_constant_time_padding_secret"

USERS_BY_USERNAME = {
    "admin_wari": {
        "username": "admin_wari",
        "password": "pq_demo_31_wari_admin_vault_secret",
        "role": "admin",
        "department": "security",
    },
    "operador": {
        "username": "operador",
        "password": "pq_demo_31_operador_pass",
        "role": "user",
        "department": "operations",
    },
}


def validate_scalar_text(value: object, field_name: str, *, max_len: int) -> str:
    """Exige estrictamente una cadena escalar acotada sin bytes nulos ni objetos anidados."""
    if not isinstance(value, str):
        raise ValueError(f"invalid_field_type:{field_name}")
    if not value or len(value) > max_len or "\x00" in value:
        raise ValueError(f"invalid_field_length:{field_name}")
    return value


def verify_credentials_strict(raw_username: object, raw_password: object) -> tuple[int, dict]:
    """Valida tipos escalares y verifica secretos en tiempo constante."""
    try:
        username = validate_scalar_text(raw_username, "username", max_len=MAX_USERNAME_LEN)
        password = validate_scalar_text(raw_password, "password", max_len=MAX_PASSWORD_LEN)
    except ValueError as exc:
        return 400, {"authenticated": False, "error": str(exc)}

    user = USERS_BY_USERNAME.get(username)
    expected_secret = user["password"] if user is not None else DUMMY_SECRET
    matched = hmac.compare_digest(
        expected_secret.encode("utf-8"),
        password.encode("utf-8"),
    )
    if user is None or not matched:
        return 401, {"authenticated": False, "error": "invalid_credentials"}

    return 200, {
        "authenticated": True,
        "username": user["username"],
        "role": user["role"],
        "department": user["department"],
        "policy": "strict-scalar-typing",
    }


class PatchedWariDocsHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length < 0 or length > MAX_BODY_BYTES:
                return None
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            data = json.loads(raw or "{}")
            return data if isinstance(data, dict) else None
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return None

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "store_mode": "strict-scalar-typing"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "wari-docs",
                    "endpoints": ["/api/v1/auth/verify"],
                    "demo_account": {"username": "operador", "password": "pq_demo_31_operador_pass"},
                    "policy": "strict-scalar-typing",
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/auth/verify":
            self._json(404, {"error": "not_found"})
            return

        body = self._read_json()
        if body is None:
            self._json(400, {"authenticated": False, "error": "invalid_json_object"})
            return

        if "username" not in body or "password" not in body:
            self._json(400, {"authenticated": False, "error": "missing_credentials"})
            return

        status, payload = verify_credentials_strict(body["username"], body["password"])
        self._json(status, payload)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedWariDocsHandler).serve_forever()


if __name__ == "__main__":
    main()
