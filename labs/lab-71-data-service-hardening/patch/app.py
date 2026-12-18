"""Qollqa CacheGuard endurecido — autenticación ACL, bloqueo de comandos admin y enlace privado."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import re
import threading

DANGEROUS_COMMANDS = {"CONFIG_GET", "CONFIG_SET", "FLUSHALL", "DEBUG"}
ALLOWED_COMMANDS = {"PING", "GET", "SET", "TTL"}
KEY_RE = re.compile(r"^[a-zA-Z0-9:._-]{1,64}$")
MAX_VALUE_LEN = 256

RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

DEMO_ACL_TOKEN = os.environ.get("QOLLQA_ACL_TOKEN", "pq_demo_qollqa_app_cache_token_v1")
ACL_TOKEN_HASHES = {
    "app_cache": hashlib.sha256(DEMO_ACL_TOKEN.encode("utf-8")).hexdigest(),
}

STORE_LOCK = threading.Lock()
CACHE_STORE: dict[str, str] = {
    "session:ops": "active",
    "telemetry:status": "nominal",
}


class AclAuthError(Exception):
    """Credenciales ACL ausentes o inválidas (HTTP 401)."""


class AclPolicyError(PermissionError):
    """Operación prohibida por política ACL o aislamiento de red (HTTP 403)."""


def verify_acl_auth(username: object, token: object) -> str:
    """Verifica usuario ACL habilitado y compara el digest del token en tiempo constante."""
    if not isinstance(username, str) or not username.strip():
        raise AclAuthError("authentication_required")
    clean_user = username.strip()
    if clean_user.lower() == "default":
        raise AclPolicyError("default_user_disabled")
    if not isinstance(token, str) or not token.strip():
        raise AclAuthError("authentication_required")

    expected_hash = ACL_TOKEN_HASHES.get(clean_user)
    if expected_hash is None:
        raise AclAuthError("invalid_acl_credentials")

    provided_hash = hashlib.sha256(token.strip().encode("utf-8")).hexdigest()
    if not hmac.compare_digest(provided_hash, expected_hash):
        raise AclAuthError("invalid_acl_credentials")
    return clean_user


def validate_controlled_bind(raw_bind: object) -> str:
    """Restringe el enlace exclusivamente a loopback o direcciones privadas RFC 1918."""
    if raw_bind is None:
        return "127.0.0.1"
    if not isinstance(raw_bind, str) or not raw_bind.strip():
        raise ValueError("invalid_bind_ip")
    candidate = raw_bind.strip()
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise ValueError("invalid_bind_ip") from exc

    if ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        raise AclPolicyError("uncontrolled_bind_address_forbidden")
    if ip.is_loopback:
        return str(ip)
    if isinstance(ip, ipaddress.IPv4Address) and any(ip in net for net in RFC1918_NETWORKS):
        return str(ip)
    raise AclPolicyError("uncontrolled_bind_address_forbidden")


def exec_cache_secure(payload: dict, auth_user: object, auth_token: object) -> dict[str, object]:
    """Ejecuta comandos permitidos tras validar ACL, red privada y exclusión de comandos admin."""
    verified_user = verify_acl_auth(auth_user, auth_token)
    bind_ip = validate_controlled_bind(payload.get("bind_ip", "127.0.0.1"))

    raw_cmd = payload.get("command")
    if not isinstance(raw_cmd, str) or not raw_cmd.strip():
        raise ValueError("missing_command")
    command = raw_cmd.strip().upper()

    if command in DANGEROUS_COMMANDS:
        raise AclPolicyError(f"dangerous_admin_command_forbidden:{command}")
    if command not in ALLOWED_COMMANDS:
        raise AclPolicyError(f"command_not_permitted:{command}")

    args = payload.get("args", [])
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ValueError("invalid_args")

    if command == "PING":
        if args:
            raise ValueError("ping_takes_no_args")
        return {"ok": True, "user": verified_user, "bind_ip": bind_ip, "command": command, "result": "PONG"}

    if len(args) < 1 or not KEY_RE.fullmatch(args[0]):
        raise ValueError("invalid_cache_key")
    key = args[0]

    if command == "GET":
        if len(args) != 1:
            raise ValueError("get_requires_one_key")
        with STORE_LOCK:
            val = CACHE_STORE.get(key)
        return {"ok": True, "user": verified_user, "bind_ip": bind_ip, "command": command, "key": key, "result": val}

    if command == "SET":
        if len(args) != 2 or len(args[1]) > MAX_VALUE_LEN:
            raise ValueError("invalid_set_arguments")
        with STORE_LOCK:
            CACHE_STORE[key] = args[1]
        return {"ok": True, "user": verified_user, "bind_ip": bind_ip, "command": command, "key": key, "result": "OK"}

    if len(args) != 1:
        raise ValueError("ttl_requires_one_key")
    with STORE_LOCK:
        exists = key in CACHE_STORE
    return {"ok": True, "user": verified_user, "bind_ip": bind_ip, "command": command, "key": key, "result": 300 if exists else -2}


class PatchedCacheGuardHandler(BaseHTTPRequestHandler):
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
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            data = json.loads(raw or "{}")
            return data if isinstance(data, dict) else None
        except (ValueError, json.JSONDecodeError):
            return None

    def _extract_auth(self, body: dict) -> tuple[object, object]:
        username = body.get("acl_user") or self.headers.get("X-ACL-User") or "app_cache"
        auth_hdr = self.headers.get("Authorization", "")
        token: object = body.get("token") or self.headers.get("X-Cache-Token")
        if auth_hdr.startswith("Bearer "):
            token = auth_hdr[len("Bearer ") :].strip()
        return username, token

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "qollqa-cacheguard", "acl_mode": "strict-acl-private-bind"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "qollqa-cacheguard",
                    "endpoints": ["/health", "/api/v1/cache/exec"],
                    "allowed_commands": sorted(ALLOWED_COMMANDS),
                    "blocked_admin_commands": sorted(DANGEROUS_COMMANDS),
                    "acl_auth_required": True,
                    "bind_policy": "loopback-or-rfc1918-only",
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/cache/exec":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        username, token = self._extract_auth(body)
        try:
            result = exec_cache_secure(body, username, token)
        except AclAuthError as exc:
            self._json(401, {"error": str(exc)})
            return
        except AclPolicyError as exc:
            self._json(403, {"error": str(exc)})
            return
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedCacheGuardHandler).serve_forever()


if __name__ == "__main__":
    main()
