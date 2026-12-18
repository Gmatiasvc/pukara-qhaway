"""Qollqa CacheGuard — escenario base sin autenticación ACL ni bloqueo de comandos admin."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_71_data_service_hardening}")

STORE_LOCK = threading.Lock()
CACHE_STORE: dict[str, str] = {
    "session:ops": "active",
    "telemetry:status": "nominal",
}
CACHE_CONFIG: dict[str, str] = {
    "bind": "0.0.0.0",
    "protected_mode": "no",
    "requirepass": "",
    "acl_master_secret": FLAG,
}


def exec_cache_insecure(payload: dict) -> dict[str, object]:
    """Ejecuta comandos tipo Redis sin autenticación ACL, permitiendo admin y bind abierto."""
    raw_cmd = payload.get("command")
    if not isinstance(raw_cmd, str) or not raw_cmd.strip():
        raise ValueError("missing_command")
    command = raw_cmd.strip().upper()

    args = payload.get("args", [])
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ValueError("invalid_args")

    bind_ip = payload.get("bind_ip", CACHE_CONFIG["bind"])
    if not isinstance(bind_ip, str) or not bind_ip.strip():
        raise ValueError("invalid_bind_ip")

    if command == "PING":
        return {"ok": True, "command": command, "result": "PONG", "bind_ip": bind_ip}

    if command == "GET":
        if len(args) != 1:
            raise ValueError("get_requires_one_key")
        with STORE_LOCK:
            val = CACHE_STORE.get(args[0])
        return {"ok": True, "command": command, "key": args[0], "result": val}

    if command == "SET":
        if len(args) != 2:
            raise ValueError("set_requires_key_and_value")
        with STORE_LOCK:
            CACHE_STORE[args[0]] = args[1]
        return {"ok": True, "command": command, "key": args[0], "result": "OK"}

    if command == "TTL":
        if len(args) != 1:
            raise ValueError("ttl_requires_one_key")
        with STORE_LOCK:
            exists = args[0] in CACHE_STORE
        return {"ok": True, "command": command, "key": args[0], "result": 300 if exists else -2}

    # Defecto: permite comandos administrativos sin autenticación y expone secretos internos
    if command == "CONFIG_GET":
        pattern = args[0] if args else "*"
        if pattern == "*":
            matched = dict(CACHE_CONFIG)
        else:
            matched = {k: v for k, v in CACHE_CONFIG.items() if pattern.lower() in k.lower()}
        return {"ok": True, "command": command, "bind_ip": bind_ip, "result": matched}

    if command == "CONFIG_SET":
        if len(args) != 2:
            raise ValueError("config_set_requires_key_and_value")
        CACHE_CONFIG[args[0]] = args[1]
        return {"ok": True, "command": command, "result": "OK"}

    if command == "FLUSHALL":
        with STORE_LOCK:
            cleared = len(CACHE_STORE)
            CACHE_STORE.clear()
        return {"ok": True, "command": command, "cleared_keys": cleared, "result": "OK"}

    if command == "DEBUG":
        return {"ok": True, "command": command, "result": {"config": dict(CACHE_CONFIG)}}

    raise ValueError(f"unknown_command:{command}")


class CacheGuardHandler(BaseHTTPRequestHandler):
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

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "qollqa-cacheguard", "acl_mode": "unauthenticated-protected-mode-no"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "qollqa-cacheguard",
                    "endpoints": ["/health", "/api/v1/cache/exec"],
                    "commands": ["PING", "GET", "SET", "TTL", "CONFIG_GET", "CONFIG_SET", "FLUSHALL", "DEBUG"],
                    "bind_ip": CACHE_CONFIG["bind"],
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
        try:
            result = exec_cache_insecure(body)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), CacheGuardHandler).serve_forever()


if __name__ == "__main__":
    main()
