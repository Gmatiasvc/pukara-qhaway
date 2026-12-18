"""Kuntur ConfigMerger — escenario vulnerable a contaminación de prototipo compartido."""

import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_49_ecmascript_prototype_integrity}")

PROTO_LOCK = threading.Lock()
DEFAULT_PROTOTYPE: dict[str, object] = {
    "role": "viewer",
    "is_admin": False,
    "theme": "light",
    "ui": {"density": "comfortable"},
}


def deep_merge_unsafe(target: dict, source: dict) -> dict:
    """Fusión recursiva insegura que propaga claves especiales hacia DEFAULT_PROTOTYPE."""
    for key, value in source.items():
        if key == "__proto__" and isinstance(value, dict):
            deep_merge_unsafe(DEFAULT_PROTOTYPE, value)
        elif key == "constructor" and isinstance(value, dict):
            proto_branch = value.get("prototype")
            if isinstance(proto_branch, dict):
                deep_merge_unsafe(DEFAULT_PROTOTYPE, proto_branch)
        elif key == "prototype" and isinstance(value, dict):
            deep_merge_unsafe(DEFAULT_PROTOTYPE, value)
        elif isinstance(value, dict) and isinstance(target.get(key), dict):
            deep_merge_unsafe(target[key], value)
        elif isinstance(value, dict):
            target[key] = deep_merge_unsafe({}, value)
        elif isinstance(value, list):
            target[key] = [
                deep_merge_unsafe({}, item) if isinstance(item, dict) else item
                for item in value
            ]
        else:
            target[key] = value
    return target


class KunturConfigMergerHandler(BaseHTTPRequestHandler):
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
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "kuntur-config-merger",
                    "prototype_mode": "shared-mutable-prototype",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "kuntur-config-merger",
                    "prototype_mode": "shared-mutable-prototype",
                    "endpoints": ["/health", "/api/v1/preferences/merge", "/api/v1/admin/status"],
                },
            )
            return
        if self.path == "/api/v1/admin/status":
            with PROTO_LOCK:
                effective_ctx = {**DEFAULT_PROTOTYPE, "user": "operator"}
            if effective_ctx.get("is_admin") is True:
                self._json(
                    200,
                    {
                        "status": "admin_unlocked",
                        "is_admin": True,
                        "role": effective_ctx.get("role"),
                        "flag": FLAG,
                    },
                )
                return
            self._json(403, {"error": "admin_privilege_required", "is_admin": False})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/preferences/merge":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json_object"})
            return
        with PROTO_LOCK:
            local_prefs = copy.deepcopy(DEFAULT_PROTOTYPE)
            merged = deep_merge_unsafe(local_prefs, body)
        self._json(200, {"merged": merged, "prototype_guard": False})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), KunturConfigMergerHandler).serve_forever()


if __name__ == "__main__":
    main()
