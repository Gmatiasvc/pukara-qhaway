"""Kuntur ConfigMerger endurecido — rechazo de claves reservadas y copias por solicitud desde MappingProxyType."""

from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from types import MappingProxyType

FORBIDDEN_KEYS = {"__proto__", "constructor", "prototype"}

IMMUTABLE_DEFAULTS: MappingProxyType = MappingProxyType(
    {
        "role": "viewer",
        "is_admin": False,
        "theme": "light",
        "ui": MappingProxyType({"density": "comfortable"}),
    }
)


def validate_no_forbidden_keys(node: object) -> None:
    """Rechaza claves reservadas de prototipo en cualquier nivel de anidamiento."""
    if isinstance(node, dict):
        for key, value in node.items():
            if not isinstance(key, str) or key in FORBIDDEN_KEYS:
                raise ValueError(f"forbidden_prototype_key:{key}")
            validate_no_forbidden_keys(value)
    elif isinstance(node, list):
        for item in node:
            validate_no_forbidden_keys(item)


def clone_fresh_dict(node: object) -> object:
    """Construye una copia mutable completamente nueva e independiente por petición."""
    if isinstance(node, Mapping):
        return {str(k): clone_fresh_dict(v) for k, v in node.items()}
    if isinstance(node, (list, tuple)):
        return [clone_fresh_dict(item) for item in node]
    return node


def freeze_mapping(node: object) -> object:
    """Envuelve diccionarios en MappingProxyType de solo lectura recursivamente."""
    if isinstance(node, Mapping):
        return MappingProxyType({str(k): freeze_mapping(v) for k, v in node.items()})
    if isinstance(node, list):
        return tuple(freeze_mapping(item) for item in node)
    return node


def _merge_isolated(target: dict, source: dict) -> dict:
    for key, value in source.items():
        if key in FORBIDDEN_KEYS:
            raise ValueError(f"forbidden_prototype_key:{key}")
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            _merge_isolated(target[key], value)
        elif isinstance(value, dict):
            target[key] = _merge_isolated({}, value)
        elif isinstance(value, list):
            target[key] = clone_fresh_dict(value)
        else:
            target[key] = value
    return target


def merge_preferences_safe(payload: object) -> MappingProxyType:
    """Valida el payload y fusiona sobre una copia fresca devolviendo una vista inmutable."""
    if not isinstance(payload, dict):
        raise ValueError("payload_must_be_dict")
    validate_no_forbidden_keys(payload)
    fresh_base = clone_fresh_dict(IMMUTABLE_DEFAULTS)
    assert isinstance(fresh_base, dict)
    merged = _merge_isolated(fresh_base, payload)
    frozen = freeze_mapping(merged)
    assert isinstance(frozen, MappingProxyType)
    return frozen


class PatchedKunturConfigMergerHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_raw_json(self) -> tuple[bool, object]:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            return True, json.loads(raw or "{}")
        except (ValueError, json.JSONDecodeError):
            return False, None

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "kuntur-config-merger",
                    "prototype_mode": "immutable-defaults-key-guard",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "kuntur-config-merger",
                    "prototype_mode": "immutable-defaults-key-guard",
                    "forbidden_keys": sorted(FORBIDDEN_KEYS),
                    "endpoints": ["/health", "/api/v1/preferences/merge", "/api/v1/admin/status"],
                },
            )
            return
        if self.path == "/api/v1/admin/status":
            is_admin = IMMUTABLE_DEFAULTS.get("is_admin") is True
            if is_admin:
                self._json(200, {"status": "admin_unlocked", "is_admin": True})
                return
            self._json(403, {"error": "admin_privilege_required", "is_admin": False})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/preferences/merge":
            self._json(404, {"error": "not_found"})
            return
        ok, payload = self._read_raw_json()
        if not ok:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            merged_proxy = merge_preferences_safe(payload)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(
            200,
            {
                "merged": clone_fresh_dict(merged_proxy),
                "prototype_guard": True,
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedKunturConfigMergerHandler).serve_forever()


if __name__ == "__main__":
    main()
