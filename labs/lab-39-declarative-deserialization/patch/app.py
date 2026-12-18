"""Kuntur ConfigSync endurecido — esquema JSON declarativo cerrado sin constructores dinámicos."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json

ALLOWED_KEYS = frozenset({"type", "key", "value"})


def decode_preference(payload: object) -> dict[str, str]:
    """Valida estrictamente un diccionario de preferencia tipado sin despacho de fábricas."""
    if not isinstance(payload, dict):
        raise ValueError("payload_must_be_dict")
    extra = set(payload.keys()) - ALLOWED_KEYS
    if extra:
        raise ValueError(f"unexpected_fields:{','.join(sorted(extra))}")
    if payload.get("type") != "preference":
        raise ValueError("invalid_or_disallowed_type")
    if "key" not in payload or "value" not in payload:
        raise ValueError("missing_required_fields")

    key = payload["key"]
    value = payload["value"]
    if type(key) is not str or type(value) is not str:
        raise ValueError("invalid_field_types")
    if not key.strip() or len(key) > 64 or len(value) > 256:
        raise ValueError("invalid_field_bounds")

    return {
        "kind": "preference",
        "key": key,
        "value": value,
        "status": "imported",
        "validation": "strict-declarative-schema",
    }


class PatchedConfigSyncHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_raw_json(self) -> tuple[bool, object]:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            return True, json.loads(raw)
        except (ValueError, json.JSONDecodeError):
            return False, None

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "kuntur-configsync", "decoder_mode": "strict-declarative-schema"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "kuntur-configsync",
                    "endpoints": ["/health", "/api/v1/config/schema", "/api/v1/config/import"],
                },
            )
            return
        if self.path == "/api/v1/config/schema":
            self._json(
                200,
                {
                    "expected_schema": {"type": "preference", "key": "str", "value": "str"},
                    "extra_fields": "forbidden",
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/config/import":
            self._json(404, {"error": "not_found"})
            return
        ok, data = self._read_raw_json()
        if not ok:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            result = decode_preference(data)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedConfigSyncHandler).serve_forever()


if __name__ == "__main__":
    main()
