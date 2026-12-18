"""Kuntur ConfigSync — escenario vulnerable por despacho dinámico en registro FACTORIES."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_39_declarative_deserialization}")


class PreferenceEntry:
    def __init__(self, payload: dict) -> None:
        self.key = str(payload.get("key", ""))
        self.value = str(payload.get("value", ""))

    def to_dict(self) -> dict:
        return {
            "kind": "preference",
            "key": self.key,
            "value": self.value,
            "status": "imported",
        }


class DiagnosticSnapshot:
    def __init__(self, payload: dict) -> None:
        self.scope = str(payload.get("scope", "runtime"))

    def to_dict(self) -> dict:
        return {
            "kind": "DiagnosticSnapshot",
            "scope": self.scope,
            "service": "kuntur-configsync",
            "flag": FLAG,
            "status": "snapshot_exported",
        }


# Defecto: tabla polimórfica expone constructores internos mediante campo "type"
FACTORIES = {
    "preference": PreferenceEntry,
    "DiagnosticSnapshot": DiagnosticSnapshot,
}


class ConfigSyncHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "kuntur-configsync", "decoder_mode": "dynamic-factory-dispatch"})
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
                    "registered_factories": sorted(FACTORIES.keys()),
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/config/import":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json_object"})
            return

        kind = body.get("type")
        factory = FACTORIES.get(kind) if isinstance(kind, str) else None
        if factory is None:
            self._json(400, {"error": "unknown_config_type"})
            return

        instance = factory(body)
        self._json(200, instance.to_dict())


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), ConfigSyncHandler).serve_forever()


if __name__ == "__main__":
    main()
