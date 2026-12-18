"""Wasi Uploads — escenario vulnerable por confianza exclusiva en filename y content_type."""

import base64
import binascii
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import weakref

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_36_upload_validation}")
RESERVED_CONFIG_NAME = "manifest.json"
_INIT_LOCK = threading.Lock()


class _UploadStore:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.temp_dir = tempfile.TemporaryDirectory(prefix="wasi_uploads_vuln_")
        self.records: dict[str, dict] = {}


def _get_store(server: object) -> _UploadStore:
    with _INIT_LOCK:
        store = getattr(server, "_upload_store", None)
        if store is None:
            store = _UploadStore()
            setattr(server, "_upload_store", store)
            weakref.finalize(server, store.temp_dir.cleanup)
        return store


class WasiUploadsHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "wasi-uploads", "validation_mode": "client-headers-only"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "wasi-uploads",
                    "endpoints": ["/health", "/api/v1/uploads", "/api/v1/uploads/inventory"],
                    "accepted_content_types_hint": ["application/pdf", "image/png"],
                },
            )
            return
        if self.path == "/api/v1/uploads/inventory":
            store = _get_store(self.server)
            with store.lock:
                files = list(store.records.values())
                has_reserved = RESERVED_CONFIG_NAME in store.records
            payload: dict[str, object] = {
                "count": len(files),
                "files": files,
                "config_override_active": has_reserved,
            }
            if has_reserved:
                payload["internal_state"] = {
                    "config_file": RESERVED_CONFIG_NAME,
                    "runtime_flag": FLAG,
                }
            self._json(200, payload)
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/uploads":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        filename = body.get("filename")
        content_type = body.get("content_type")
        data_b64 = body.get("data_b64")
        if (
            not isinstance(filename, str)
            or not filename.strip()
            or not isinstance(content_type, str)
            or not content_type.strip()
            or not isinstance(data_b64, str)
            or not data_b64
        ):
            self._json(400, {"error": "missing_upload_fields"})
            return

        try:
            raw_bytes = base64.b64decode(data_b64)
        except (binascii.Error, ValueError):
            self._json(400, {"error": "invalid_base64"})
            return

        # Defecto: confía en filename y content_type del cliente sin inspeccionar bytes reales
        declared_name = filename.strip()
        declared_type = content_type.strip()
        disk_leaf = Path(declared_name).name or "upload.bin"

        store = _get_store(self.server)
        with store.lock:
            dest_path = Path(store.temp_dir.name) / disk_leaf
            dest_path.write_bytes(raw_bytes)
            record = {
                "filename": declared_name,
                "content_type": declared_type,
                "size_bytes": len(raw_bytes),
                "storage_name": declared_name,
            }
            store.records[declared_name] = record

        self._json(201, {"status": "stored", "validation": "client-headers-only", "file": record})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), WasiUploadsHandler).serve_forever()


if __name__ == "__main__":
    main()
