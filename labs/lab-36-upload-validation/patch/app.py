"""Wasi Uploads endurecido — Base64 estricto, límite de tamaño, cabeceras mágicas y nombres UUID."""

import base64
import binascii
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import uuid
import weakref

MAX_UPLOAD_BYTES = 65536
MAX_JSON_BODY_BYTES = 262144
MAGIC_SPECS: tuple[tuple[bytes, str, str], ...] = (
    (b"%PDF-", ".pdf", "application/pdf"),
    (b"\x89PNG\r\n\x1a\n", ".png", "image/png"),
)
_INIT_LOCK = threading.Lock()


class UploadValidationError(ValueError):
    """Error de formato o estructura en carga documental."""


class PayloadTooLargeError(ValueError):
    """Carga supera el límite máximo permitido."""


class UnsupportedMediaError(ValueError):
    """Firma mágica binaria no permitida."""


class _UploadStore:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.temp_dir = tempfile.TemporaryDirectory(prefix="wasi_uploads_patch_")
        self.records: dict[str, dict] = {}


def _get_store(server: object) -> _UploadStore:
    with _INIT_LOCK:
        store = getattr(server, "_upload_store", None)
        if store is None:
            store = _UploadStore()
            setattr(server, "_upload_store", store)
            weakref.finalize(server, store.temp_dir.cleanup)
        return store


def inspect_magic_signature(raw_bytes: bytes) -> tuple[str, str]:
    """Determina extensión y tipo MIME reales a partir de la cabecera mágica."""
    for signature, extension, content_type in MAGIC_SPECS:
        if raw_bytes.startswith(signature):
            return extension, content_type
    raise UnsupportedMediaError("unsupported_magic_signature")


def validate_upload_payload(payload: dict) -> tuple[bytes, str, str]:
    """Valida Base64 estricto, tamaño máximo y cabecera mágica ignorando el filename cliente."""
    data_b64 = payload.get("data_b64")
    if not isinstance(data_b64, str) or not data_b64:
        raise UploadValidationError("missing_data_b64")
    if not data_b64.isascii():
        raise UploadValidationError("invalid_base64")

    try:
        raw_bytes = base64.b64decode(data_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise UploadValidationError("invalid_base64") from exc

    if not raw_bytes:
        raise UploadValidationError("empty_upload")
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise PayloadTooLargeError("payload_too_large")

    extension, detected_type = inspect_magic_signature(raw_bytes)
    return raw_bytes, extension, detected_type


class PatchedWasiUploadsHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> tuple[dict | None, int]:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            return None, 400
        if length < 0:
            return None, 400
        if length > MAX_JSON_BODY_BYTES:
            return None, 413
        try:
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            data = json.loads(raw or "{}")
            if not isinstance(data, dict):
                return None, 400
            return data, 200
        except (ValueError, json.JSONDecodeError):
            return None, 400

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "wasi-uploads", "validation_mode": "strict-magic-bytes"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "wasi-uploads",
                    "endpoints": ["/health", "/api/v1/uploads", "/api/v1/uploads/inventory"],
                    "max_upload_bytes": MAX_UPLOAD_BYTES,
                    "allowed_extensions": [ext for _, ext, _ in MAGIC_SPECS],
                },
            )
            return
        if self.path == "/api/v1/uploads/inventory":
            store = _get_store(self.server)
            with store.lock:
                files = list(store.records.values())
            self._json(200, {"count": len(files), "files": files})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/uploads":
            self._json(404, {"error": "not_found"})
            return
        body, parse_status = self._read_json()
        if body is None:
            err_code = "payload_too_large" if parse_status == 413 else "invalid_json"
            self._json(parse_status, {"error": err_code})
            return

        try:
            raw_bytes, extension, detected_type = validate_upload_payload(body)
        except PayloadTooLargeError as exc:
            self._json(413, {"error": str(exc)})
            return
        except UnsupportedMediaError as exc:
            self._json(415, {"error": str(exc)})
            return
        except UploadValidationError as exc:
            self._json(400, {"error": str(exc)})
            return

        upload_id = uuid.uuid4().hex
        stored_name = f"{upload_id}{extension}"
        store = _get_store(self.server)
        with store.lock:
            dest_path = Path(store.temp_dir.name) / stored_name
            dest_path.write_bytes(raw_bytes)
            record = {
                "upload_id": upload_id,
                "stored_name": stored_name,
                "content_type": detected_type,
                "size_bytes": len(raw_bytes),
                "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            }
            store.records[stored_name] = record

        self._json(201, {"status": "stored", "validation": "strict-magic-bytes", "file": record})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedWasiUploadsHandler).serve_forever()


if __name__ == "__main__":
    main()
