"""Suyay Archive endurecido — descompresión acotada, razón <= 20x y cotas JSON."""

import base64
import binascii
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from urllib.parse import urlsplit
import zlib

MAX_HTTP_BODY_BYTES = 65536
MAX_COMPRESSED_BYTES = 16384
MAX_DECOMPRESSED_BYTES = 16384
MAX_EXPANSION_RATIO = 20.0
MAX_METADATA_JSON_BYTES = 8192
MAX_JSON_DEPTH = 5
MAX_JSON_KEYS = 100
_INIT_LOCK = threading.Lock()


class PayloadTooLargeError(ValueError):
    """Violación de límites de tamaño o expansión (HTTP 413)."""


class ValidationError(ValueError):
    """Violación de formato o complejidad estructural (HTTP 400)."""


class _HardenedIngestStore:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.bundles_ingested = 0


def _get_store(server: object) -> _HardenedIngestStore:
    with _INIT_LOCK:
        store = getattr(server, "_ingest_store", None)
        if store is None:
            store = _HardenedIngestStore()
            setattr(server, "_ingest_store", store)
        return store


def decompress_bounded(zlib_b64: object) -> tuple[bytes, int, float]:
    """Decodifica Base64 estricto y descomprime zlib con cota de bytes y razón <= 20x."""
    if not isinstance(zlib_b64, str) or not zlib_b64:
        raise ValidationError("missing_zlib_b64")
    if len(zlib_b64) > (MAX_COMPRESSED_BYTES * 2) + 16:
        raise PayloadTooLargeError("compressed_payload_too_large")

    try:
        compressed = base64.b64decode(zlib_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValidationError("invalid_base64") from exc

    if not compressed:
        raise ValidationError("empty_compressed_payload")
    if len(compressed) > MAX_COMPRESSED_BYTES:
        raise PayloadTooLargeError("compressed_payload_too_large")

    dobj = zlib.decompressobj()
    try:
        decompressed = dobj.decompress(compressed, MAX_DECOMPRESSED_BYTES + 1)
        if len(decompressed) > MAX_DECOMPRESSED_BYTES or dobj.unconsumed_tail:
            raise PayloadTooLargeError("decompressed_size_exceeded")
        remaining = MAX_DECOMPRESSED_BYTES + 1 - len(decompressed)
        decompressed += dobj.flush(remaining)
    except zlib.error as exc:
        raise ValidationError("invalid_zlib_stream") from exc

    if len(decompressed) > MAX_DECOMPRESSED_BYTES:
        raise PayloadTooLargeError("decompressed_size_exceeded")
    if not dobj.eof:
        raise ValidationError("incomplete_zlib_stream")
    if dobj.unused_data:
        raise ValidationError("trailing_zlib_data")

    ratio = len(decompressed) / len(compressed)
    if ratio > MAX_EXPANSION_RATIO:
        raise PayloadTooLargeError("expansion_ratio_exceeded")

    return decompressed, len(compressed), ratio


def validate_json_tree_limits(obj: object) -> tuple[int, int]:
    """Valida iterativamente profundidad máxima <= 5 y máximo de claves <= 100."""
    stack: list[tuple[object, int]] = [(obj, 1)]
    observed_depth = 1
    total_keys = 0
    while stack:
        cur, depth = stack.pop()
        if depth > observed_depth:
            observed_depth = depth
        if observed_depth > MAX_JSON_DEPTH:
            raise ValidationError("json_max_depth_exceeded")
        if isinstance(cur, dict):
            total_keys += len(cur)
            if total_keys > MAX_JSON_KEYS:
                raise ValidationError("json_max_keys_exceeded")
            for val in cur.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(cur, list):
            for val in cur:
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
    return observed_depth, total_keys


def parse_bounded_metadata(metadata_json: object) -> tuple[dict, int, int]:
    """Valida tamaño, sintaxis JSON y cotas estructurales de metadata_json."""
    if not isinstance(metadata_json, str) or not metadata_json:
        raise ValidationError("missing_metadata_json")
    if len(metadata_json.encode("utf-8")) > MAX_METADATA_JSON_BYTES:
        raise PayloadTooLargeError("metadata_json_too_large")

    try:
        parsed = json.loads(metadata_json)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValidationError("invalid_metadata_json") from exc

    if not isinstance(parsed, dict):
        raise ValidationError("metadata_must_be_object")

    depth, keys = validate_json_tree_limits(parsed)
    return parsed, depth, keys


def ingest_bundle_strict(body: dict) -> dict[str, object]:
    """Aplica todas las cotas defensivas de descompresión y complejidad JSON."""
    decompressed, comp_len, ratio = decompress_bounded(body.get("zlib_b64"))
    _, depth, keys = parse_bounded_metadata(body.get("metadata_json"))
    return {
        "status": "ingested",
        "policy": "bounded-zlib-and-json-limits",
        "compressed_bytes": comp_len,
        "decompressed_bytes": len(decompressed),
        "expansion_ratio": round(ratio, 2),
        "json_depth": depth,
        "json_keys": keys,
    }


class PatchedSuyayArchiveHandler(BaseHTTPRequestHandler):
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
        path = urlsplit(self.path).path

        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "suyay-archive",
                    "ingest_policy": "bounded-zlib-and-json-limits",
                },
            )
            return

        if path == "/":
            self._json(
                200,
                {
                    "service": "suyay-archive",
                    "endpoints": ["/health", "/api/v1/ingest/diag", "/api/v1/ingest/bundle"],
                    "limits": {
                        "max_decompressed_bytes": MAX_DECOMPRESSED_BYTES,
                        "max_expansion_ratio": MAX_EXPANSION_RATIO,
                        "max_metadata_json_bytes": MAX_METADATA_JSON_BYTES,
                        "max_json_depth": MAX_JSON_DEPTH,
                        "max_json_keys": MAX_JSON_KEYS,
                    },
                },
            )
            return

        if path == "/api/v1/ingest/diag":
            store = _get_store(self.server)
            with store.lock:
                count = store.bundles_ingested
            self._json(
                200,
                {
                    "service": "suyay-archive",
                    "status": "ok",
                    "policy": "bounded-zlib-and-json-limits",
                    "bundles_ingested": count,
                    "limits": {
                        "max_decompressed_bytes": MAX_DECOMPRESSED_BYTES,
                        "max_expansion_ratio": MAX_EXPANSION_RATIO,
                        "max_metadata_json_bytes": MAX_METADATA_JSON_BYTES,
                        "max_json_depth": MAX_JSON_DEPTH,
                        "max_json_keys": MAX_JSON_KEYS,
                    },
                },
            )
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if urlsplit(self.path).path != "/api/v1/ingest/bundle":
            self._json(404, {"error": "not_found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            self._json(400, {"error": "invalid_content_length"})
            return
        if length < 0 or length > MAX_HTTP_BODY_BYTES:
            self._json(413, {"error": "request_body_too_large"})
            return

        try:
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            body = json.loads(raw or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": "invalid_json"})
            return

        if not isinstance(body, dict):
            self._json(400, {"error": "payload_must_be_object"})
            return

        try:
            result = ingest_bundle_strict(body)
        except PayloadTooLargeError as exc:
            self._json(413, {"error": str(exc)})
            return
        except ValidationError as exc:
            self._json(400, {"error": str(exc)})
            return

        store = _get_store(self.server)
        with store.lock:
            store.bundles_ingested += 1

        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedSuyayArchiveHandler).serve_forever()


if __name__ == "__main__":
    main()
