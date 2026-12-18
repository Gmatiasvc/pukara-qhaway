"""Suyay Archive — escenario vulnerable por descompresión zlib y análisis JSON sin cotas."""

import base64
import binascii
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
from urllib.parse import urlsplit
import zlib

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_44_decompression_hash_limits}")
SIM_OVERLOAD_BYTES = 16384
SIM_OVERLOAD_RATIO = 20.0
SIM_OVERLOAD_DEPTH = 5
SIM_OVERLOAD_KEYS = 100
MAX_HTTP_SAFEGUARD_BYTES = 524288
_INIT_LOCK = threading.Lock()


class _IngestStore:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.bundles_ingested = 0
        self.overload_detected = False
        self.overload_reason = ""
        self.last_metrics: dict[str, object] = {}


def _get_store(server: object) -> _IngestStore:
    with _INIT_LOCK:
        store = getattr(server, "_ingest_store", None)
        if store is None:
            store = _IngestStore()
            setattr(server, "_ingest_store", store)
        return store


def inspect_json_metrics(obj: object) -> tuple[int, int]:
    """Calcula de forma iterativa la profundidad máxima y el total de claves de un árbol JSON."""
    stack: list[tuple[object, int]] = [(obj, 1)]
    max_depth = 1
    total_keys = 0
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            max_depth = depth
        if isinstance(cur, dict):
            total_keys += len(cur)
            for val in cur.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(cur, list):
            for val in cur:
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
    return max_depth, total_keys


class SuyayArchiveHandler(BaseHTTPRequestHandler):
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
            if length < 0 or length > MAX_HTTP_SAFEGUARD_BYTES:
                return None
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            data = json.loads(raw or "{}")
            return data if isinstance(data, dict) else None
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return None

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path

        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "suyay-archive",
                    "ingest_policy": "unbounded-zlib-and-json",
                },
            )
            return

        if path == "/":
            self._json(
                200,
                {
                    "service": "suyay-archive",
                    "endpoints": ["/health", "/api/v1/ingest/diag", "/api/v1/ingest/bundle"],
                    "bundle_schema": {"zlib_b64": "base64(zlib)", "metadata_json": "json-string"},
                },
            )
            return

        if path == "/api/v1/ingest/diag":
            store = _get_store(self.server)
            with store.lock:
                resp: dict[str, object] = {
                    "service": "suyay-archive",
                    "status": "overload_simulated" if store.overload_detected else "healthy",
                    "overload_detected": store.overload_detected,
                    "bundles_ingested": store.bundles_ingested,
                    "last_metrics": dict(store.last_metrics),
                }
                if store.overload_detected:
                    resp["reason"] = store.overload_reason
                    resp["flag"] = FLAG
            self._json(200, resp)
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if urlsplit(self.path).path != "/api/v1/ingest/bundle":
            self._json(404, {"error": "not_found"})
            return

        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        zlib_b64 = body.get("zlib_b64")
        metadata_json = body.get("metadata_json")
        if not isinstance(zlib_b64, str) or not zlib_b64 or not isinstance(metadata_json, str) or not metadata_json:
            self._json(400, {"error": "missing_bundle_fields"})
            return

        try:
            compressed = base64.b64decode(zlib_b64, validate=True)
            # Defecto: descomprime sin cota de tamaño de salida ni razón de expansión
            decompressed = zlib.decompress(compressed)
        except (binascii.Error, ValueError, zlib.error):
            self._json(400, {"error": "invalid_zlib_payload"})
            return

        recursion_overload = False
        try:
            # Defecto: analiza metadata_json sin límite de tamaño, profundidad ni claves
            parsed_meta = json.loads(metadata_json)
        except RecursionError:
            parsed_meta = {}
            recursion_overload = True
        except json.JSONDecodeError:
            self._json(400, {"error": "invalid_metadata_json"})
            return

        if not isinstance(parsed_meta, dict):
            self._json(400, {"error": "metadata_must_be_object"})
            return

        depth, key_count = inspect_json_metrics(parsed_meta)
        ratio = len(decompressed) / max(len(compressed), 1)

        reasons: list[str] = []
        if len(decompressed) > SIM_OVERLOAD_BYTES:
            reasons.append("decompressed_bytes_overload")
        if ratio > SIM_OVERLOAD_RATIO:
            reasons.append("expansion_ratio_overload")
        if recursion_overload or depth > SIM_OVERLOAD_DEPTH:
            reasons.append("json_depth_overload")
        if key_count > SIM_OVERLOAD_KEYS:
            reasons.append("json_keys_overload")

        metrics = {
            "compressed_bytes": len(compressed),
            "decompressed_bytes": len(decompressed),
            "expansion_ratio": round(ratio, 2),
            "json_depth": depth,
            "json_keys": key_count,
        }

        store = _get_store(self.server)
        with store.lock:
            store.bundles_ingested += 1
            store.last_metrics = metrics
            if reasons:
                store.overload_detected = True
                store.overload_reason = ",".join(reasons)

        self._json(
            200,
            {
                "status": "ingested",
                "overload_triggered": bool(reasons),
                **metrics,
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), SuyayArchiveHandler).serve_forever()


if __name__ == "__main__":
    main()
