"""Kuntur BufferSizer endurecido — validación estricta de enteros positivos sin desbordamiento."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

MAX_BUFFER_BYTES = 16 * 1024 * 1024

BUFFER_LOCK = threading.Lock()
ALLOCATIONS: list[dict] = []


def validate_checked_size(count: object, item_size: object) -> int:
    """Valida enteros positivos estrictos y multiplicación segura sobre enteros arbitrarios."""
    if isinstance(count, bool) or not isinstance(count, int):
        raise ValueError("invalid_integer_parameter")
    if isinstance(item_size, bool) or not isinstance(item_size, int):
        raise ValueError("invalid_integer_parameter")
    if count <= 0 or item_size <= 0:
        raise ValueError("non_positive_dimension")
    if not (item_size > 0 and count <= MAX_BUFFER_BYTES // item_size):
        raise ValueError("buffer_size_exceeds_limit")
    return count * item_size


class PatchedBufferSizerHandler(BaseHTTPRequestHandler):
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
                    "service": "kuntur-buffersizer",
                    "arithmetic_mode": "checked-arbitrary-int-sizing",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "kuntur-buffersizer",
                    "endpoints": [
                        "/health",
                        "/api/v1/buffer/allocate",
                        "/api/v1/buffer/status",
                    ],
                    "max_buffer_bytes": MAX_BUFFER_BYTES,
                },
            )
            return
        if self.path == "/api/v1/buffer/status":
            with BUFFER_LOCK:
                items = list(ALLOCATIONS)
            self._json(
                200,
                {
                    "service": "kuntur-buffersizer",
                    "max_buffer_bytes": MAX_BUFFER_BYTES,
                    "allocation_count": len(items),
                    "allocations": items,
                    "integrity_state": "consistent",
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/buffer/allocate":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        count = body.get("count")
        item_size = body.get("item_size")
        try:
            alloc_size = validate_checked_size(count, item_size)
        except ValueError as exc:
            self._json(
                400,
                {
                    "error": str(exc),
                    "max_buffer_bytes": MAX_BUFFER_BYTES,
                },
            )
            return

        with BUFFER_LOCK:
            entry = {
                "buffer_id": f"buf-{len(ALLOCATIONS) + 1:03d}",
                "count": count,
                "item_size": item_size,
                "alloc_size": alloc_size,
                "consistent": True,
            }
            ALLOCATIONS.append(entry)

        self._json(201, entry)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedBufferSizerHandler).serve_forever()


if __name__ == "__main__":
    main()
