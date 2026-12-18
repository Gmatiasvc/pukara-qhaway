"""Kuntur BufferSizer — escenario base con aritmética de 32 bits sin verificación."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_65_checked_integer_sizing}")

BUFFER_LOCK = threading.Lock()
ALLOCATIONS: list[dict] = []


class BufferSizerHandler(BaseHTTPRequestHandler):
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
                    "arithmetic_mode": "unchecked-uint32-wrap",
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
                    "word_width_bits": 32,
                },
            )
            return
        if self.path == "/api/v1/buffer/status":
            with BUFFER_LOCK:
                items = list(ALLOCATIONS)
                inconsistent = any(not entry["consistent"] for entry in items)
            payload = {
                "service": "kuntur-buffersizer",
                "allocation_count": len(items),
                "allocations": items,
                "integrity_state": "heap_sizing_mismatch" if inconsistent else "consistent",
            }
            # Defecto: cuando existe un dimensionamiento truncado inconsistente, expone el marcador de diagnóstico
            if inconsistent:
                payload["diagnostic_trailer"] = FLAG
            self._json(200, payload)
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
        if not isinstance(count, int) or not isinstance(item_size, int) or count <= 0 or item_size <= 0:
            self._json(400, {"error": "invalid_dimensions"})
            return

        # Defecto: emula truncamiento a 32 bits sin comprobar desbordamiento antes de reservar
        requested_bytes = count * item_size
        alloc_size = (count * item_size) & 0xFFFFFFFF
        consistent = alloc_size == requested_bytes

        with BUFFER_LOCK:
            entry = {
                "buffer_id": f"buf-{len(ALLOCATIONS) + 1:03d}",
                "count": count,
                "item_size": item_size,
                "alloc_size": alloc_size,
                "consistent": consistent,
            }
            ALLOCATIONS.append(entry)

        self._json(201, entry)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), BufferSizerHandler).serve_forever()


if __name__ == "__main__":
    main()
