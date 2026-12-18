"""Pacha FrameParser — escenario base sin validación de cabecera, cota ni longitud exacta."""

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import struct

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_59_coverage_guided_fuzzing}")
MAGIC = b"PQF1"
BUFFER_LIMIT = 256


def parse_frame_unsafe(raw: bytes) -> dict:
    """Decodifica trama binaria sin comprobar tamaño mínimo, firma mágica ni coincidencia exacta."""
    magic = raw[:4]
    (declared_len,) = struct.unpack(">H", raw[4:6])
    if declared_len > BUFFER_LIMIT:
        raise BufferError("slab_buffer_overflow")
    # Defecto: lee exactamente declared_len bytes asumiendo suficiencia de búfer y omitiendo trailing bytes
    copied = bytes(raw[6 + idx] for idx in range(declared_len))
    return {
        "ok": True,
        "magic": magic.decode("ascii", errors="replace"),
        "declared_len": declared_len,
        "actual_len": len(raw) - 6,
        "payload_sha256": hashlib.sha256(copied).hexdigest(),
    }


class FrameParserHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "pacha-frameparser", "parser_mode": "unbounded-naive-unpack"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "pacha-frameparser",
                    "frame_format": "MAGIC(4B) + uint16_be(len) + payload",
                    "expected_magic": "PQF1",
                    "endpoints": ["/health", "/api/v1/frames/parse"],
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/frames/parse":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        frame_hex = body.get("frame_hex")
        if not isinstance(frame_hex, str):
            self._json(400, {"error": "missing_frame_hex"})
            return
        try:
            raw = bytes.fromhex(frame_hex.strip())
        except ValueError:
            self._json(400, {"error": "invalid_hex"})
            return

        try:
            parsed = parse_frame_unsafe(raw)
        except Exception as exc:
            # Defecto: expone volcado diagnóstico interno ante excepción no controlada
            self._json(
                500,
                {
                    "error": "unhandled_parser_exception",
                    "exception_type": type(exc).__name__,
                    "diagnostic_dump": {
                        "raw_len": len(raw),
                        "buffer_limit": BUFFER_LIMIT,
                        "internal_debug_token": FLAG,
                    },
                },
            )
            return

        self._json(200, parsed)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), FrameParserHandler).serve_forever()


if __name__ == "__main__":
    main()
