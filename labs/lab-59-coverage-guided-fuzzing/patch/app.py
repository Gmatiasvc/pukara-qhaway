"""Pacha FrameParser endurecido — validación estricta de cabecera, firma, cota y longitud."""

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import struct

MAGIC = b"PQF1"
HEADER_SIZE = 6
MAX_PAYLOAD = 256
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
MAX_HEX_CHARS = (HEADER_SIZE + MAX_PAYLOAD) * 4


def parse_frame_safe(raw: bytes) -> dict:
    """Valida cabecera mínima, firma PQF1, cota MAX_PAYLOAD y coincidencia exacta de longitud."""
    if len(raw) < HEADER_SIZE:
        raise ValueError("frame_too_short")
    if raw[:4] != MAGIC:
        raise ValueError("invalid_magic")
    (declared_len,) = struct.unpack(">H", raw[4:6])
    if declared_len > MAX_PAYLOAD:
        raise ValueError("payload_exceeds_max_size")
    payload = raw[HEADER_SIZE:]
    if len(payload) != declared_len:
        raise ValueError("payload_length_mismatch")
    return {
        "ok": True,
        "magic": "PQF1",
        "declared_len": declared_len,
        "actual_len": len(payload),
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "parser_mode": "bounded-exact-frame",
    }


class PatchedFrameParserHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "pacha-frameparser", "parser_mode": "bounded-exact-frame"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "pacha-frameparser",
                    "parser_mode": "bounded-exact-frame",
                    "magic": "PQF1",
                    "header_size": HEADER_SIZE,
                    "max_payload": MAX_PAYLOAD,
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
        clean_hex = frame_hex.strip()
        if not clean_hex or len(clean_hex) > MAX_HEX_CHARS or len(clean_hex) % 2 != 0 or not HEX_RE.match(clean_hex):
            self._json(400, {"error": "invalid_hex"})
            return

        raw = bytes.fromhex(clean_hex)
        try:
            parsed = parse_frame_safe(raw)
        except ValueError as exc:
            self._json(400, {"ok": False, "error": str(exc)})
            return

        self._json(200, parsed)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedFrameParserHandler).serve_forever()


if __name__ == "__main__":
    main()
