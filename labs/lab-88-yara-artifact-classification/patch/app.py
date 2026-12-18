"""Tambo ArtifactScanner endurecido — motor declarativo estilo YARA independiente de extensión."""

import base64
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os

MAX_SCAN_BYTES = 65536
HIGH_ENTROPY_THRESHOLD = 7.2
STRUCTURAL_MARKERS = (
    b"PQ_ANOMALY_TAG",
    b"UNVERIFIED_BLOB_V1",
    b"RUNTIME_OVERRIDE",
)
ALLOWED_MAGIC = {
    ".txt": None,
    ".png": b"\x89PNG\r\n\x1a\n",
}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def evaluate_yara_rules(filename: str, raw_bytes: bytes) -> tuple[bool, dict]:
    if not raw_bytes or len(raw_bytes) > MAX_SCAN_BYTES:
        return False, {"rule": "size_boundary_check", "reason": "empty_or_oversized"}

    indicators: list[str] = []
    if raw_bytes.startswith((b"\x7fELF", b"MZ")):
        indicators.append("binary_executable_header")

    matched_markers = [m.decode("ascii", errors="replace") for m in STRUCTURAL_MARKERS if m in raw_bytes]
    indicators.extend(f"marker:{m}" for m in matched_markers)

    entropy = shannon_entropy(raw_bytes)
    if entropy >= HIGH_ENTROPY_THRESHOLD and len(raw_bytes) >= 128:
        indicators.append("high_entropy_packed_region")

    # Regla YARA declarativa: coincidencia si hay 2+ indicadores o cabecera ejecutable
    if "binary_executable_header" in indicators or len(indicators) >= 2:
        return False, {
            "rule": "Anomalous_Disguised_Artifact",
            "matched_indicators": indicators,
            "entropy": round(entropy, 3),
        }

    ext = "." + filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    if ext not in ALLOWED_MAGIC:
        return False, {"rule": "extension_allowlist", "reason": "unsupported_extension"}
    expected_magic = ALLOWED_MAGIC[ext]
    if expected_magic is not None and not raw_bytes.startswith(expected_magic):
        return False, {"rule": "Header_Mismatch", "reason": "magic_bytes_mismatch"}
    if ext == ".txt" and any(b == 0 for b in raw_bytes):
        return False, {"rule": "Text_NullByte_Guard", "reason": "non_text_binary_content"}

    return True, {"rule": "Clean_Verified_Artifact", "entropy": round(entropy, 3), "matched_indicators": []}


class PatchedArtifactScannerHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "tambo-artifactscanner", "mode": "yara-structural-rules"})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/scanner/classify":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        filename = body.get("filename")
        data_b64 = body.get("data_b64")
        if not isinstance(filename, str) or not isinstance(data_b64, str):
            self._json(400, {"error": "invalid_schema"})
            return
        try:
            raw_bytes = base64.b64decode(data_b64.encode("ascii"), validate=True)
        except Exception:
            self._json(400, {"error": "invalid_base64"})
            return
        clean, detail = evaluate_yara_rules(filename, raw_bytes)
        self._json(200 if clean else 422, {"clean": clean, "detail": detail})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), PatchedArtifactScannerHandler).serve_forever()


if __name__ == "__main__":
    main()
