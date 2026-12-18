"""Tambo ArtifactScanner — escenario base basado únicamente en extensión de archivo."""

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_88_yara_artifact_classification}")
ALLOWED_EXTENSIONS = (".txt", ".png")


class NaiveExtensionScanner:
    def __init__(self) -> None:
        self.accepted_count = 0

    def classify(self, filename: str, raw_bytes: bytes) -> dict:
        lower = filename.lower()
        clean = lower.endswith(ALLOWED_EXTENSIONS)
        if clean:
            self.accepted_count += 1
        return {
            "filename": filename,
            "byte_length": len(raw_bytes),
            "verdict": "clean_by_extension" if clean else "rejected_extension",
            "content_inspected": False,
        }


class ArtifactScannerHandler(BaseHTTPRequestHandler):
    scanner = NaiveExtensionScanner()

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
            self._json(200, {"status": "ok", "service": "tambo-artifactscanner", "mode": "extension-only"})
            return
        if self.path == "/":
            self._json(200, {"service": "tambo-artifactscanner", "allowed_extensions": list(ALLOWED_EXTENSIONS)})
            return
        if self.path == "/api/v1/scanner/bypass-diag":
            self._json(200, {"mode": "extension-only", "accepted": self.scanner.accepted_count, "diag_flag": FLAG})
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
        filename = str(body.get("filename", ""))
        data_b64 = str(body.get("data_b64", ""))
        try:
            raw_bytes = base64.b64decode(data_b64.encode("ascii"), validate=True)
        except Exception:
            self._json(400, {"error": "invalid_base64"})
            return
        result = self.scanner.classify(filename, raw_bytes)
        if result["verdict"] == "clean_by_extension":
            result["diag_flag"] = FLAG
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), ArtifactScannerHandler).serve_forever()


if __name__ == "__main__":
    main()
