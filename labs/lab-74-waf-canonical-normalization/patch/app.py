"""Chaski EdgeWAF endurecido — decodificación porcentual acotada y normalización canónica previa."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import posixpath
import re
from urllib.parse import unquote

MAX_PATH_LENGTH = 512
MAX_DECODE_PASSES = 3
MALFORMED_PERCENT_RE = re.compile(r"%(?![0-9a-fA-F]{2})")
RESTRICTED_PREFIXES = ("/admin", "/internal")


def _has_control_or_backslash(text: str) -> bool:
    return "\\" in text or any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def canonicalize_request_path(raw_path: object) -> str:
    """Decodifica porcentualmente en pases acotados, rechaza doble codificación y normaliza."""
    if not isinstance(raw_path, str) or not raw_path or len(raw_path) > MAX_PATH_LENGTH:
        raise ValueError("invalid_request_path")
    if _has_control_or_backslash(raw_path) or not raw_path.startswith("/"):
        raise ValueError("invalid_request_path_characters")

    current = raw_path
    decode_steps = 0
    for _ in range(MAX_DECODE_PASSES):
        if MALFORMED_PERCENT_RE.search(current):
            raise ValueError("malformed_percent_encoding")
        decoded = unquote(current)
        if decoded == current:
            break
        decode_steps += 1
        current = decoded
        if decode_steps > 1:
            raise ValueError("double_encoding_rejected")

    if _has_control_or_backslash(current):
        raise ValueError("disallowed_decoded_characters")

    path_only = current.split("?", 1)[0].split("#", 1)[0]
    if not path_only.startswith("/"):
        raise ValueError("invalid_request_path")

    lowered = path_only.lower()
    collapsed = re.sub(r"/+", "/", lowered)
    canonical = posixpath.normpath(collapsed)
    # En POSIX posixpath.normpath preserva '//' inicial; garantizamos barra inicial única
    if canonical.startswith("//"):
        canonical = "/" + canonical.lstrip("/")
    return canonical


def inspect_waf_path(raw_path: object) -> dict:
    """Aplica normalización canónica completa antes de evaluar prefijos restringidos en el WAF."""
    canonical = canonicalize_request_path(raw_path)
    if any(canonical == prefix or canonical.startswith(prefix + "/") for prefix in RESTRICTED_PREFIXES):
        raise PermissionError("waf_restricted_prefix_blocked")
    return {
        "allowed": True,
        "canonical_path": canonical,
        "waf_mode": "canonical-decode-normpath-waf",
    }


class PatchedChaskiEdgeWAFHandler(BaseHTTPRequestHandler):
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
                    "service": "chaski-edgewaf",
                    "waf_mode": "canonical-decode-normpath-waf",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "chaski-edgewaf",
                    "endpoints": ["/health", "/api/v1/waf/inspect"],
                    "restricted_prefixes": list(RESTRICTED_PREFIXES),
                    "max_decode_passes": 1,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/waf/inspect":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            result = inspect_waf_path(body.get("request_path"))
        except ValueError as exc:
            self._json(400, {"allowed": False, "error": str(exc)})
            return
        except PermissionError as exc:
            self._json(403, {"allowed": False, "error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedChaskiEdgeWAFHandler).serve_forever()


if __name__ == "__main__":
    main()
