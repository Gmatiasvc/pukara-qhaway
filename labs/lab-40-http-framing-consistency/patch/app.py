"""Pukara EdgeProxy endurecido — validación estricta RFC 9112 y consistencia de enmarcado."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import posixpath
import re
from urllib.parse import urlsplit

HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class FramingError(ValueError):
    """Violación gramatical RFC 9112 de enmarcado HTTP/1.1."""


def normalize_target_path(target: str) -> str:
    raw_path = urlsplit(target).path or "/"
    norm = posixpath.normpath(raw_path)
    return norm if norm.startswith("/") else f"/{norm}"


def split_http_head(raw_bytes: bytes) -> tuple[str, str, str, list[tuple[str, str]], bytes]:
    crlf_idx = raw_bytes.find(b"\r\n\r\n")
    lf_idx = raw_bytes.find(b"\n\n")
    if crlf_idx != -1 and (lf_idx == -1 or crlf_idx < lf_idx):
        sep_idx, sep_len = crlf_idx, 4
    elif lf_idx != -1:
        sep_idx, sep_len = lf_idx, 2
    else:
        raise FramingError("missing_header_terminator")

    head_bytes = raw_bytes[:sep_idx]
    rest_bytes = raw_bytes[sep_idx + sep_len :]
    lines = head_bytes.decode("utf-8", errors="replace").splitlines()
    if not lines:
        raise FramingError("empty_request_line")
    parts = lines[0].strip().split()
    if len(parts) != 3 or not parts[2].startswith("HTTP/"):
        raise FramingError("malformed_request_line")

    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" not in line:
            raise FramingError("malformed_header_line")
        name, val = line.split(":", 1)
        if not HEADER_NAME_RE.fullmatch(name):
            raise FramingError("invalid_header_name")
        headers.append((name, val))
    return parts[0].upper(), parts[1], parts[2], headers, rest_bytes


def validate_framing_headers(headers: list[tuple[str, str]]) -> tuple[str, int | None]:
    """Valida reglas RFC 9112: prohíbe CL+TE simultáneos y CL duplicados inconsistentes."""
    cl_values: list[int] = []
    te_values: list[str] = []

    for raw_name, raw_val in headers:
        name = raw_name.lower()
        val = raw_val.strip()
        if name == "content-length":
            if not val.isascii() or not val.isdigit():
                raise FramingError("invalid_content_length")
            cl_values.append(int(val))
        elif name == "transfer-encoding":
            te_values.append(val.lower())

    if cl_values and te_values:
        raise FramingError("ambiguous_framing_cl_and_te")
    if len(set(cl_values)) > 1:
        raise FramingError("conflicting_duplicate_content_length")
    if te_values and te_values != ["chunked"]:
        raise FramingError("unsupported_or_obfuscated_transfer_encoding")

    if te_values:
        return "chunked", None
    if cl_values:
        return "content-length", cl_values[0]
    return "none", None


def consume_chunked_body(buf: bytes) -> tuple[bytes, bytes]:
    pos = 0
    decoded = bytearray()
    total = len(buf)
    while True:
        nl_idx = buf.find(b"\n", pos)
        if nl_idx == -1:
            raise FramingError("incomplete_chunk_header")
        line = buf[pos:nl_idx]
        if line.endswith(b"\r"):
            line = line[:-1]
        size_token = line.split(b";", 1)[0].strip()
        if not size_token:
            raise FramingError("empty_chunk_size")
        try:
            chunk_size = int(size_token, 16)
        except ValueError as exc:
            raise FramingError("invalid_chunk_size") from exc
        if chunk_size < 0:
            raise FramingError("negative_chunk_size")
        pos = nl_idx + 1
        if chunk_size == 0:
            if buf[pos : pos + 2] == b"\r\n":
                pos += 2
            elif buf[pos : pos + 1] == b"\n":
                pos += 1
            else:
                raise FramingError("missing_chunk_terminator")
            return bytes(decoded), buf[pos:]
        if pos + chunk_size > total:
            raise FramingError("truncated_chunk_data")
        decoded.extend(buf[pos : pos + chunk_size])
        pos += chunk_size
        if buf[pos : pos + 2] == b"\r\n":
            pos += 2
        elif buf[pos : pos + 1] == b"\n":
            pos += 1
        else:
            raise FramingError("missing_chunk_data_crlf")


def forward_strict_http(raw_bytes: bytes) -> dict:
    """Normaliza un único mensaje HTTP con frontera idéntica en borde y backend."""
    method, target, _, headers, rest_bytes = split_http_head(raw_bytes)
    framing_mode, cl = validate_framing_headers(headers)

    if framing_mode == "content-length":
        assert cl is not None
        if len(rest_bytes) != cl:
            raise FramingError("body_length_mismatch")
        body_bytes = rest_bytes
    elif framing_mode == "chunked":
        body_bytes, trailing = consume_chunked_body(rest_bytes)
        if trailing:
            raise FramingError("trailing_data_after_chunked_body")
    else:
        if rest_bytes:
            raise FramingError("unexpected_body_without_framing_header")
        body_bytes = b""

    norm_path = normalize_target_path(target)
    if norm_path.startswith("/internal"):
        raise PermissionError("edge_acl_denied")

    if norm_path == "/api/v1/public/ping":
        status, resp_body = 200, {
            "pong": True,
            "service": "pukara-backend",
            "body_length": len(body_bytes),
        }
    elif norm_path == "/api/v1/public/status":
        status, resp_body = 200, {"status": "healthy"}
    else:
        status, resp_body = 404, {"error": "backend_not_found"}

    return {
        "edge_framing": framing_mode,
        "requests_processed": 1,
        "backend_responses": [
            {
                "method": method,
                "target": target,
                "backend_framing": framing_mode,
                "status": status,
                "response": resp_body,
            }
        ],
    }


class PatchedEdgeProxyHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "pukara-edgeproxy", "framing_policy": "rfc9112-strict"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "pukara-edgeproxy",
                    "endpoints": ["/health", "/api/v1/proxy/forward"],
                    "public_backend_routes": ["/api/v1/public/ping", "/api/v1/public/status"],
                    "edge_blocked_prefixes": ["/internal/"],
                },
            )
            return
        if normalize_target_path(self.path).startswith("/internal"):
            self._json(403, {"error": "edge_acl_denied", "detail": "direct access to /internal/* is blocked at the edge"})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/proxy/forward":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        raw_request = body.get("raw_request")
        if not isinstance(raw_request, str) or not raw_request:
            self._json(400, {"error": "missing_raw_request"})
            return

        try:
            result = forward_strict_http(raw_request.encode("utf-8"))
        except PermissionError as exc:
            self._json(403, {"error": str(exc)})
            return
        except FramingError as exc:
            self._json(400, {"error": str(exc)})
            return

        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedEdgeProxyHandler).serve_forever()


if __name__ == "__main__":
    main()
