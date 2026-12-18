"""Pukara EdgeProxy — escenario vulnerable por desincronización CL.TE entre borde y backend."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import posixpath
from urllib.parse import urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_40_http_framing_consistency}")


def normalize_target_path(target: str) -> str:
    raw_path = urlsplit(target).path or "/"
    norm = posixpath.normpath(raw_path)
    return norm if norm.startswith("/") else f"/{norm}"


def split_http_head(raw_bytes: bytes) -> tuple[str, str, str, list[tuple[str, str]], bytes, bytes]:
    crlf_idx = raw_bytes.find(b"\r\n\r\n")
    lf_idx = raw_bytes.find(b"\n\n")
    if crlf_idx != -1 and (lf_idx == -1 or crlf_idx < lf_idx):
        sep_idx, sep_len = crlf_idx, 4
    elif lf_idx != -1:
        sep_idx, sep_len = lf_idx, 2
    else:
        raise ValueError("missing_header_terminator")

    head_bytes = raw_bytes[:sep_idx]
    rest_bytes = raw_bytes[sep_idx + sep_len :]
    lines = head_bytes.decode("utf-8", errors="replace").splitlines()
    if not lines:
        raise ValueError("empty_request_line")
    parts = lines[0].strip().split()
    if len(parts) != 3 or not parts[2].startswith("HTTP/"):
        raise ValueError("malformed_request_line")

    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" not in line:
            raise ValueError("malformed_header_line")
        name, val = line.split(":", 1)
        headers.append((name, val))
    head_with_sep = raw_bytes[: sep_idx + sep_len]
    return parts[0].upper(), parts[1], parts[2], headers, head_with_sep, rest_bytes


def consume_chunked_body(buf: bytes) -> tuple[bytes, bytes]:
    """Decodifica un cuerpo chunked HTTP/1.1 retornando (cuerpo, bytes_restantes)."""
    pos = 0
    decoded = bytearray()
    total = len(buf)
    while True:
        nl_idx = buf.find(b"\n", pos)
        if nl_idx == -1:
            raise ValueError("incomplete_chunk_header")
        line = buf[pos:nl_idx]
        if line.endswith(b"\r"):
            line = line[:-1]
        size_token = line.split(b";", 1)[0].strip()
        if not size_token:
            raise ValueError("empty_chunk_size")
        chunk_size = int(size_token, 16)
        if chunk_size < 0:
            raise ValueError("negative_chunk_size")
        pos = nl_idx + 1
        if chunk_size == 0:
            if buf[pos : pos + 2] == b"\r\n":
                pos += 2
            elif buf[pos : pos + 1] == b"\n":
                pos += 1
            else:
                raise ValueError("missing_chunk_terminator")
            return bytes(decoded), buf[pos:]
        if pos + chunk_size > total:
            raise ValueError("truncated_chunk_data")
        decoded.extend(buf[pos : pos + chunk_size])
        pos += chunk_size
        if buf[pos : pos + 2] == b"\r\n":
            pos += 2
        elif buf[pos : pos + 1] == b"\n":
            pos += 1
        else:
            raise ValueError("missing_chunk_data_crlf")


def edge_forward_bytes(raw_bytes: bytes) -> tuple[str, bytes]:
    """Parser de borde vulnerable: prioriza Content-Length y tolera encabezados CL+TE."""
    _, target, _, headers, head_with_sep, rest_bytes = split_http_head(raw_bytes)
    if normalize_target_path(target).startswith("/internal"):
        raise PermissionError("edge_acl_denied")

    cl_vals = [v.strip() for k, v in headers if k.strip().lower() == "content-length"]
    te_vals = [v.strip().lower() for k, v in headers if k.strip().lower() == "transfer-encoding"]

    # Defecto: calcula fronteras por Content-Length aunque coexista Transfer-Encoding
    if cl_vals:
        cl = int(cl_vals[0])
        if cl < 0 or cl > len(rest_bytes):
            raise ValueError("incomplete_body_for_content_length")
        return "content-length", head_with_sep + rest_bytes[:cl]

    if any("chunked" in v for v in te_vals):
        _, trailing = consume_chunked_body(rest_bytes)
        consumed = len(rest_bytes) - len(trailing)
        return "chunked", head_with_sep + rest_bytes[:consumed]

    return "none", head_with_sep


def backend_process_stream(stream: bytes) -> list[dict]:
    """Parser de backend vulnerable: prioriza Transfer-Encoding: chunked sobre Content-Length."""
    responses: list[dict] = []
    remaining = stream
    for _ in range(5):
        if not remaining.strip():
            break
        method, target, _, headers, _, rest_bytes = split_http_head(remaining)
        cl_vals = [v.strip() for k, v in headers if k.strip().lower() == "content-length"]
        te_vals = [v.strip().lower() for k, v in headers if k.strip().lower() == "transfer-encoding"]

        if any("chunked" in v for v in te_vals):
            body_bytes, remaining = consume_chunked_body(rest_bytes)
            backend_framing = "chunked"
        elif cl_vals:
            cl = int(cl_vals[0])
            if cl < 0 or cl > len(rest_bytes):
                raise ValueError("incomplete_backend_body")
            body_bytes, remaining = rest_bytes[:cl], rest_bytes[cl:]
            backend_framing = "content-length"
        else:
            body_bytes, remaining = b"", rest_bytes
            backend_framing = "none"

        norm_path = normalize_target_path(target)
        if norm_path == "/api/v1/public/ping":
            status, resp_body = 200, {
                "pong": True,
                "service": "pukara-backend",
                "body_length": len(body_bytes),
            }
        elif norm_path == "/api/v1/public/status":
            status, resp_body = 200, {"status": "healthy"}
        elif norm_path == "/internal/audit":
            status, resp_body = 200, {"audit_panel": "restricted-internal", "flag": FLAG}
        else:
            status, resp_body = 404, {"error": "backend_not_found"}

        responses.append(
            {
                "method": method,
                "target": target,
                "backend_framing": backend_framing,
                "status": status,
                "response": resp_body,
            }
        )
    return responses


class EdgeProxyHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "pukara-edgeproxy", "framing_policy": "permissive-cl-vs-te"})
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
            edge_mode, forwarded = edge_forward_bytes(raw_request.encode("utf-8"))
            responses = backend_process_stream(forwarded)
        except PermissionError as exc:
            self._json(403, {"error": str(exc)})
            return
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return

        self._json(
            200,
            {
                "edge_framing": edge_mode,
                "requests_processed": len(responses),
                "backend_responses": responses,
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), EdgeProxyHandler).serve_forever()


if __name__ == "__main__":
    main()
