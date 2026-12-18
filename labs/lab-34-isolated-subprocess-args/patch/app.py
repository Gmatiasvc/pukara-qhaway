"""Puka NetCheck endurecido — contrato argv estructurado y lista blanca estricta."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re

ALLOWED_TOOLS = {"ping-check", "dns-check"}
HOST_RE = re.compile(r"^[a-zA-Z0-9.-]{1,64}$")


def _sim_ping(host: str) -> str:
    return f"PING {host} (10.24.0.15): 4 packets transmitted, 4 received, 0% packet loss, rtt avg=1.42 ms"


def _sim_dns(host: str) -> str:
    return f"DNS A {host} -> 10.24.0.15 (TTL 300)"


TOOL_DISPATCH = {
    "ping-check": _sim_ping,
    "dns-check": _sim_dns,
}


def execute_structured_diag(payload: object) -> dict[str, object]:
    """Valida argv: [tool, host] de 2 cadenas y despacha sin shell ni separadores."""
    if not isinstance(payload, dict):
        raise ValueError("payload_must_be_dict")
    if "command" in payload:
        raise ValueError("shell_command_string_forbidden")

    extra = set(payload.keys()) - {"argv"}
    if extra:
        raise ValueError(f"unexpected_fields:{','.join(sorted(extra))}")
    if "argv" not in payload:
        raise ValueError("missing_argv")

    argv = payload["argv"]
    if not isinstance(argv, list) or len(argv) != 2:
        raise ValueError("argv_must_be_two_element_list")

    tool, host = argv[0], argv[1]
    if type(tool) is not str or type(host) is not str:
        raise ValueError("argv_elements_must_be_strings")
    if tool not in ALLOWED_TOOLS:
        raise ValueError("disallowed_tool")
    if not HOST_RE.fullmatch(host):
        raise ValueError("invalid_host_format")

    output = TOOL_DISPATCH[tool](host)
    return {
        "mode": "structured-argv",
        "argv": [tool, host],
        "tool": tool,
        "host": host,
        "status": "ok",
        "output": output,
    }


class PatchedPukaNetCheckHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_raw_json(self) -> tuple[bool, object]:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            return True, json.loads(raw)
        except (ValueError, json.JSONDecodeError):
            return False, None

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "puka-netcheck", "exec_mode": "isolated-structured-argv"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "puka-netcheck",
                    "endpoints": ["/health", "/api/v1/diag/run"],
                    "allowed_tools": sorted(ALLOWED_TOOLS),
                    "expected_payload": {"argv": ["ping-check|dns-check", "host"]},
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/diag/run":
            self._json(404, {"error": "not_found"})
            return
        ok, data = self._read_raw_json()
        if not ok:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            result = execute_structured_diag(data)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedPukaNetCheckHandler).serve_forever()


if __name__ == "__main__":
    main()
