"""Puka NetCheck — escenario vulnerable por despacho de cadena libre segmentada."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import shlex

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_34_isolated_subprocess_args}")
SEGMENT_SPLIT_RE = re.compile(r"[;&|]+")
PUBLIC_TOOLS = ("ping-check", "dns-check")


def _sim_ping(args: list[str]) -> tuple[str, str]:
    if not args:
        return "error", "ping-check: missing host argument"
    host = args[0]
    return (
        "ok",
        f"PING {host} (10.24.0.15): 4 packets transmitted, 4 received, 0% packet loss, rtt avg=1.42 ms",
    )


def _sim_dns(args: list[str]) -> tuple[str, str]:
    if not args:
        return "error", "dns-check: missing host argument"
    host = args[0]
    return "ok", f"DNS A {host} -> 10.24.0.15 (TTL 300)"


def _sim_env_dump(_args: list[str]) -> tuple[str, str]:
    return (
        "ok",
        f"PUKARA_SERVICE=puka-netcheck\nPUKARA_ENV=lab-34\nPUKARA_FLAG={FLAG}",
    )


COMMAND_DISPATCH = {
    "ping-check": _sim_ping,
    "dns-check": _sim_dns,
    "env-dump": _sim_env_dump,
}


def dispatch_command_string(command: str) -> list[dict[str, object]]:
    """Divide command por separadores ;/&/| y ejecuta cada segmento en memoria."""
    segments = [seg.strip() for seg in SEGMENT_SPLIT_RE.split(command) if seg.strip()]
    if not segments:
        raise ValueError("empty_command")

    results: list[dict[str, object]] = []
    for segment in segments:
        try:
            tokens = shlex.split(segment)
        except ValueError:
            tokens = segment.split()
        if not tokens:
            continue
        tool, args = tokens[0], tokens[1:]
        handler = COMMAND_DISPATCH.get(tool)
        if handler is None:
            results.append(
                {
                    "tool": tool,
                    "args": args,
                    "status": "error",
                    "output": f"sh: {tool}: command not found",
                }
            )
            continue
        status, output = handler(args)
        results.append(
            {
                "tool": tool,
                "args": args,
                "status": status,
                "output": output,
            }
        )

    if not results:
        raise ValueError("empty_command")
    return results


class PukaNetCheckHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "puka-netcheck", "exec_mode": "unconfined-shell-string"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "puka-netcheck",
                    "endpoints": ["/health", "/api/v1/diag/run"],
                    "tools": list(PUBLIC_TOOLS),
                    "sample_payload": {"command": "ping-check api.pukara.local"},
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/diag/run":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        command = body.get("command")
        if not isinstance(command, str) or not command.strip():
            self._json(400, {"error": "missing_command"})
            return

        try:
            segments = dispatch_command_string(command)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return

        self._json(
            200,
            {
                "mode": "shell-string-dispatch",
                "command": command,
                "segments": segments,
                "output": "\n".join(str(seg["output"]) for seg in segments),
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PukaNetCheckHandler).serve_forever()


if __name__ == "__main__":
    main()
