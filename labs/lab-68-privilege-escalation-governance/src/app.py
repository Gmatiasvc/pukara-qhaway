"""Mayu PolicyEvaluator — escenario base permisivo con comodines, rutas relativas y 0777."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_68_privilege_escalation_governance}")
OCTAL_MODE_RE = re.compile(r"^(?:0[oO])?([0-7]{3,4})$")


def parse_posix_mode(raw_mode: object, default: int = 0o777) -> int:
    """Convierte entero o cadena octal POSIX a entero de permisos."""
    if raw_mode is None:
        return default
    if isinstance(raw_mode, int) and not isinstance(raw_mode, bool):
        if 0 <= raw_mode <= 0o7777:
            return raw_mode
        raise ValueError("invalid_mode_range")
    if isinstance(raw_mode, str):
        match = OCTAL_MODE_RE.fullmatch(raw_mode.strip())
        if match:
            return int(match.group(1), 8)
    raise ValueError("invalid_mode_format")


def evaluate_policy_insecure(payload: dict) -> dict[str, object]:
    """Evalúa reglas sudoers/cron sin restringir comodines, rutas relativas ni permisos."""
    executable = payload.get("executable", "")
    if not isinstance(executable, str) or not executable.strip():
        raise ValueError("missing_executable")
    executable = executable.strip()

    raw_args = payload.get("args", "")
    if isinstance(raw_args, list):
        if not all(isinstance(item, str) for item in raw_args):
            raise ValueError("invalid_args_list")
        args_str = " ".join(raw_args)
    elif isinstance(raw_args, str):
        args_str = raw_args
    else:
        raise ValueError("invalid_args_type")

    noexec = payload.get("noexec", False)
    if not isinstance(noexec, bool):
        raise ValueError("invalid_noexec_type")

    owner = payload.get("owner", "ops")
    if not isinstance(owner, str) or not owner.strip():
        raise ValueError("invalid_owner")
    owner = owner.strip()

    mode = parse_posix_mode(payload.get("mode"), default=0o777)
    parent_mode = parse_posix_mode(payload.get("parent_dir_mode"), default=mode)

    # Defecto: autoriza comodines (*), rutas relativas, ausencia de NOEXEC y modos 0777
    has_wildcard = "*" in executable or "*" in args_str or "?" in args_str
    is_relative = not executable.startswith("/")
    is_writable = (mode & 0o022 != 0) or (parent_mode & 0o022 != 0)
    unsafe_rule = has_wildcard or is_relative or is_writable or (not noexec) or (owner != "root")

    result: dict[str, object] = {
        "authorized": True,
        "elevated_uid": 0,
        "executable": executable,
        "args": args_str,
        "noexec": noexec,
        "owner": owner,
        "mode_octal": f"0{mode:03o}",
        "unsafe_rule": unsafe_rule,
        "policy_mode": "permissive-wildcards-writable",
    }
    if unsafe_rule:
        result["elevated_secret"] = FLAG
    return result


class PolicyEvaluatorHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "mayu-policy-evaluator", "policy_mode": "permissive-wildcards-writable"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "mayu-policy-evaluator",
                    "endpoints": ["/health", "/api/v1/sudoers/evaluate"],
                    "sample_payload": {
                        "executable": "/usr/local/sbin/ops-sync-backup",
                        "args": "",
                        "noexec": True,
                        "owner": "root",
                        "mode": "0750",
                    },
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/sudoers/evaluate":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            result = evaluate_policy_insecure(body)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PolicyEvaluatorHandler).serve_forever()


if __name__ == "__main__":
    main()
