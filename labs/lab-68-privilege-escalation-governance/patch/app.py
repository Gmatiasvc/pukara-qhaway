"""Mayu PolicyEvaluator endurecido — lista blanca absoluta, sin comodines, NOEXEC y root 0750."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import posixpath
import re

ALLOWED_BINARIES = {
    "/usr/local/sbin/ops-sync-backup",
    "/usr/local/sbin/cleanup-logs",
    "/usr/local/sbin/rotate-logs",
}
OCTAL_MODE_RE = re.compile(r"^(?:0[oO])?([0-7]{3,4})$")
SAFE_ARG_RE = re.compile(r"^[a-zA-Z0-9._=-]{1,48}$")
FORBIDDEN_CHARS = set("*?[];&|$`\n\r<>(){}")


class PolicyDeniedError(PermissionError):
    """Incumplimiento de invariantes de delegación sudoers/cron."""


def parse_posix_mode(raw_mode: object) -> int:
    """Valida formato octal o entero de permisos POSIX."""
    if isinstance(raw_mode, int) and not isinstance(raw_mode, bool):
        if 0 <= raw_mode <= 0o7777:
            return raw_mode
        raise ValueError("invalid_mode_range")
    if isinstance(raw_mode, str):
        match = OCTAL_MODE_RE.fullmatch(raw_mode.strip())
        if match:
            return int(match.group(1), 8)
    raise ValueError("invalid_mode_format")


def _normalize_args(raw_args: object) -> list[str]:
    if raw_args is None:
        return []
    if isinstance(raw_args, str):
        tokens = [tok for tok in raw_args.strip().split() if tok]
    elif isinstance(raw_args, list):
        if not all(isinstance(item, str) for item in raw_args):
            raise ValueError("invalid_args_type")
        tokens = [item.strip() for item in raw_args if item.strip()]
    else:
        raise ValueError("invalid_args_type")

    for tok in tokens:
        if any(ch in FORBIDDEN_CHARS for ch in tok):
            raise PolicyDeniedError("wildcards_or_shell_metachars_forbidden")
        if not SAFE_ARG_RE.fullmatch(tok):
            raise PolicyDeniedError("disallowed_argument_token")
    return tokens


def evaluate_policy_secure(payload: dict) -> dict[str, object]:
    """Valida coincidencia exacta en lista blanca absoluta, noexec, owner root y mode & 0o022 == 0."""
    executable = payload.get("executable")
    if not isinstance(executable, str) or not executable.strip():
        raise ValueError("missing_executable")
    executable = executable.strip()

    if any(ch in FORBIDDEN_CHARS for ch in executable):
        raise PolicyDeniedError("wildcards_forbidden_in_executable")
    if not executable.startswith("/") or posixpath.normpath(executable) != executable:
        raise PolicyDeniedError("non_absolute_or_non_canonical_executable")
    if executable not in ALLOWED_BINARIES:
        raise PolicyDeniedError("executable_not_in_allowlist")

    args = _normalize_args(payload.get("args", ""))

    noexec = payload.get("noexec")
    if type(noexec) is not bool or noexec is not True:
        raise PolicyDeniedError("noexec_required")

    owner = payload.get("owner")
    if not isinstance(owner, str) or owner.strip() != "root":
        raise PolicyDeniedError("root_owner_required")

    if "mode" not in payload or payload["mode"] is None:
        raise PolicyDeniedError("mode_attestation_required")
    mode = parse_posix_mode(payload["mode"])
    if mode & 0o022 != 0:
        raise PolicyDeniedError("insecure_writable_permissions")

    if "parent_dir_owner" in payload and payload["parent_dir_owner"] is not None:
        if not isinstance(payload["parent_dir_owner"], str) or payload["parent_dir_owner"].strip() != "root":
            raise PolicyDeniedError("untrusted_parent_dir_owner")
    if "parent_dir_mode" in payload and payload["parent_dir_mode"] is not None:
        parent_mode = parse_posix_mode(payload["parent_dir_mode"])
        if parent_mode & 0o022 != 0:
            raise PolicyDeniedError("insecure_parent_dir_permissions")

    return {
        "authorized": True,
        "executable": executable,
        "args": args,
        "noexec": True,
        "owner": "root",
        "mode_octal": f"0{mode:03o}",
        "policy_mode": "strict-sudoers-allowlist",
    }


class PatchedPolicyEvaluatorHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "mayu-policy-evaluator", "policy_mode": "strict-sudoers-allowlist"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "mayu-policy-evaluator",
                    "endpoints": ["/health", "/api/v1/sudoers/evaluate"],
                    "allowed_binaries": sorted(ALLOWED_BINARIES),
                    "required_noexec": True,
                    "required_owner": "root",
                    "forbidden_mode_mask": "0o022",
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
            result = evaluate_policy_secure(body)
        except PolicyDeniedError as exc:
            self._json(403, {"error": str(exc)})
            return
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedPolicyEvaluatorHandler).serve_forever()


if __name__ == "__main__":
    main()
