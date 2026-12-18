"""Pukara SyscallTap endurecido — correlación eBPF por perfil de carga y redacción en alertas."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import posixpath
import re
import threading

WORKLOAD_POLICIES = {
    "web-api": {
        "read": ("/var/www/app/",),
        "connect": ("10.0.2.0/24",),
    }
}
SECRET_PATTERN = re.compile(r"(token|secret|password|key)=[^&\s]+", re.IGNORECASE)


def redact_target(target: str) -> str:
    return SECRET_PATTERN.sub(lambda m: f"{m.group(1)}=[REDACTED]", target)


def evaluate_syscall(profile: str, syscall: str, target: str) -> tuple[bool, str]:
    policy = WORKLOAD_POLICIES.get(profile)
    if policy is None:
        return False, "unknown_workload_profile"
    if syscall not in policy:
        return False, "disallowed_syscall_for_profile"

    allowed_rules = policy[syscall]
    if syscall == "connect":
        try:
            ip = ipaddress.ip_address(target)
        except ValueError:
            return False, "invalid_connect_target_ip"
        for cidr in allowed_rules:
            if ip in ipaddress.ip_network(cidr):
                return True, "allowed"
        return False, "egress_outside_profile_cidr"

    norm = posixpath.normpath(target)
    if not norm.startswith("/") or "\x00" in target:
        return False, "invalid_path"
    if any(norm.startswith(prefix.rstrip("/")) and (norm == prefix.rstrip("/") or norm.startswith(prefix)) for prefix in allowed_rules):
        return True, "allowed"
    return False, "path_outside_profile_allowlist"


class EbpfPolicyMonitor:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.alerts: list[dict] = []

    def process(self, profile: str, syscall: str, target: str) -> tuple[bool, dict]:
        allowed, reason = evaluate_syscall(profile, syscall, target)
        redacted = redact_target(target)
        record = {
            "workload_profile": profile,
            "syscall": syscall,
            "target": redacted,
            "decision": "allow" if allowed else "deny",
            "reason": reason,
        }
        if not allowed:
            with self._lock:
                self.alerts.append(record)
        return allowed, record


class PatchedSyscallTapHandler(BaseHTTPRequestHandler):
    monitor = EbpfPolicyMonitor()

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
            self._json(200, {"status": "ok", "service": "pukara-syscalltap", "mode": "ebpf-enforced"})
            return
        if self.path == "/api/v1/ebpf/alerts":
            with self.monitor._lock:
                snapshot = list(self.monitor.alerts)
            self._json(200, {"alerts": snapshot})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/ebpf/event":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        profile = body.get("workload_profile")
        syscall = body.get("syscall")
        target = body.get("target")
        if not all(isinstance(x, str) and x for x in (profile, syscall, target)):
            self._json(400, {"error": "invalid_event_schema"})
            return
        allowed, decision = self.monitor.process(profile, syscall, target)
        self._json(200 if allowed else 403, decision)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), PatchedSyscallTapHandler).serve_forever()


if __name__ == "__main__":
    main()
