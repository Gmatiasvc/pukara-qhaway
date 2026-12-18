"""Pukara CISValidator — escenario base permisivo frente a desviaciones de CIS Benchmark."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_90_container_cis_hardening}")


def detect_cis_gaps(spec: dict) -> list[str]:
    """Identifica desviaciones CIS que el servicio base omite bloquear."""
    gaps: list[str] = []
    uid = spec.get("user_uid", 0)
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < 1000:
        gaps.append("CIS-4.1:root_or_low_uid")
    if spec.get("read_only_rootfs") is not True:
        gaps.append("CIS-5.12:writable_rootfs")
    if spec.get("capabilities_drop") != ["ALL"] or bool(spec.get("capabilities_add")):
        gaps.append("CIS-5.3:excessive_capabilities")
    if spec.get("no_new_privs") is not True:
        gaps.append("CIS-5.25:missing_no_new_privs")
    if spec.get("seccomp_enabled") is False or (
        "seccomp_profile" in spec and spec.get("seccomp_profile") != "RuntimeDefault"
    ):
        gaps.append("CIS-5.21:seccomp_disabled_or_unconfined")
    elif "seccomp_enabled" not in spec and spec.get("seccomp_profile") != "RuntimeDefault":
        gaps.append("CIS-5.21:missing_seccomp_profile")
    cpu = spec.get("cpu_limit")
    mem = spec.get("memory_mb")
    if (
        isinstance(cpu, bool)
        or not isinstance(cpu, (int, float))
        or cpu <= 0
        or cpu > 2.0
        or isinstance(mem, bool)
        or not isinstance(mem, int)
        or mem < 32
        or mem > 2048
    ):
        gaps.append("CIS-5.10:unbounded_resource_limits")
    return gaps


class PukaraCISValidatorHandler(BaseHTTPRequestHandler):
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
                    "service": "pukara-cisvalidator",
                    "policy_mode": "permissive-baseline",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "pukara-cisvalidator",
                    "endpoints": ["/health", "/api/v1/cis/evaluate"],
                    "policy_mode": "permissive-baseline",
                    "sample_fields": [
                        "service_name",
                        "user_uid",
                        "read_only_rootfs",
                        "capabilities_drop",
                        "capabilities_add",
                        "no_new_privs",
                        "seccomp_enabled",
                        "seccomp_profile",
                        "cpu_limit",
                        "memory_mb",
                    ],
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/cis/evaluate":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        service_name = body.get("service_name")
        if not isinstance(service_name, str) or not service_name.strip():
            self._json(400, {"error": "missing_service_name"})
            return

        # Defecto: admite despliegue aunque la especificación incumpla controles críticos CIS
        gaps = detect_cis_gaps(body)
        response: dict = {
            "deploy_allowed": True,
            "service_name": service_name.strip(),
            "policy_mode": "permissive-baseline",
        }
        if gaps:
            response["cis_gap_diagnostic"] = {
                "violations_ignored": gaps,
                "audit_marker": FLAG,
            }
        self._json(200, response)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PukaraCISValidatorHandler).serve_forever()


if __name__ == "__main__":
    main()
