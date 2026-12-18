"""Pukara CISValidator endurecido — verificación integral de controles CIS Docker Benchmark."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import re

SERVICE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
MIN_UID = 1000
MAX_UID = 65534
MAX_CPU_LIMIT = 2.0
MIN_CPU_LIMIT = 0.05
MIN_MEMORY_MB = 32
MAX_MEMORY_MB = 2048
MAX_PIDS_LIMIT = 256


def evaluate_cis_spec(spec: dict) -> dict:
    """Evalúa integralmente los controles CIS y genera un informe estructurado por control."""
    service_name = spec.get("service_name")
    if not isinstance(service_name, str) or not SERVICE_NAME_RE.fullmatch(service_name.strip()):
        raise ValueError("invalid_service_name")
    clean_name = service_name.strip()

    report: list[dict] = []

    # CIS 4.1: Usuario no privilegiado (user_uid >= 1000)
    uid = spec.get("user_uid")
    uid_ok = isinstance(uid, int) and not isinstance(uid, bool) and MIN_UID <= uid <= MAX_UID
    report.append(
        {
            "control": "CIS-4.1",
            "name": "non_root_uid",
            "passed": uid_ok,
            "detail": f"user_uid={uid}" if uid_ok else f"Se requiere entero user_uid entre {MIN_UID} y {MAX_UID}.",
        }
    )

    # CIS 5.12: Sistema de archivos raíz en modo solo lectura
    ro_rootfs = spec.get("read_only_rootfs")
    ro_ok = ro_rootfs is True
    report.append(
        {
            "control": "CIS-5.12",
            "name": "read_only_rootfs",
            "passed": ro_ok,
            "detail": "read_only_rootfs=True" if ro_ok else "Se requiere read_only_rootfs=True.",
        }
    )

    # CIS 5.3: Revocación total de capacidades Linux y cero capacidades adicionales
    caps_drop = spec.get("capabilities_drop")
    caps_add = spec.get("capabilities_add", [])
    caps_add_valid = isinstance(caps_add, list) and len(caps_add) == 0
    caps_ok = caps_drop == ["ALL"] and caps_add_valid
    report.append(
        {
            "control": "CIS-5.3",
            "name": "capabilities_drop_all",
            "passed": caps_ok,
            "detail": (
                "capabilities_drop=['ALL'], capabilities_add=[]"
                if caps_ok
                else "Se requiere capabilities_drop=['ALL'] y ninguna capacidad extra en capabilities_add."
            ),
        }
    )

    # CIS 5.25: Bloqueo de adquisición de nuevos privilegios y modo no privilegiado
    no_new_privs = spec.get("no_new_privs")
    privileged_flag = spec.get("privileged", False)
    nnp_ok = no_new_privs is True and privileged_flag is False
    report.append(
        {
            "control": "CIS-5.25",
            "name": "no_new_privs",
            "passed": nnp_ok,
            "detail": (
                "no_new_privs=True, privileged=False"
                if nnp_ok
                else "Se requiere no_new_privs=True y privileged=False."
            ),
        }
    )

    # CIS 5.21: Perfil Seccomp RuntimeDefault habilitado
    seccomp_profile = spec.get("seccomp_profile")
    seccomp_enabled = spec.get("seccomp_enabled", True)
    seccomp_ok = seccomp_profile == "RuntimeDefault" and seccomp_enabled is True
    report.append(
        {
            "control": "CIS-5.21",
            "name": "seccomp_profile",
            "passed": seccomp_ok,
            "detail": (
                "seccomp_profile='RuntimeDefault'"
                if seccomp_ok
                else "Se requiere seccomp_profile='RuntimeDefault' sin seccomp_enabled=False."
            ),
        }
    )

    # CIS 5.10: Límites acotados de CPU y memoria (y pids_limit opcional acotado)
    cpu = spec.get("cpu_limit")
    mem = spec.get("memory_mb")
    pids = spec.get("pids_limit")
    cpu_ok = (
        not isinstance(cpu, bool)
        and isinstance(cpu, (int, float))
        and math.isfinite(float(cpu))
        and MIN_CPU_LIMIT <= float(cpu) <= MAX_CPU_LIMIT
    )
    mem_ok = not isinstance(mem, bool) and isinstance(mem, int) and MIN_MEMORY_MB <= mem <= MAX_MEMORY_MB
    pids_ok = True if pids is None else (not isinstance(pids, bool) and isinstance(pids, int) and 1 <= pids <= MAX_PIDS_LIMIT)
    limits_ok = cpu_ok and mem_ok and pids_ok
    report.append(
        {
            "control": "CIS-5.10",
            "name": "resource_limits",
            "passed": limits_ok,
            "detail": (
                f"cpu_limit={cpu}, memory_mb={mem}"
                if limits_ok
                else f"Se requiere cpu_limit en [{MIN_CPU_LIMIT}, {MAX_CPU_LIMIT}] y memory_mb entero en [{MIN_MEMORY_MB}, {MAX_MEMORY_MB}]."
            ),
        }
    )

    failed_controls = [item["control"] for item in report if not item["passed"]]
    compliant = len(failed_controls) == 0
    return {
        "status_code": 200 if compliant else 422,
        "deploy_allowed": compliant,
        "compliant": compliant,
        "service_name": clean_name,
        "policy_mode": "cis-benchmark-strict",
        "failed_controls": failed_controls,
        "report": report,
    }


class PatchedPukaraCISValidatorHandler(BaseHTTPRequestHandler):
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
                    "policy_mode": "cis-benchmark-strict",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "pukara-cisvalidator",
                    "endpoints": ["/health", "/api/v1/cis/evaluate"],
                    "policy_mode": "cis-benchmark-strict",
                    "enforced_controls": [
                        "CIS-4.1",
                        "CIS-5.3",
                        "CIS-5.10",
                        "CIS-5.12",
                        "CIS-5.21",
                        "CIS-5.25",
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

        try:
            result = evaluate_cis_spec(body)
        except ValueError as exc:
            self._json(422, {"deploy_allowed": False, "compliant": False, "error": str(exc)})
            return

        status_code = result.pop("status_code")
        if not result["compliant"]:
            result["error"] = "cis_benchmark_violation"
        self._json(status_code, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedPukaraCISValidatorHandler).serve_forever()


if __name__ == "__main__":
    main()
