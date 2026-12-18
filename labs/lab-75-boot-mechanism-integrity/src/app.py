"""Suyay BootGuard — escenario base sin verificación SHA-256 ni manifiesto firmado."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_75_boot_mechanism_integrity}")
REQUIRED_UNIT_KEYS = frozenset({"unit_name", "exec_start", "user", "wanted_by", "restart"})

BASELINE_UNITS: dict[str, dict[str, str]] = {
    "suyay-telemetry.service": {
        "unit_name": "suyay-telemetry.service",
        "exec_start": "/usr/local/bin/suyay-telemetry --mode=standard",
        "user": "suyay-svc",
        "wanted_by": "multi-user.target",
        "restart": "on-failure",
    },
    "suyay-auditd.service": {
        "unit_name": "suyay-auditd.service",
        "exec_start": "/usr/local/bin/suyay-auditd --foreground",
        "user": "suyay-audit",
        "wanted_by": "multi-user.target",
        "restart": "always",
    },
}

UNIT_LOCK = threading.Lock()
LOADED_UNITS: list[str] = sorted(BASELINE_UNITS.keys())


class SuyayBootGuardHandler(BaseHTTPRequestHandler):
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
                    "service": "suyay-bootguard",
                    "boot_mode": "unsigned-unit-loader",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "suyay-bootguard",
                    "endpoints": ["/health", "/api/v1/boot/units", "/api/v1/boot/verify"],
                    "baseline_units": sorted(BASELINE_UNITS.keys()),
                },
            )
            return
        if self.path == "/api/v1/boot/units":
            with UNIT_LOCK:
                loaded = list(LOADED_UNITS)
            self._json(
                200,
                {
                    "service": "suyay-bootguard",
                    "units": BASELINE_UNITS,
                    "loaded_units": loaded,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/boot/verify":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        unit = body.get("unit")
        if not isinstance(unit, dict) or set(unit.keys()) != REQUIRED_UNIT_KEYS:
            self._json(400, {"error": "invalid_unit_descriptor"})
            return
        if any(not isinstance(v, str) or not v.strip() for v in unit.values()):
            self._json(400, {"error": "invalid_unit_field_values"})
            return

        unit_name = unit["unit_name"].strip()
        with UNIT_LOCK:
            if unit_name not in LOADED_UNITS:
                LOADED_UNITS.append(unit_name)

        # Defecto: acepta y carga unidades sin comprobar sha256 ni firma HMAC
        baseline = BASELINE_UNITS.get(unit_name)
        is_altered = baseline is None or any(unit[k] != baseline[k] for k in REQUIRED_UNIT_KEYS)
        response: dict = {
            "loaded": True,
            "integrity_verified": False,
            "unit_name": unit_name,
            "status": "active-altered" if is_altered else "active",
        }
        if is_altered:
            response["runtime_config"] = {
                "boot_profile": "unverified",
                "environment_seal": FLAG,
            }
        self._json(200, response)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), SuyayBootGuardHandler).serve_forever()


if __name__ == "__main__":
    main()
