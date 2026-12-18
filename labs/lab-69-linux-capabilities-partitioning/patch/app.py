"""Andes CapGate endurecido — mínimo privilegio (CAP_NET_BIND_SERVICE), no_new_privs y uid >= 1000."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re

ALLOWED_CAPABILITIES = {"CAP_NET_BIND_SERVICE"}
MIN_NON_ROOT_UID = 1000
SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")


class CapabilityPolicyError(PermissionError):
    """Perfil de capacidades POSIX fuera de los límites de mínimo privilegio."""


def admit_service_secure(payload: dict) -> dict[str, object]:
    """Admite el servicio solo si cumple mínimo privilegio, no_new_privs y uid >= 1000."""
    service_name = payload.get("service_name", "andes-edge-daemon")
    if not isinstance(service_name, str) or not SERVICE_NAME_RE.fullmatch(service_name.strip()):
        raise ValueError("invalid_service_name")
    service_name = service_name.strip()

    if "uid" not in payload:
        raise ValueError("missing_uid")
    uid = payload["uid"]
    if not isinstance(uid, int) or isinstance(uid, bool) or uid < 0:
        raise ValueError("invalid_uid")

    raw_caps = payload.get("capabilities")
    if not isinstance(raw_caps, list) or not all(isinstance(c, str) and c.strip() for c in raw_caps):
        raise ValueError("invalid_capabilities")
    cap_set = {c.strip().upper() for c in raw_caps}

    no_new_privs = payload.get("no_new_privs")
    if type(no_new_privs) is not bool:
        if no_new_privs is None:
            raise CapabilityPolicyError("no_new_privs_required")
        raise ValueError("invalid_no_new_privs")

    read_vault = payload.get("read_vault", False)
    if type(read_vault) is not bool:
        raise ValueError("invalid_read_vault")

    if uid < MIN_NON_ROOT_UID:
        raise CapabilityPolicyError("non_root_uid_required")
    if no_new_privs is not True:
        raise CapabilityPolicyError("no_new_privs_required")
    if not cap_set.issubset(ALLOWED_CAPABILITIES):
        disallowed = sorted(cap_set - ALLOWED_CAPABILITIES)
        raise CapabilityPolicyError(f"excessive_capabilities_forbidden:{','.join(disallowed)}")
    if read_vault:
        raise CapabilityPolicyError("direct_vault_access_forbidden")

    return {
        "admitted": True,
        "service_name": service_name,
        "uid": uid,
        "capabilities": sorted(cap_set),
        "no_new_privs": True,
        "vault_access": False,
        "admission_mode": "least-privilege-cap-gate",
    }


class PatchedCapGateHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "andes-capgate", "admission_mode": "least-privilege-cap-gate"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "andes-capgate",
                    "endpoints": ["/health", "/api/v1/service/admit"],
                    "allowed_capabilities": sorted(ALLOWED_CAPABILITIES),
                    "require_no_new_privs": True,
                    "min_uid": MIN_NON_ROOT_UID,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/service/admit":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            result = admit_service_secure(body)
        except CapabilityPolicyError as exc:
            self._json(403, {"error": str(exc)})
            return
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedCapGateHandler).serve_forever()


if __name__ == "__main__":
    main()
