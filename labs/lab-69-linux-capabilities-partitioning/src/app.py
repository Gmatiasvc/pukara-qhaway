"""Andes CapGate — escenario base que admite capacidades amplias y lectura de bóveda."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_69_linux_capabilities_partitioning}")
ROOT_EQUIV_CAPS = {"CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_SETUID"}


def admit_service_insecure(payload: dict) -> dict[str, object]:
    """Admite perfiles de demonio con capacidades amplias sin imponer no_new_privs ni uid >= 1000."""
    service_name = payload.get("service_name", "andes-edge-daemon")
    if not isinstance(service_name, str) or not service_name.strip():
        raise ValueError("invalid_service_name")

    uid = payload.get("uid", 0)
    if not isinstance(uid, int) or isinstance(uid, bool) or uid < 0:
        raise ValueError("invalid_uid")

    raw_caps = payload.get("capabilities", [])
    if not isinstance(raw_caps, list) or not all(isinstance(c, str) and c.strip() for c in raw_caps):
        raise ValueError("invalid_capabilities")
    caps = sorted({c.strip().upper() for c in raw_caps})

    no_new_privs = payload.get("no_new_privs", False)
    if not isinstance(no_new_privs, bool):
        raise ValueError("invalid_no_new_privs")

    read_vault = payload.get("read_vault", False)
    if not isinstance(read_vault, bool):
        raise ValueError("invalid_read_vault")

    # Defecto: admite capacidades equivalentes a root y permite lectura directa de la bóveda local
    has_broad_caps = bool(set(caps) & ROOT_EQUIV_CAPS) or uid == 0
    vault_exposed = has_broad_caps and (read_vault or bool(set(caps) & {"CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE"}))

    result: dict[str, object] = {
        "admitted": True,
        "service_name": service_name.strip(),
        "uid": uid,
        "capabilities": caps,
        "no_new_privs": no_new_privs,
        "vault_access": vault_exposed,
        "admission_mode": "permissive-root-eq-caps",
    }
    if vault_exposed:
        result["vault_path"] = "/etc/andes/vault.key"
        result["vault_secret"] = FLAG
    return result


class CapGateHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "andes-capgate", "admission_mode": "permissive-root-eq-caps"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "andes-capgate",
                    "endpoints": ["/health", "/api/v1/service/admit"],
                    "sample_payload": {
                        "service_name": "andes-edge-daemon",
                        "uid": 1000,
                        "capabilities": ["CAP_NET_BIND_SERVICE"],
                        "no_new_privs": True,
                    },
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
            result = admit_service_insecure(body)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), CapGateHandler).serve_forever()


if __name__ == "__main__":
    main()
