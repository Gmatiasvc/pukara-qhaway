"""Qollqa SwitchNAC — escenario base con autorización directa a VLAN vía MAB por tabla MAC plana."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_79_link_layer_8021x}")
SWITCH_PORTS = frozenset({"Gi1/0/1", "Gi1/0/2", "Gi1/0/3", "Gi1/0/4"})
MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")

MAB_MAC_TABLE = {
    "00:1b:44:11:3a:b7": {"device_id": "wkst-fin-01", "vlan": 100, "vlan_name": "PROD-CORP"},
    "00:1b:44:11:3a:c8": {"device_id": "wkst-ops-02", "vlan": 100, "vlan_name": "PROD-CORP"},
}


class QollqaSwitchNACHandler(BaseHTTPRequestHandler):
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
                    "service": "qollqa-switchnac",
                    "nac_mode": "mab-mac-only",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "qollqa-switchnac",
                    "endpoints": ["/health", "/api/v1/nac/port-auth"],
                    "switch_ports": sorted(SWITCH_PORTS),
                    "mab_allowlist_macs": sorted(MAB_MAC_TABLE.keys()),
                    "auth_policy": "mab-fallback-to-prod-vlan",
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/nac/port-auth":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        port_id = body.get("port_id")
        mac_address = body.get("mac_address")
        if not isinstance(port_id, str) or port_id.strip() not in SWITCH_PORTS:
            self._json(400, {"error": "invalid_switch_port"})
            return
        if not isinstance(mac_address, str) or not MAC_RE.fullmatch(mac_address.strip()):
            self._json(400, {"error": "invalid_mac_address"})
            return

        norm_mac = mac_address.strip().lower()
        entry = MAB_MAC_TABLE.get(norm_mac)
        if entry is None:
            self._json(403, {"authorized": False, "error": "mac_not_in_mab_table"})
            return

        # Defecto: autoriza acceso directo a VLAN de producción solo por MAC (MAB) sin EAP-TLS
        cert = body.get("eap_tls_cert")
        has_cert = (
            isinstance(cert, dict)
            and cert.get("subject_cn") == entry["device_id"]
            and str(cert.get("mac_address", "")).strip().lower() == norm_mac
        )

        response: dict = {
            "authorized": True,
            "auth_method": "EAP-TLS-UNVERIFIED" if has_cert else "MAB",
            "port_id": port_id.strip(),
            "mac_address": norm_mac,
            "device_id": entry["device_id"],
            "assigned_vlan": entry["vlan"],
            "vlan_name": entry["vlan_name"],
            "nac_mode": "mab-mac-only",
        }
        if not has_cert:
            response["vlan_management_credentials"] = {
                "vlan": entry["vlan"],
                "snmp_profile": "qollqa-prod-mgmt",
                "mgmt_token": FLAG,
            }
        self._json(200, response)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), QollqaSwitchNACHandler).serve_forever()


if __name__ == "__main__":
    main()
