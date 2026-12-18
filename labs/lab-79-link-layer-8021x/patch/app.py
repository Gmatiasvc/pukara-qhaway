"""Qollqa SwitchNAC endurecido — IEEE 802.1X EAP-TLS, verificación CA, estado activo y VLAN dinámica."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import time

NAC_CA_KEY = os.environ.get(
    "QOLLQA_NAC_CA_KEY", "pq_demo_qollqa_8021x_ca_2026_v1"
).encode("utf-8")
CA_ISSUER = "Qollqa 802.1X Device CA"
SWITCH_PORTS = frozenset({"Gi1/0/1", "Gi1/0/2", "Gi1/0/3", "Gi1/0/4"})
MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
CERT_METADATA_KEYS = ("subject_cn", "mac_address", "serial", "issuer", "eku", "issued_at", "expires_at")

DEVICE_DIRECTORY = {
    "wkst-fin-01": {
        "device_id": "wkst-fin-01",
        "mac_address": "00:1b:44:11:3a:b7",
        "serial": "SN-2026-0001",
        "active": True,
        "assigned_vlan": 100,
        "vlan_name": "PROD-CORP",
    },
    "wkst-ops-02": {
        "device_id": "wkst-ops-02",
        "mac_address": "00:1b:44:11:3a:c8",
        "serial": "SN-2026-0002",
        "active": True,
        "assigned_vlan": 110,
        "vlan_name": "PROD-OPS",
    },
    "wkst-revoked-03": {
        "device_id": "wkst-revoked-03",
        "mac_address": "00:1b:44:11:3a:d9",
        "serial": "SN-2026-0003",
        "active": False,
        "assigned_vlan": 100,
        "vlan_name": "PROD-CORP",
    },
}


def issue_eap_tls_cert(
    device_id: str,
    mac_address: str,
    serial: str,
    ttl_seconds: int = 86400,
    eku: list[str] | None = None,
    issued_at: int | None = None,
) -> dict:
    """Emite un certificado de cliente 802.1X EAP-TLS firmado por la CA interna."""
    ts = int(time.time()) if issued_at is None else issued_at
    cert_body = {
        "subject_cn": device_id,
        "mac_address": mac_address.strip().lower(),
        "serial": serial,
        "issuer": CA_ISSUER,
        "eku": list(eku) if eku is not None else ["clientAuth"],
        "issued_at": ts,
        "expires_at": ts + ttl_seconds,
    }
    canonical = json.dumps(cert_body, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    cert = dict(cert_body)
    cert["sig"] = hmac.new(NAC_CA_KEY, canonical, hashlib.sha256).hexdigest()
    return cert


def verify_port_auth(body: dict, now: int | None = None) -> dict:
    """Exige IEEE 802.1X EAP-TLS con firma CA válida, dispositivo activo y VLAN dinámica."""
    raw_port = body.get("port_id")
    raw_mac = body.get("mac_address")
    if not isinstance(raw_port, str) or raw_port.strip() not in SWITCH_PORTS:
        raise ValueError("invalid_switch_port")
    if not isinstance(raw_mac, str) or not MAC_RE.fullmatch(raw_mac.strip()):
        raise ValueError("invalid_mac_address")

    port_id = raw_port.strip()
    norm_mac = raw_mac.strip().lower()

    cert = body.get("eap_tls_cert")
    if cert is None:
        raise PermissionError("mab_disabled_eap_tls_required")
    if not isinstance(cert, dict):
        raise ValueError("invalid_eap_tls_cert_type")
    if not cert:
        raise PermissionError("mab_disabled_eap_tls_required")

    required_keys = set(CERT_METADATA_KEYS) | {"sig"}
    if not required_keys.issubset(cert.keys()):
        raise PermissionError("incomplete_eap_tls_cert")

    subject_cn = cert.get("subject_cn")
    cert_mac = cert.get("mac_address")
    serial = cert.get("serial")
    issuer = cert.get("issuer")
    eku = cert.get("eku")
    issued_at = cert.get("issued_at")
    expires_at = cert.get("expires_at")
    sig = cert.get("sig")

    if (
        not isinstance(subject_cn, str)
        or not isinstance(cert_mac, str)
        or not isinstance(serial, str)
        or not isinstance(issuer, str)
        or not isinstance(eku, list)
        or isinstance(issued_at, bool)
        or not isinstance(issued_at, int)
        or isinstance(expires_at, bool)
        or not isinstance(expires_at, int)
        or not isinstance(sig, str)
    ):
        raise PermissionError("malformed_eap_tls_cert_fields")

    cert_payload = {key: cert[key] for key in CERT_METADATA_KEYS}
    canonical = json.dumps(cert_payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    expected_sig = hmac.new(NAC_CA_KEY, canonical, hashlib.sha256).hexdigest()
    norm_sig = sig.strip().lower()
    if not HEX_64_RE.fullmatch(norm_sig) or not hmac.compare_digest(norm_sig, expected_sig):
        raise PermissionError("untrusted_eap_tls_ca_signature")

    if issuer != CA_ISSUER or "clientAuth" not in eku:
        raise PermissionError("invalid_cert_issuer_or_eku")

    ts = int(time.time()) if now is None else now
    if expires_at <= issued_at or ts < issued_at or ts >= expires_at:
        raise PermissionError("expired_or_invalid_cert_window")

    if cert_mac.strip().lower() != norm_mac:
        raise PermissionError("cert_mac_binding_mismatch")

    device = DEVICE_DIRECTORY.get(subject_cn)
    if (
        device is None
        or device["mac_address"] != norm_mac
        or device["serial"] != serial
    ):
        raise PermissionError("unregistered_device_identity")

    if device["active"] is not True:
        raise PermissionError("device_inactive_or_revoked")

    return {
        "authorized": True,
        "auth_method": "802.1X-EAP-TLS",
        "port_id": port_id,
        "mac_address": norm_mac,
        "device_id": device["device_id"],
        "assigned_vlan": device["assigned_vlan"],
        "vlan_name": device["vlan_name"],
        "nac_mode": "strict-8021x-eap-tls",
    }


class PatchedQollqaSwitchNACHandler(BaseHTTPRequestHandler):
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
                    "nac_mode": "strict-8021x-eap-tls",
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
                    "ca_issuer": CA_ISSUER,
                    "registered_devices": [
                        {
                            "device_id": d["device_id"],
                            "active": d["active"],
                            "assigned_vlan": d["assigned_vlan"],
                        }
                        for d in sorted(DEVICE_DIRECTORY.values(), key=lambda x: x["device_id"])
                    ],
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
        try:
            decision = verify_port_auth(body)
        except ValueError as exc:
            self._json(400, {"authorized": False, "error": str(exc)})
            return
        except PermissionError as exc:
            self._json(403, {"authorized": False, "error": str(exc)})
            return
        self._json(200, decision)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedQollqaSwitchNACHandler).serve_forever()


if __name__ == "__main__":
    main()
