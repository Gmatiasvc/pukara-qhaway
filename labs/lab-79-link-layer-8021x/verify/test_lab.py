"""Verificación automatizada del Lab 79: control de acceso IEEE 802.1X EAP-TLS y VLAN dinámica."""

import http.client
import importlib.util
import json
from pathlib import Path
import threading
import time
import unittest

LAB_DIR = Path(__file__).resolve().parent.parent


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def api_req(port: int, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    headers = {"Content-Type": "application/json"}
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab79LinkLayer8021x(unittest.TestCase):
    def test_baseline_authorizes_via_mab_without_certificate_validation(self) -> None:
        vuln = load_mod("lab79_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.QollqaSwitchNACHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["nac_mode"], "mab-mac-only")

            st_ok, res_ok = api_req(
                port,
                "POST",
                "/api/v1/nac/port-auth",
                {
                    "port_id": "Gi1/0/1",
                    "mac_address": "00:1b:44:11:3a:b7",
                    "eap_tls_cert": {
                        "subject_cn": "wkst-fin-01",
                        "mac_address": "00:1b:44:11:3a:b7",
                    },
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["authorized"])
            self.assertEqual(res_ok["assigned_vlan"], 100)
            self.assertNotIn("vlan_management_credentials", res_ok)

            st_unk, err_unk = api_req(
                port,
                "POST",
                "/api/v1/nac/port-auth",
                {"port_id": "Gi1/0/1", "mac_address": "00:11:22:33:44:55"},
            )
            self.assertEqual(st_unk, 403)
            self.assertFalse(err_unk["authorized"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_eap_tls_ca_signature_active_device_and_dynamic_vlan(self) -> None:
        patch = load_mod("lab79_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedQollqaSwitchNACHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["nac_mode"], "strict-8021x-eap-tls")

            # 1. Dispositivos activos con certificado CA válido -> asignación dinámica de VLAN
            fin_cert = patch.issue_eap_tls_cert("wkst-fin-01", "00:1b:44:11:3a:b7", "SN-2026-0001")
            st_fin, res_fin = api_req(
                port,
                "POST",
                "/api/v1/nac/port-auth",
                {
                    "port_id": "Gi1/0/1",
                    "mac_address": "00:1B:44:11:3A:B7",
                    "eap_tls_cert": fin_cert,
                },
            )
            self.assertEqual(st_fin, 200)
            self.assertTrue(res_fin["authorized"])
            self.assertEqual(res_fin["auth_method"], "802.1X-EAP-TLS")
            self.assertEqual(res_fin["assigned_vlan"], 100)
            self.assertEqual(res_fin["vlan_name"], "PROD-CORP")

            ops_cert = patch.issue_eap_tls_cert("wkst-ops-02", "00:1b:44:11:3a:c8", "SN-2026-0002")
            st_ops, res_ops = api_req(
                port,
                "POST",
                "/api/v1/nac/port-auth",
                {
                    "port_id": "Gi1/0/2",
                    "mac_address": "00:1b:44:11:3a:c8",
                    "eap_tls_cert": ops_cert,
                },
            )
            self.assertEqual(st_ops, 200)
            self.assertEqual(res_ops["assigned_vlan"], 110)
            self.assertEqual(res_ops["vlan_name"], "PROD-OPS")

            # 2. Intento solo por MAC (MAB) sin certificado EAP-TLS -> 403
            for mab_body in (
                {"port_id": "Gi1/0/1", "mac_address": "00:1b:44:11:3a:b7"},
                {"port_id": "Gi1/0/1", "mac_address": "00:1b:44:11:3a:b7", "eap_tls_cert": None},
                {"port_id": "Gi1/0/1", "mac_address": "00:1b:44:11:3a:b7", "eap_tls_cert": {}},
            ):
                st_mab, err_mab = api_req(port, "POST", "/api/v1/nac/port-auth", mab_body)
                self.assertEqual(st_mab, 403)
                self.assertEqual(err_mab["error"], "mab_disabled_eap_tls_required")

            # 3. Firma CA inválida o alteración del certificado -> 403
            tampered_cert = dict(fin_cert)
            tampered_cert["serial"] = "SN-2026-9999"
            st_sig, err_sig = api_req(
                port,
                "POST",
                "/api/v1/nac/port-auth",
                {
                    "port_id": "Gi1/0/1",
                    "mac_address": "00:1b:44:11:3a:b7",
                    "eap_tls_cert": tampered_cert,
                },
            )
            self.assertEqual(st_sig, 403)
            self.assertEqual(err_sig["error"], "untrusted_eap_tls_ca_signature")

            # 4. Certificado expirado o sin EKU clientAuth -> 403
            expired_cert = patch.issue_eap_tls_cert(
                "wkst-fin-01",
                "00:1b:44:11:3a:b7",
                "SN-2026-0001",
                ttl_seconds=60,
                issued_at=int(time.time()) - 120,
            )
            st_exp, err_exp = api_req(
                port,
                "POST",
                "/api/v1/nac/port-auth",
                {
                    "port_id": "Gi1/0/1",
                    "mac_address": "00:1b:44:11:3a:b7",
                    "eap_tls_cert": expired_cert,
                },
            )
            self.assertEqual(st_exp, 403)
            self.assertEqual(err_exp["error"], "expired_or_invalid_cert_window")

            bad_eku_cert = patch.issue_eap_tls_cert(
                "wkst-fin-01",
                "00:1b:44:11:3a:b7",
                "SN-2026-0001",
                eku=["serverAuth"],
            )
            st_eku, err_eku = api_req(
                port,
                "POST",
                "/api/v1/nac/port-auth",
                {
                    "port_id": "Gi1/0/1",
                    "mac_address": "00:1b:44:11:3a:b7",
                    "eap_tls_cert": bad_eku_cert,
                },
            )
            self.assertEqual(st_eku, 403)
            self.assertEqual(err_eku["error"], "invalid_cert_issuer_or_eku")

            # 5. Certificado válido presentado desde otra dirección MAC -> 403
            st_mac, err_mac = api_req(
                port,
                "POST",
                "/api/v1/nac/port-auth",
                {
                    "port_id": "Gi1/0/1",
                    "mac_address": "00:1b:44:11:3a:c8",
                    "eap_tls_cert": fin_cert,
                },
            )
            self.assertEqual(st_mac, 403)
            self.assertEqual(err_mac["error"], "cert_mac_binding_mismatch")

            # 6. Dispositivo inactivo/revocado incluso con certificado firmado -> 403
            revoked_cert = patch.issue_eap_tls_cert(
                "wkst-revoked-03", "00:1b:44:11:3a:d9", "SN-2026-0003"
            )
            st_rev, err_rev = api_req(
                port,
                "POST",
                "/api/v1/nac/port-auth",
                {
                    "port_id": "Gi1/0/3",
                    "mac_address": "00:1b:44:11:3a:d9",
                    "eap_tls_cert": revoked_cert,
                },
            )
            self.assertEqual(st_rev, 403)
            self.assertEqual(err_rev["error"], "device_inactive_or_revoked")

            # 7. Puerto o MAC inválidos -> 400
            for bad_body in (
                {"port_id": "Gi9/9/9", "mac_address": "00:1b:44:11:3a:b7"},
                {"port_id": "Gi1/0/1", "mac_address": "not-a-mac"},
            ):
                st_bad, _ = api_req(port, "POST", "/api/v1/nac/port-auth", bad_body)
                self.assertEqual(st_bad, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
