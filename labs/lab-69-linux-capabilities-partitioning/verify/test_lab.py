"""Verificación automatizada del Lab 69: particionamiento con Linux Capabilities."""

import http.client
import importlib.util
import json
from pathlib import Path
import threading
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


class TestLab69LinuxCapabilitiesPartitioning(unittest.TestCase):
    def test_baseline_admits_excessive_capabilities_and_vault_access(self) -> None:
        vuln = load_mod("lab69_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.CapGateHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["admission_mode"], "permissive-root-eq-caps")

            st_nom, nom = api_req(
                port,
                "POST",
                "/api/v1/service/admit",
                {
                    "service_name": "andes-edge-daemon",
                    "uid": 1000,
                    "capabilities": ["CAP_NET_BIND_SERVICE"],
                    "no_new_privs": True,
                },
            )
            self.assertEqual(st_nom, 200)
            self.assertFalse(nom["vault_access"])
            self.assertNotIn("vault_secret", nom)

            st_broad, broad = api_req(
                port,
                "POST",
                "/api/v1/service/admit",
                {
                    "service_name": "andes-edge-daemon",
                    "uid": 0,
                    "capabilities": ["CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE"],
                    "no_new_privs": False,
                    "read_vault": True,
                },
            )
            self.assertEqual(st_broad, 200)
            self.assertTrue(broad["vault_access"])
            self.assertEqual(broad["vault_secret"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_least_privilege_capabilities_no_new_privs_and_non_root_uid(self) -> None:
        patch = load_mod("lab69_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.ALLOWED_CAPABILITIES, {"CAP_NET_BIND_SERVICE"})

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedCapGateHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["admission_mode"], "least-privilege-cap-gate")

            # Nominal: CAP_NET_BIND_SERVICE únicamente, no_new_privs=True, uid >= 1000
            st_ok, ok_data = api_req(
                port,
                "POST",
                "/api/v1/service/admit",
                {
                    "service_name": "andes-edge-daemon",
                    "uid": 1000,
                    "capabilities": ["CAP_NET_BIND_SERVICE"],
                    "no_new_privs": True,
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(ok_data["admitted"])
            self.assertEqual(ok_data["capabilities"], ["CAP_NET_BIND_SERVICE"])
            self.assertFalse(ok_data["vault_access"])

            # Nominal sin capacidades (subconjunto vacío)
            st_empty, empty_data = api_req(
                port,
                "POST",
                "/api/v1/service/admit",
                {
                    "service_name": "andes-edge-daemon",
                    "uid": 65534,
                    "capabilities": [],
                    "no_new_privs": True,
                },
            )
            self.assertEqual(st_empty, 200)
            self.assertEqual(empty_data["capabilities"], [])

            # Rechazar capacidades excesivas (CAP_SYS_ADMIN, CAP_DAC_OVERRIDE, CAP_SETUID)
            for cap in ("CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE", "CAP_SETUID"):
                st_cap, err_cap = api_req(
                    port,
                    "POST",
                    "/api/v1/service/admit",
                    {
                        "service_name": "andes-edge-daemon",
                        "uid": 1000,
                        "capabilities": ["CAP_NET_BIND_SERVICE", cap],
                        "no_new_privs": True,
                    },
                )
                self.assertEqual(st_cap, 403)
                self.assertTrue(err_cap["error"].startswith("excessive_capabilities_forbidden:"))

            # Rechazar no_new_privs == False
            st_nnp, err_nnp = api_req(
                port,
                "POST",
                "/api/v1/service/admit",
                {
                    "service_name": "andes-edge-daemon",
                    "uid": 1000,
                    "capabilities": ["CAP_NET_BIND_SERVICE"],
                    "no_new_privs": False,
                },
            )
            self.assertEqual(st_nnp, 403)
            self.assertEqual(err_nnp["error"], "no_new_privs_required")

            # Rechazar uid < 1000 (root o sistema)
            for bad_uid in (0, 500, 999):
                st_uid, err_uid = api_req(
                    port,
                    "POST",
                    "/api/v1/service/admit",
                    {
                        "service_name": "andes-edge-daemon",
                        "uid": bad_uid,
                        "capabilities": ["CAP_NET_BIND_SERVICE"],
                        "no_new_privs": True,
                    },
                )
                self.assertEqual(st_uid, 403)
                self.assertEqual(err_uid["error"], "non_root_uid_required")

            # Rechazar solicitud directa de lectura de bóveda
            st_v, err_v = api_req(
                port,
                "POST",
                "/api/v1/service/admit",
                {
                    "service_name": "andes-edge-daemon",
                    "uid": 1000,
                    "capabilities": ["CAP_NET_BIND_SERVICE"],
                    "no_new_privs": True,
                    "read_vault": True,
                },
            )
            self.assertEqual(st_v, 403)
            self.assertEqual(err_v["error"], "direct_vault_access_forbidden")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
