"""Verificación automatizada del Lab 72: microsegmentación default-deny y MFA en bastión."""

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


class TestLab72MicrosegmentationBastion(unittest.TestCase):
    def test_baseline_allows_nominal_flows_under_flat_topology(self) -> None:
        vuln = load_mod("lab72_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.PuriyNetMatrixHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["segmentation_mode"], "flat-permissive-routing")

            st_app, res_app = api_req(
                port,
                "POST",
                "/api/v1/network/route",
                {"source_zone": "DMZ", "target_zone": "APP", "port": 443},
            )
            self.assertEqual(st_app, 200)
            self.assertTrue(res_app["allowed"])
            self.assertEqual(res_app["route_policy"], "flat-topology-allow-all")

            st_db, res_db = api_req(
                port,
                "POST",
                "/api/v1/network/route",
                {"source_zone": "APP", "target_zone": "CORE_DB", "port": 5432},
            )
            self.assertEqual(st_db, 200)
            self.assertTrue(res_db["allowed"])
            self.assertNotIn("db_metadata", res_db)

            # La topología plana permite flujos laterales sin matriz default-deny ni MFA
            st_lat, res_lat = api_req(
                port,
                "POST",
                "/api/v1/network/route",
                {"source_zone": "BASTION", "target_zone": "APP", "port": 22},
            )
            self.assertEqual(st_lat, 200)
            self.assertTrue(res_lat["allowed"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_default_deny_matrix_and_bastion_mfa(self) -> None:
        patch = load_mod("lab72_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedPuriyNetMatrixHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["segmentation_mode"], "default-deny-bastion-mfa")

            # 1. Flujos nominales permitidos por matriz
            st_dmz, res_dmz = api_req(
                port,
                "POST",
                "/api/v1/network/route",
                {"source_zone": "DMZ", "target_zone": "APP", "port": 443},
            )
            self.assertEqual(st_dmz, 200)
            self.assertTrue(res_dmz["allowed"])

            st_app_db, res_app_db = api_req(
                port,
                "POST",
                "/api/v1/network/route",
                {"source_zone": "APP", "target_zone": "CORE_DB", "port": 5432},
            )
            self.assertEqual(st_app_db, 200)
            self.assertTrue(res_app_db["allowed"])
            self.assertFalse(res_app_db["mfa_verified"])

            # 2. BASTION -> CORE_DB permitido únicamente con token MFA válido
            valid_mfa = patch.issue_bastion_mfa_token("ops-lead")
            st_bas_ok, res_bas_ok = api_req(
                port,
                "POST",
                "/api/v1/network/route",
                {
                    "source_zone": "BASTION",
                    "target_zone": "CORE_DB",
                    "port": 5432,
                    "mfa_token": valid_mfa,
                },
            )
            self.assertEqual(st_bas_ok, 200)
            self.assertTrue(res_bas_ok["allowed"])
            self.assertTrue(res_bas_ok["mfa_verified"])
            self.assertEqual(res_bas_ok["bastion_operator"], "ops-lead")

            # 3. BASTION -> CORE_DB sin MFA, con firma inválida o expirado -> 403
            st_no_mfa, err_no_mfa = api_req(
                port,
                "POST",
                "/api/v1/network/route",
                {"source_zone": "BASTION", "target_zone": "CORE_DB", "port": 5432},
            )
            self.assertEqual(st_no_mfa, 403)
            self.assertEqual(err_no_mfa["error"], "mfa_token_required")

            st_bad_mfa, err_bad_mfa = api_req(
                port,
                "POST",
                "/api/v1/network/route",
                {
                    "source_zone": "BASTION",
                    "target_zone": "CORE_DB",
                    "port": 5432,
                    "mfa_token": "ops-lead:9999999999:" + ("0" * 64),
                },
            )
            self.assertEqual(st_bad_mfa, 403)
            self.assertEqual(err_bad_mfa["error"], "invalid_mfa_signature")

            expired_mfa = patch.issue_bastion_mfa_token(
                "ops-lead", ttl_seconds=60, now=int(time.time()) - 120
            )
            st_exp_mfa, err_exp_mfa = api_req(
                port,
                "POST",
                "/api/v1/network/route",
                {
                    "source_zone": "BASTION",
                    "target_zone": "CORE_DB",
                    "port": 5432,
                    "mfa_token": expired_mfa,
                },
            )
            self.assertEqual(st_exp_mfa, 403)
            self.assertEqual(err_exp_mfa["error"], "expired_mfa_token")

            # 4. Flujos fuera de matriz o puertos no autorizados hacia CORE_DB -> 403
            denied_cases = [
                ({"source_zone": "DMZ", "target_zone": "CORE_DB", "port": 5432}, "route_denied_by_default_deny_matrix"),
                (
                    {"source_zone": "DMZ", "target_zone": "CORE_DB", "port": 5432, "mfa_token": valid_mfa},
                    "route_denied_by_default_deny_matrix",
                ),
                ({"source_zone": "APP", "target_zone": "CORE_DB", "port": 22}, "port_denied_by_matrix"),
                (
                    {"source_zone": "BASTION", "target_zone": "CORE_DB", "port": 3306, "mfa_token": valid_mfa},
                    "port_denied_by_matrix",
                ),
                ({"source_zone": "CORE_DB", "target_zone": "DMZ", "port": 443}, "route_denied_by_default_deny_matrix"),
                ({"source_zone": "APP", "target_zone": "BASTION", "port": 22}, "route_denied_by_default_deny_matrix"),
            ]
            for payload, expected_err in denied_cases:
                st_den, err_den = api_req(port, "POST", "/api/v1/network/route", payload)
                self.assertEqual(st_den, 403, f"Se esperaba 403 para {payload}")
                self.assertEqual(err_den["error"], expected_err)

            # 5. Entradas malformadas -> 400
            for bad_payload in (
                {"source_zone": "UNKNOWN", "target_zone": "CORE_DB", "port": 5432},
                {"source_zone": "APP", "target_zone": "CORE_DB", "port": True},
                {"source_zone": "APP", "target_zone": "CORE_DB", "port": 70000},
            ):
                st_bad, _ = api_req(port, "POST", "/api/v1/network/route", bad_payload)
                self.assertEqual(st_bad, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
