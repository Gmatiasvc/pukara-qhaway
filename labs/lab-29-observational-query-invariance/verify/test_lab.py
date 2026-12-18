"""Verificación automatizada del Lab 29: invariancia observacional en consultas SQL."""

import http.client
import importlib.util
import json
from pathlib import Path
import threading
import unittest
from urllib.parse import quote

LAB_DIR = Path(__file__).resolve().parent.parent


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def api_req(port: int, method: str, path: str, body: object = None) -> tuple[int, bytes, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    headers = {"Content-Type": "application/json"} if body is not None else {}
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=headers)
    resp = conn.getresponse()
    raw = resp.read()
    data = json.loads(raw.decode("utf-8"))
    conn.close()
    return resp.status, raw, data


class TestLab29ObservationalQueryInvariance(unittest.TestCase):
    def test_baseline_nominal_status_recovery_and_observable_divergence(self) -> None:
        vuln = load_mod("lab29_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.UrkuAccountsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, _, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["query_mode"], "dynamic-predicate-oracle")

            st_act, _, active = api_req(port, "GET", "/api/v1/accounts/status?username=operador_urku")
            self.assertEqual(st_act, 200)
            self.assertEqual(active["status"], "active_record")
            self.assertEqual(active["count"], 1)
            self.assertEqual(active["tier"], "standard")

            st_abs, _, absent = api_req(port, "GET", "/api/v1/accounts/status?username=ghost_urku")
            self.assertEqual(st_abs, 200)
            self.assertEqual(absent["status"], "absent_record")
            self.assertEqual(absent["count"], 0)
            self.assertNotIn("tier", absent)

            st_rec_ok, _, rec_ok = api_req(
                port,
                "POST",
                "/api/v1/accounts/verify-recovery",
                {"username": "operador_urku", "recovery_code": "pq_demo_29_rec_operador"},
            )
            self.assertEqual(st_rec_ok, 200)
            self.assertTrue(rec_ok["verified"])

            st_rec_bad, _, rec_bad = api_req(
                port,
                "POST",
                "/api/v1/accounts/verify-recovery",
                {"username": "operador_urku", "recovery_code": "wrong-code"},
            )
            self.assertEqual(st_rec_bad, 401)
            self.assertFalse(rec_bad["verified"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_regex_parameterization_and_uniform_responses(self) -> None:
        patch = load_mod("lab29_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.USERNAME_RE.pattern, r"^[a-z0-9._-]{3,32}$")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedUrkuAccountsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, _, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["query_mode"], "parameterized-observational-invariance")

            # Rechaza entradas que incumplen ^[a-z0-9._-]{3,32}$
            invalid_usernames = [
                "",
                "ab",
                "a" * 33,
                "Admin_Urku",
                "user name",
                "operador_urku\n",
                "<conceptual_placeholder>",
            ]
            st_missing, _, _ = api_req(port, "GET", "/api/v1/accounts/status")
            self.assertEqual(st_missing, 400)

            for bad_user in invalid_usernames:
                st_bad, _, err = api_req(port, "GET", f"/api/v1/accounts/status?username={quote(bad_user)}")
                self.assertEqual(st_bad, 400, f"Expected 400 for {bad_user!r}, got {st_bad}: {err}")
                self.assertEqual(err["error"], "invalid_username")

            # Rechaza parámetros duplicados (HPP)
            st_dup, _, _ = api_req(
                port,
                "GET",
                "/api/v1/accounts/status?username=operador_urku&username=auditor_urku",
            )
            self.assertEqual(st_dup, 400)

            # Respuestas con estructura y longitud uniformes para usuarios activos y ausentes
            st_op, raw_op, data_op = api_req(port, "GET", "/api/v1/accounts/status?username=operador_urku")
            st_adm, raw_adm, data_adm = api_req(port, "GET", "/api/v1/accounts/status?username=admin_urku")
            st_unk, raw_unk, data_unk = api_req(port, "GET", "/api/v1/accounts/status?username=unknown_valid_01")

            self.assertEqual((st_op, st_adm, st_unk), (200, 200, 200))
            self.assertEqual(data_op["status"], "active_record")
            self.assertEqual(data_op["tier"], "standard")
            self.assertEqual(data_adm["status"], "active_record")
            self.assertEqual(data_adm["tier"], "elevated")
            self.assertEqual(data_unk["status"], "absent_record")
            self.assertEqual(data_unk["tier"], "unlisted")

            expected_keys = {"status", "tier", "policy"}
            self.assertEqual(set(data_op.keys()), expected_keys)
            self.assertEqual(set(data_adm.keys()), expected_keys)
            self.assertEqual(set(data_unk.keys()), expected_keys)
            self.assertEqual(len(raw_op), len(raw_adm))
            self.assertEqual(len(raw_op), len(raw_unk))

            # Invariancia respecto a cambios en columnas privadas (recovery_code)
            with patch.DB_LOCK:
                patch.DB.execute(
                    "UPDATE accounts SET recovery_code = ? WHERE username = ?",
                    ("pq_demo_29_mutated_private_code_with_very_different_length", "admin_urku"),
                )
            st_adm2, raw_adm2, data_adm2 = api_req(port, "GET", "/api/v1/accounts/status?username=admin_urku")
            self.assertEqual(st_adm2, 200)
            self.assertEqual(raw_adm2, raw_adm)
            self.assertEqual(data_adm2, data_adm)

            # Endpoint nominal verify-recovery endurecido
            st_bad_fmt, _, _ = api_req(
                port,
                "POST",
                "/api/v1/accounts/verify-recovery",
                {"username": "INVALID!", "recovery_code": "abc"},
            )
            self.assertEqual(st_bad_fmt, 400)

            st_ok, _, res_ok = api_req(
                port,
                "POST",
                "/api/v1/accounts/verify-recovery",
                {"username": "operador_urku", "recovery_code": "pq_demo_29_rec_operador"},
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["verified"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
