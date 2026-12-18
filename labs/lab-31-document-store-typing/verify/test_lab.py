"""Verificación automatizada del Lab 31: tipado estricto en almacén documental."""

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


def post_verify(port: int, payload: object) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    conn.request(
        "POST",
        "/api/v1/auth/verify",
        body=json.dumps(payload),
        headers={"Content-Type": "application/json"},
    )
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab31DocumentStoreTyping(unittest.TestCase):
    def test_vulnerable_accepts_operator_objects_and_exposes_flag(self) -> None:
        vuln = load_mod("lab31_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.WariDocsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            # Autenticación legítima con cuenta estándar
            st_user, res_user = post_verify(
                port,
                {"username": "operador", "password": "pq_demo_31_operador_pass"},
            )
            self.assertEqual(st_user, 200)
            self.assertEqual(res_user["role"], "user")
            self.assertNotIn("flag", res_user)

            # Inyección mediante objeto operador en password
            st_inj, res_inj = post_verify(
                port,
                {"username": "admin_wari", "password": {"op": "ne", "value": ""}},
            )
            self.assertEqual(st_inj, 200)
            self.assertTrue(res_inj["authenticated"])
            self.assertEqual(res_inj["username"], "admin_wari")
            self.assertEqual(res_inj["flag"], vuln.FLAG)

            # Inyección mediante objeto operador en ambos campos
            st_both, res_both = post_verify(
                port,
                {
                    "username": {"op": "ne", "value": ""},
                    "password": {"op": "ne", "value": ""},
                },
            )
            self.assertEqual(st_both, 200)
            self.assertEqual(res_both["flag"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_strict_scalar_types_and_hmac(self) -> None:
        patch = load_mod("lab31_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedWariDocsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            # Rechaza diccionarios operadores y cualquier tipo no escalar con 400 Bad Request
            bad_payloads = [
                {"username": "admin_wari", "password": {"op": "ne", "value": ""}},
                {"username": {"op": "ne", "value": ""}, "password": "pq_demo_31_operador_pass"},
                {"username": "admin_wari", "password": {"$ne": ""}},
                {"username": "admin_wari", "password": ["secret"]},
                {"username": "admin_wari", "password": 12345},
                {"username": "admin_wari", "password": True},
                {"username": "admin_wari", "password": None},
                {"username": "admin_wari", "password": "a" * 200},
                {"username": "admin_wari", "password": ""},
            ]
            for payload in bad_payloads:
                st, res = post_verify(port, payload)
                self.assertEqual(st, 400, f"Expected 400 for payload={payload}, got {st}: {res}")
                self.assertFalse(res["authenticated"])
                self.assertNotIn("flag", res)

            # Credenciales incorrectas producen 401
            st_bad, res_bad = post_verify(
                port,
                {"username": "admin_wari", "password": "wrong-password"},
            )
            self.assertEqual(st_bad, 401)
            self.assertFalse(res_bad["authenticated"])

            # Credenciales válidas estándar producen 200 sin flag
            st_ok, res_ok = post_verify(
                port,
                {"username": "operador", "password": "pq_demo_31_operador_pass"},
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["authenticated"])
            self.assertEqual(res_ok["username"], "operador")
            self.assertEqual(res_ok["policy"], "strict-scalar-typing")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
