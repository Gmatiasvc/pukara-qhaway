"""Verificación automatizada del Lab 04: contratos DTO y bloqueo de OpenAPI en producción."""

import http.client
import importlib.util
import json
from pathlib import Path
import threading
import unittest

LAB_DIR = Path(__file__).resolve().parent.parent
SENSITIVE_FIELDS = {"password_hash", "mfa_secret", "role_flags", "internal_notes"}
EXPECTED_PUBLIC_KEYS = {"id", "username", "display_name"}


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestLab04ApiProjection(unittest.TestCase):
    def test_vulnerable_api_exposes_openapi_and_sensitive_columns(self) -> None:
        vuln = load_module("lab04_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.IdentityHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("GET", "/openapi.json")
            r_spec = conn.getresponse()
            spec = json.loads(r_spec.read().decode("utf-8"))
            self.assertEqual(r_spec.status, 200)
            self.assertIn("/api/v1/users/{user_id}", spec["paths"])

            conn.request("GET", "/api/v1/users/2")
            r_usr = conn.getresponse()
            usr = json.loads(r_usr.read().decode("utf-8"))
            self.assertEqual(r_usr.status, 200)
            self.assertIn(vuln.FLAG, usr["internal_notes"])
            self.assertTrue(SENSITIVE_FIELDS.issubset(set(usr.keys())))
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_api_enforces_dto_and_disables_openapi_in_prod(self) -> None:
        patch = load_module("lab04_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.create_handler("production"))
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            for doc_path in ("/openapi.json", "/docs", "/redoc"):
                conn.request("GET", doc_path)
                r = conn.getresponse()
                r.read()
                self.assertEqual(r.status, 404)

            conn.request("GET", "/api/v1/users/2")
            r_usr = conn.getresponse()
            usr = json.loads(r_usr.read().decode("utf-8"))
            self.assertEqual(r_usr.status, 200)
            self.assertEqual(set(usr.keys()), EXPECTED_PUBLIC_KEYS)
            self.assertTrue(set(usr.keys()).isdisjoint(SENSITIVE_FIELDS))
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
