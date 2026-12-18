"""Verificación automatizada del Lab 06: sal única scrypt vs SHA-256 sin sal."""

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


class TestLab06CredentialStorage(unittest.TestCase):
    def test_vulnerable_exposes_identical_unsalted_hashes(self) -> None:
        vuln = load_mod("lab06_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.AuthHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("GET", "/api/v1/auth/export-audit")
            users = json.loads(conn.getresponse().read().decode())["users"]
            hashes = {u["username"]: u["password_hash"] for u in users}
            self.assertEqual(hashes["analista"], hashes["svc_audit"])

            conn.request(
                "POST",
                "/api/v1/auth/login",
                body=json.dumps({"username": "svc_audit", "password": "pq_demo_welcome_2026"}),
                headers={"Content-Type": "application/json"},
            )
            tok = json.loads(conn.getresponse().read().decode())["token"]
            conn.request("GET", "/api/v1/audit/secret", headers={"Authorization": f"Bearer {tok}"})
            r_sec = conn.getresponse()
            self.assertEqual(json.loads(r_sec.read().decode())["flag"], vuln.FLAG)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_uses_unique_scrypt_salts_and_blocks_export(self) -> None:
        patch = load_mod("lab06_patch", LAB_DIR / "patch" / "app.py")
        rows = patch.DB.execute("SELECT username, pw_hash FROM users").fetchall()
        hashes = {r["username"]: r["pw_hash"] for r in rows}
        self.assertTrue(hashes["analista"].startswith("scrypt$16384$"))
        self.assertNotEqual(hashes["analista"], hashes["svc_audit"])
        self.assertTrue(patch.verify_password("pq_demo_welcome_2026", hashes["svc_audit"]))
        self.assertFalse(patch.verify_password("wrong", hashes["svc_audit"]))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedAuthHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("GET", "/api/v1/auth/export-audit")
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 404)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
