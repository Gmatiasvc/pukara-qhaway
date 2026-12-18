"""Verificación automatizada del Lab 07: scrypt + dummy work + hmac.compare_digest."""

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


class TestLab07MemoryHardKdf(unittest.TestCase):
    def test_vulnerable_leaks_user_enumeration_and_prefix_channel(self) -> None:
        vuln = load_mod("lab07_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.VaultHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("POST", "/api/v1/auth/login", body=json.dumps({"username": "no_such", "password": "x"}), headers={"Content-Type": "application/json"})
            r1 = json.loads(conn.getresponse().read().decode())["error"]
            conn.request("POST", "/api/v1/auth/login", body=json.dumps({"username": "vault_admin", "password": "x"}), headers={"Content-Type": "application/json"})
            r2 = json.loads(conn.getresponse().read().decode())["error"]
            self.assertNotEqual(r1, r2)

            conn.request("POST", "/api/v1/vault/recovery", body=json.dumps({"username": "vault_admin", "code": "PQ7-0000"}), headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.getheader("X-Prefix-Matched"), "4")

            conn.request("POST", "/api/v1/vault/recovery", body=json.dumps({"username": "vault_admin", "code": vuln.RECOVERY_CODE}), headers={"Content-Type": "application/json"})
            r_ok = json.loads(conn.getresponse().read().decode())
            self.assertEqual(r_ok["flag"], vuln.FLAG)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_eliminates_enumeration_and_prefix_telemetry(self) -> None:
        patch = load_mod("lab07_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedVaultHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
            conn.request("POST", "/api/v1/auth/login", body=json.dumps({"username": "no_such", "password": "x"}), headers={"Content-Type": "application/json"})
            e1 = json.loads(conn.getresponse().read().decode())["error"]
            conn.request("POST", "/api/v1/auth/login", body=json.dumps({"username": "vault_admin", "password": "x"}), headers={"Content-Type": "application/json"})
            e2 = json.loads(conn.getresponse().read().decode())["error"]
            self.assertEqual(e1, e2)

            conn.request("POST", "/api/v1/vault/recovery", body=json.dumps({"username": "vault_admin", "code": "PQ7-0000"}), headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            resp.read()
            self.assertIsNone(resp.getheader("X-Prefix-Matched"))
            self.assertEqual(resp.status, 401)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
