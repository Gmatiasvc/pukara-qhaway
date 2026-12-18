"""Verificación automatizada del Lab 10: sesiones CSPRNG, prefijo __Host- y rotación."""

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


class TestLab10SessionEntropy(unittest.TestCase):
    def test_vulnerable_issues_predictable_seq_and_fixes_session(self) -> None:
        vuln = load_mod("lab10_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.SessionHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("GET", "/api/v1/session/init")
            sid = json.loads(conn.getresponse().read().decode())["session_id"]
            self.assertTrue(sid.startswith("SID-00010"))

            conn.request("GET", "/api/v1/admin/panel", headers={"Cookie": "session_id=SID-0001001"})
            admin_resp = json.loads(conn.getresponse().read().decode())
            self.assertEqual(admin_resp["flag"], vuln.FLAG)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_rotates_high_entropy_host_cookie(self) -> None:
        patch = load_mod("lab10_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedSessionHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("GET", "/api/v1/session/init")
            r_init = conn.getresponse()
            r_init.read()
            c_init = r_init.getheader("Set-Cookie", "")
            self.assertIn("__Host-sid=", c_init)
            self.assertIn("HttpOnly", c_init)
            self.assertIn("SameSite=Lax", c_init)
            old_sid = c_init.split("__Host-sid=")[1].split(";")[0]
            self.assertGreaterEqual(len(old_sid), 40)

            conn.request(
                "POST",
                "/api/v1/auth/login",
                body=json.dumps({"username": "analista", "password": "pq_demo_chakana_2026"}),
                headers={"Content-Type": "application/json", "Cookie": f"__Host-sid={old_sid}"},
            )
            r_log = conn.getresponse()
            r_log.read()
            new_sid = r_log.getheader("Set-Cookie", "").split("__Host-sid=")[1].split(";")[0]
            self.assertNotEqual(old_sid, new_sid)
            self.assertNotIn(old_sid, patch.SESSIONS)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
