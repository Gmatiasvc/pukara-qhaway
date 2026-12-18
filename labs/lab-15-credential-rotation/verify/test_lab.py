"""Verificación automatizada del Lab 15: rotación por key_id y revocación inmediata."""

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


class TestLab15CredentialRotation(unittest.TestCase):
    def test_vulnerable_accepts_unversioned_legacy_key(self) -> None:
        vuln = load_mod("lab15_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.MeshAuthHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("GET", "/api/v1/auth/rotation-status")
            st = json.loads(conn.getresponse().read().decode())
            self.assertFalse(st["versioned_keys"])

            conn.request("GET", "/api/v1/service/flag", headers={"Authorization": f"Bearer {vuln.LEGACY_STATIC_KEY}"})
            r = conn.getresponse()
            body = json.loads(r.read().decode())
            self.assertEqual(r.status, 200)
            self.assertEqual(body["flag"], vuln.FLAG)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_versioned_keyring_and_revocation(self) -> None:
        patch = load_mod("lab15_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.verify_versioned_key("k-2024-legacy", "pq_demo_urqu_legacy_2024"), (False, "key_revoked"))
        self.assertEqual(patch.verify_versioned_key("k-2026-01", "pq_demo_urqu_grace_2026_01"), (True, "grace"))
        self.assertEqual(patch.verify_versioned_key("k-2026-02", "pq_demo_urqu_active_2026_02"), (True, "active"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
