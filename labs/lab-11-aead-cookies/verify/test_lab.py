"""Verificación automatizada del Lab 11: cookies AEAD (Encrypt-then-MAC + AAD + sin oráculo)."""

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


class TestLab11AeadCookies(unittest.TestCase):
    def test_vulnerable_accepts_unsigned_admin_cookie(self) -> None:
        vuln = load_mod("lab11_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.CookieHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            forged = vuln.b64u_encode(b'{"user":"guest","role":"admin"}')
            conn.request("GET", "/api/v1/admin/discounts", headers={"Cookie": f"qori_prefs={forged}"})
            r = conn.getresponse()
            data = json.loads(r.read().decode())
            self.assertEqual(r.status, 200)
            self.assertEqual(data["flag"], vuln.FLAG)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_rejects_tampering_and_wrong_aad_uniformly(self) -> None:
        patch = load_mod("lab11_patch", LAB_DIR / "patch" / "app.py")
        tok = patch.seal_cookie({"user": "guest", "role": "admin"})
        self.assertEqual(patch.unseal_cookie(tok)["role"], "admin")
        self.assertIsNone(patch.unseal_cookie(tok, aad=b"other_cookie"))
        tampered = tok[:-2] + ("A" if tok[-2] != "A" else "B") + tok[-1]
        self.assertIsNone(patch.unseal_cookie(tampered))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedCookieHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            for bad_val in ("!!!bad", tampered):
                conn.request("GET", "/api/v1/admin/discounts", headers={"Cookie": f"__Host-qori_prefs={bad_val}"})
                r = conn.getresponse()
                body = json.loads(r.read().decode())
                self.assertEqual(r.status, 401)
                self.assertEqual(body["error"], "invalid_session_cookie")
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
