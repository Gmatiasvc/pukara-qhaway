"""Verificación automatizada del Lab 08: rechazo de alg:none, exp/iss/aud y JTI."""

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


class TestLab08JwtValidation(unittest.TestCase):
    def test_vulnerable_accepts_alg_none_admin_token(self) -> None:
        vuln = load_mod("lab08_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.JwtGatewayHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            h = vuln.b64u_encode(b'{"alg":"none","typ":"JWT"}')
            p = vuln.b64u_encode(b'{"sub":"analista","role":"admin"}')
            conn.request("GET", "/api/v1/admin/vault", headers={"Authorization": f"Bearer {h}.{p}."})
            r = conn.getresponse()
            data = json.loads(r.read().decode())
            self.assertEqual(r.status, 200)
            self.assertEqual(data["flag"], vuln.FLAG)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_rejects_alg_none_and_expired_or_wrong_claims(self) -> None:
        patch = load_mod("lab08_patch", LAB_DIR / "patch" / "app.py")
        h_none = patch.b64u_encode(b'{"alg":"none","typ":"JWT"}')
        p_admin = patch.b64u_encode(b'{"sub":"analista","role":"admin"}')
        self.assertIsNone(patch.verify_jwt_strict(f"{h_none}.{p_admin}."))

        now = int(time.time())
        expired = patch.sign_hs256({"sub": "x", "role": "admin", "iss": "sayri-auth", "aud": "sayri-api", "jti": "j1", "exp": now - 10})
        self.assertIsNone(patch.verify_jwt_strict(expired))

        valid_admin = patch.sign_hs256({"sub": "sec", "role": "admin", "iss": "sayri-auth", "aud": "sayri-api", "jti": "j2", "exp": now + 300})
        self.assertEqual(patch.verify_jwt_strict(valid_admin)["role"], "admin")
        patch.REVOKED_JTIS.add("j2")
        self.assertIsNone(patch.verify_jwt_strict(valid_admin))


if __name__ == "__main__":
    unittest.main(verbosity=2)
