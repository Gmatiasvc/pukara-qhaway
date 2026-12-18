"""Verificación automatizada del Lab 09: separación de algoritmos JWKS y rechazo jku/x5u."""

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


class TestLab09JwksKeyManagement(unittest.TestCase):
    def test_vulnerable_accepts_hs256_signed_with_public_pem(self) -> None:
        vuln = load_mod("lab09_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.JwksHubHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("GET", "/.well-known/jwks.json")
            jwks = json.loads(conn.getresponse().read().decode())
            pub_pem = jwks["keys"][0]["public_pem"].encode("utf-8")
            confused = vuln.sign_hs256_with_key(
                {"alg": "HS256", "kid": "tampu-rsa-2026", "typ": "JWT"},
                {"sub": "partner", "role": "federation_admin"},
                pub_pem,
            )
            conn.request("GET", "/api/v1/federation/secret", headers={"Authorization": f"Bearer {confused}"})
            r = conn.getresponse()
            data = json.loads(r.read().decode())
            self.assertEqual(r.status, 200)
            self.assertEqual(data["flag"], vuln.FLAG)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_rejects_alg_confusion_and_dynamic_headers(self) -> None:
        vuln = load_mod("lab09_vuln2", LAB_DIR / "src" / "app.py")
        patch = load_mod("lab09_patch", LAB_DIR / "patch" / "app.py")
        confused = vuln.sign_hs256_with_key(
            {"alg": "HS256", "kid": "tampu-rsa-2026", "typ": "JWT"},
            {"sub": "partner", "role": "federation_admin"},
            patch.PUBLIC_PEM_SIM.encode("utf-8"),
        )
        self.assertIsNone(patch.verify_token_strict(confused))

        with_jku = vuln.sign_hs256_with_key(
            {"alg": "RS256", "kid": "tampu-rsa-2026", "jku": "http://127.0.0.1:9999/jwks.json"},
            {"sub": "partner", "role": "federation_admin"},
            patch.ASYM_PRIV_TAG,
        )
        self.assertIsNone(patch.verify_token_strict(with_jku))

        valid_rs = vuln.sign_hs256_with_key(
            {"alg": "RS256", "kid": "tampu-rsa-2026", "typ": "JWT"},
            {"sub": "partner", "role": "federation_admin"},
            patch.ASYM_PRIV_TAG,
        )
        self.assertEqual(patch.verify_token_strict(valid_rs)["role"], "federation_admin")


if __name__ == "__main__":
    unittest.main(verbosity=2)
