"""Verificación automatizada del Lab 16: validación estricta X.509 (RFC 5280)."""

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


class TestLab16X509Chain(unittest.TestCase):
    def test_vulnerable_accepts_leaf_as_ca_and_forged_san(self) -> None:
        vuln = load_mod("lab16_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.X509Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            forged_chain = [{"subject": "spoof", "issuer": "leaf", "san": "admin.chimpuy.local", "is_ca": False, "not_after": int(time.time()) + 600, "sig": "deadbeef"}]
            conn.request("POST", "/api/v1/tls/verify-cert", body=json.dumps({"chain": forged_chain}), headers={"Content-Type": "application/json"})
            r = conn.getresponse()
            data = json.loads(r.read().decode())
            self.assertEqual(r.status, 200)
            self.assertEqual(data["flag"], vuln.FLAG)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_ca_constraints_signatures_and_san(self) -> None:
        patch = load_mod("lab16_patch", LAB_DIR / "patch" / "app.py")
        now = int(time.time())
        bad_inter = patch.sign_cert({"subject": "Chimpuy Intermediate CA", "issuer": "Chimpuy Root CA", "san": "ica", "is_ca": False, "key_usage": ["digitalSignature"], "not_after": now + 600}, patch.ROOT_KEY)
        leaf = patch.sign_cert({"subject": "admin", "issuer": "Chimpuy Intermediate CA", "san": "admin.chimpuy.local", "is_ca": False, "key_usage": ["digitalSignature"], "not_after": now + 600}, patch.INTER_KEY)
        self.assertEqual(patch.verify_chain_rfc5280([leaf, bad_inter], "admin.chimpuy.local"), (False, "issuer_missing_ca_basic_constraints"))

        good_inter = patch.sign_cert({"subject": "Chimpuy Intermediate CA", "issuer": "Chimpuy Root CA", "san": "ica", "is_ca": True, "key_usage": ["keyCertSign"], "not_after": now + 600}, patch.ROOT_KEY)
        good_leaf = patch.sign_cert({"subject": "admin", "issuer": "Chimpuy Intermediate CA", "san": "admin.chimpuy.local", "is_ca": False, "key_usage": ["digitalSignature"], "not_after": now + 600}, patch.INTER_KEY)
        self.assertEqual(patch.verify_chain_rfc5280([good_leaf, good_inter], "admin.chimpuy.local"), (True, "ok"))
        self.assertEqual(patch.verify_chain_rfc5280([good_leaf, good_inter], "other.local"), (False, "san_mismatch"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
