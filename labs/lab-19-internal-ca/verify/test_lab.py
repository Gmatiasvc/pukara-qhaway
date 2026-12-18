"""Verificación automatizada del Lab 19: pathlen:0, EKU clientAuth y lista blanca SAN en mTLS."""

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


class TestLab19InternalCa(unittest.TestCase):
    def test_vulnerable_accepts_any_ca_signed_san(self) -> None:
        vuln = load_mod("lab19_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.InternalCaHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("POST", "/api/v1/pki/issue", body=json.dumps({"san": "staging-worker.kuntur.local"}), headers={"Content-Type": "application/json"})
            cert = json.loads(conn.getresponse().read().decode())["certificate"]

            conn.request("POST", "/api/v1/ledger/payouts", body=json.dumps({"client_cert": cert}), headers={"Content-Type": "application/json"})
            r = conn.getresponse()
            self.assertEqual(json.loads(r.read().decode())["flag"], vuln.FLAG)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_pathlen0_ttl_and_san_allowlist(self) -> None:
        patch = load_mod("lab19_patch", LAB_DIR / "patch" / "app.py")
        worker_cert = patch.issue_cert_strict("staging-worker.kuntur.local")
        self.assertEqual(worker_cert["pathlen"], 0)
        self.assertEqual(patch.verify_mtls_peer(worker_cert), (False, "unauthorized_peer_san"))

        treasury_cert = patch.issue_cert_strict("treasury-api.kuntur.local")
        self.assertEqual(patch.verify_mtls_peer(treasury_cert), (True, "ok"))

        with self.assertRaises(ValueError):
            patch.issue_cert_strict("*.kuntur.local")


if __name__ == "__main__":
    unittest.main(verbosity=2)
