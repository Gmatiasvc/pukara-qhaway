"""Verificación automatizada del Lab 14: vinculación AAD/EncryptionContext en sobres KMS."""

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


class TestLab14KmsEnvelope(unittest.TestCase):
    def test_vulnerable_allows_cross_tenant_envelope_transplant(self) -> None:
        vuln = load_mod("lab14_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.EnvelopeKmsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("GET", "/api/v1/docs/envelopes")
            docs = json.loads(conn.getresponse().read().decode())["envelopes"]
            admin_env = next(d for d in docs if d["doc_id"] == "doc-flag")["envelope"]

            conn.request(
                "POST",
                "/api/v1/docs/decrypt",
                body=json.dumps({"envelope": admin_env}),
                headers={"Content-Type": "application/json", "X-Tenant": "analista"},
            )
            r = conn.getresponse()
            res = json.loads(r.read().decode())
            self.assertEqual(r.status, 200)
            self.assertEqual(res["plaintext"], vuln.FLAG)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_rejects_transplanted_envelope_with_wrong_aad(self) -> None:
        patch = load_mod("lab14_patch", LAB_DIR / "patch" / "app.py")
        admin_env = patch.STORED_DOCS[1]["envelope"]
        self.assertIsNone(patch.unseal_with_aad(admin_env, "analista", "doc-flag"))
        self.assertIsNone(patch.unseal_with_aad(admin_env, "analista", "doc-public"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedEnvelopeKmsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request(
                "POST",
                "/api/v1/docs/decrypt",
                body=json.dumps({"doc_id": "doc-flag", "envelope": admin_env}),
                headers={"Content-Type": "application/json", "X-Tenant": "analista"},
            )
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 403)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
