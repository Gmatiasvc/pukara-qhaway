"""Verificación automatizada del Lab 17: OCSP Stapling fail-closed y configuración Nginx."""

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


class TestLab17OcspRevocation(unittest.TestCase):
    def test_nginx_patch_enforces_stapling_and_proxy_verify(self) -> None:
        cfg = (LAB_DIR / "patch" / "nginx-tls-revocation.conf").read_text(encoding="utf-8")
        self.assertIn("ssl_stapling_verify on;", cfg)
        self.assertIn("proxy_ssl_verify on;", cfg)
        self.assertIn("ssl_trusted_certificate", cfg)

    def test_vulnerable_fail_open_vs_patched_fail_closed(self) -> None:
        vuln = load_mod("lab17_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.OcspHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("POST", "/api/v1/pki/vault", body=json.dumps({"cert_serial": "REV-2026-09", "ocsp_staple": None}), headers={"Content-Type": "application/json"})
            r = conn.getresponse()
            self.assertEqual(json.loads(r.read().decode())["flag"], vuln.FLAG)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

        patch = load_mod("lab17_patch", LAB_DIR / "patch" / "app.py")
        now = int(time.time())
        self.assertEqual(patch.verify_ocsp_fail_closed("REV-2026-09", None, now)[0], False)
        self.assertEqual(patch.verify_ocsp_fail_closed("CERT-2026-01", None, now), (False, "missing_ocsp_staple"))
        expired_staple = patch.sign_ocsp_staple("CERT-2026-01", "good", now - 10)
        self.assertEqual(patch.verify_ocsp_fail_closed("CERT-2026-01", expired_staple, now), (False, "ocsp_staple_expired"))
        valid_staple = patch.sign_ocsp_staple("CERT-2026-01", "good", now + 600)
        self.assertEqual(patch.verify_ocsp_fail_closed("CERT-2026-01", valid_staple, now), (True, "ok"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
