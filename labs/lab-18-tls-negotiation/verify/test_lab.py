"""Verificación automatizada del Lab 18: TLS 1.3 exclusivo, forward secrecy y HSTS."""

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


class TestLab18TlsNegotiation(unittest.TestCase):
    def test_nginx_patch_requires_tls13_and_hsts(self) -> None:
        cfg = (LAB_DIR / "patch" / "nginx-tls-transport.conf").read_text(encoding="utf-8")
        self.assertIn("ssl_protocols TLSv1.3;", cfg)
        self.assertNotIn("TLSv1.1", cfg)
        self.assertIn("Strict-Transport-Security", cfg)

    def test_vulnerable_accepts_tls10_downgrade_vs_patched_rejects(self) -> None:
        vuln = load_mod("lab18_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.TlsEdgeHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("POST", "/api/v1/edge/negotiate", body=json.dumps({"protocol": "TLSv1.0", "cipher": "TLS_RSA_WITH_AES_128_CBC_SHA"}), headers={"Content-Type": "application/json"})
            r = conn.getresponse()
            self.assertIsNone(r.getheader("Strict-Transport-Security"))
            self.assertEqual(json.loads(r.read().decode())["flag"], vuln.FLAG)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

        patch = load_mod("lab18_patch", LAB_DIR / "patch" / "app.py")
        srv2 = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedTlsEdgeHandler)
        t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
        t2.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv2.server_address[1], timeout=3)
            conn.request("POST", "/api/v1/edge/negotiate", body=json.dumps({"protocol": "TLSv1.0", "cipher": "TLS_RSA_WITH_AES_128_CBC_SHA"}), headers={"Content-Type": "application/json"})
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 403)
            self.assertIn("max-age=31536000", r.getheader("Strict-Transport-Security", ""))
            conn.close()
        finally:
            srv2.shutdown()
            srv2.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
