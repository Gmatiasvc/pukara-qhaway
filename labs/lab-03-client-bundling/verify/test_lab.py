"""Verificación automatizada del Lab 03: Source Maps, secretos VITE_ y patrón BFF."""

import http.client
import importlib.util
import json
from pathlib import Path
import threading
import unittest

LAB_DIR = Path(__file__).resolve().parent.parent


def load_backend():
    spec = importlib.util.spec_from_file_location("lab03_backend", LAB_DIR / "src" / "backend" / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestLab03ClientBundling(unittest.TestCase):
    def test_vulnerable_bundle_exposes_sourcemap_and_internal_key(self) -> None:
        js = (LAB_DIR / "src" / "web" / "assets" / "billing-client.js").read_text(encoding="utf-8")
        self.assertIn("sourceMappingURL=billing-client.js.map", js)
        smap = json.loads((LAB_DIR / "src" / "web" / "assets" / "billing-client.js.map").read_text(encoding="utf-8"))
        self.assertIn("pq_demo_vite_billing_key_7a9c", "\n".join(smap["sourcesContent"]))

    def test_vulnerable_vs_patched_backend_endpoints(self) -> None:
        mod = load_backend()
        srv = mod.ThreadingHTTPServer(("127.0.0.1", 0), mod.BillingHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            mod.MODE = "vulnerable"
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/api/internal/invoices/1001", headers={"X-Internal-Key": "pq_demo_vite_billing_key_7a9c"})
            resp = conn.getresponse()
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 200)
            self.assertEqual(data["internal_audit_flag"], mod.FLAG)

            mod.MODE = "patched"
            conn.request("GET", "/api/internal/invoices/1001", headers={"X-Internal-Key": "pq_demo_vite_billing_key_7a9c"})
            r_patch = conn.getresponse()
            r_patch.read()
            self.assertEqual(r_patch.status, 404)

            conn.request("GET", "/api/bff/accounts/1001/invoices")
            r_unauth = conn.getresponse()
            r_unauth.read()
            self.assertEqual(r_unauth.status, 401)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_frontend_removes_secrets_and_sourcemaps(self) -> None:
        patched_js = (LAB_DIR / "patch" / "billing-client.js").read_text(encoding="utf-8")
        self.assertNotIn("sourceMappingURL=", patched_js)
        self.assertNotIn("pq_demo_vite_", patched_js)
        self.assertIn("/api/bff/accounts/", patched_js)
        nginx_patch = (LAB_DIR / "patch" / "nginx.conf").read_text(encoding="utf-8")
        self.assertIn(r"\.map$", nginx_patch)


if __name__ == "__main__":
    unittest.main(verbosity=2)
