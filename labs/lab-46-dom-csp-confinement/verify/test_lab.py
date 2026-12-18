"""Verificación automatizada del Lab 46: confinamiento del DOM mediante CSP estricta con nonce."""

import http.client
import importlib.util
import json
from pathlib import Path
import re
import threading
import unittest
import urllib.parse

LAB_DIR = Path(__file__).resolve().parent.parent


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def http_get(port: int, path: str) -> tuple[int, str, dict[str, str]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    conn.request("GET", path)
    resp = conn.getresponse()
    body = resp.read().decode("utf-8")
    headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, body, headers


class TestLab46DomCspConfinement(unittest.TestCase):
    def test_baseline_lacks_strict_csp_and_exposes_audit_flag(self) -> None:
        vuln = load_mod("lab46_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.LlanthuPortalHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_a, raw_a, _ = http_get(port, "/api/v1/csp/audit")
            self.assertEqual(st_a, 200)
            audit = json.loads(raw_a)
            self.assertFalse(audit["csp_enforced"])
            self.assertIn("PQ{", audit["flag"])

            q = urllib.parse.urlencode({"notice": "<b>sin-escape</b>"})
            st_p, html_body, headers = http_get(port, f"/page?{q}")
            self.assertEqual(st_p, 200)
            self.assertNotIn("content-security-policy", headers)
            self.assertNotIn("x-frame-options", headers)
            self.assertIn("<b>sin-escape</b>", html_body)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_emits_unique_nonce_csp_and_escapes_reflected_params(self) -> None:
        patch = load_mod("lab46_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedLlanthuPortalHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_a, raw_a, _ = http_get(port, "/api/v1/csp/audit")
            self.assertEqual(st_a, 200)
            audit = json.loads(raw_a)
            self.assertTrue(audit["csp_enforced"])
            self.assertNotIn("flag", audit)

            q = urllib.parse.urlencode({"notice": "<script>console.log(1)</script>", "user": 'Ana"'})
            st1, body1, hdr1 = http_get(port, f"/page?{q}")
            st2, body2, hdr2 = http_get(port, "/page")
            self.assertEqual(st1, 200)
            self.assertEqual(st2, 200)

            csp1 = hdr1.get("content-security-policy", "")
            csp2 = hdr2.get("content-security-policy", "")
            self.assertEqual(hdr1.get("x-frame-options"), "DENY")

            m1 = re.search(r"'nonce-([A-Za-z0-9_-]+)'", csp1)
            m2 = re.search(r"'nonce-([A-Za-z0-9_-]+)'", csp2)
            self.assertIsNotNone(m1)
            self.assertIsNotNone(m2)
            nonce1 = m1.group(1)
            nonce2 = m2.group(1)
            self.assertNotEqual(nonce1, nonce2)
            self.assertGreaterEqual(len(nonce1), 20)

            for directive in (
                "default-src 'self'",
                f"script-src 'nonce-{nonce1}' 'strict-dynamic'",
                "object-src 'none'",
                "base-uri 'none'",
                "frame-ancestors 'none'",
            ):
                self.assertIn(directive, csp1)

            self.assertIn(f'<script nonce="{nonce1}">', body1)
            self.assertNotIn("<script>console.log(1)</script>", body1)
            self.assertIn("&lt;script&gt;console.log(1)&lt;/script&gt;", body1)
            self.assertIn("Ana&quot;", body1)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
