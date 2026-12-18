"""Verificación automatizada del Lab 05: gobernanza DNS (TSIG/CNAME) e higiene .gitignore."""

import http.client
import importlib.util
import json
from pathlib import Path
import threading
import unittest

LAB_DIR = Path(__file__).resolve().parent.parent


def load_srv():
    spec = importlib.util.spec_from_file_location("lab05_app", LAB_DIR / "src" / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestLab05DnsGitHygiene(unittest.TestCase):
    def test_bind_patch_enforces_tsig_and_removes_retired_cname(self) -> None:
        named_vuln = (LAB_DIR / "src" / "infra" / "dns" / "named.conf").read_text(encoding="utf-8")
        self.assertIn("allow-transfer { any; };", named_vuln)

        named_patch = (LAB_DIR / "patch" / "infra" / "dns" / "named.conf").read_text(encoding="utf-8")
        self.assertNotIn("allow-transfer { any; };", named_patch)
        self.assertIn("allow-transfer { none; };", named_patch)
        self.assertIn('key "tsig-pukara-xfer"', named_patch)

        zone_patch = (LAB_DIR / "patch" / "infra" / "dns" / "db.pukara.local").read_text(encoding="utf-8")
        self.assertNotIn("retired-bucket.cloud-provider.example.", zone_patch)

        gitignore_patch = (LAB_DIR / "patch" / "repo" / ".gitignore").read_text(encoding="utf-8")
        for pat in (".env", ".env.*", "*.pem", "*.key"):
            self.assertIn(pat, gitignore_patch)

    def test_vulnerable_vs_patched_http_endpoints(self) -> None:
        mod = load_srv()
        srv = mod.ThreadingHTTPServer(("127.0.0.1", 0), mod.DnsGovernanceHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            mod.MODE = "vulnerable"
            conn.request("GET", "/dns/axfr?zone=pukara.local")
            r_axfr = conn.getresponse()
            axfr_data = json.loads(r_axfr.read().decode("utf-8"))
            self.assertEqual(r_axfr.status, 200)
            self.assertTrue(any(r["type"] == "CNAME" for r in axfr_data["records"]))

            conn.request("GET", "/api/v1/ops/verify", headers={"X-Ops-Audit-Key": mod.DEMO_AUDIT_KEY})
            r_flag = conn.getresponse()
            flag_data = json.loads(r_flag.read().decode("utf-8"))
            self.assertEqual(r_flag.status, 200)
            self.assertEqual(flag_data["flag"], mod.FLAG)

            mod.MODE = "patched"
            conn.request("GET", "/dns/axfr?zone=pukara.local")
            r_denied = conn.getresponse()
            r_denied.read()
            self.assertEqual(r_denied.status, 403)

            conn.request("GET", "/ops-config/env-backup")
            r_env = conn.getresponse()
            r_env.read()
            self.assertEqual(r_env.status, 404)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
