"""Verificación automatizada del Lab 85: adquisición forense solo lectura y orden RFC 3227."""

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


def api_req(port: int, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    raw = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw, headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab85LiveForensicAcquisition(unittest.TestCase):
    def test_baseline_mutates_source_and_skips_custody(self) -> None:
        vuln = load_mod("lab85_vuln", LAB_DIR / "src" / "app.py")

        class Handler(vuln.EvidenceCollectorHandler):
            store = vuln.EvidenceStore()

        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st, res = api_req(port, "POST", "/api/v1/forensics/collect", {"order": ["disk_logs", "volatile_memory"]})
            self.assertEqual(st, 200)
            self.assertGreater(res["source_mutations"], 0)
            self.assertFalse(res["custody_signed"])
            self.assertEqual(res["diag_token"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_readonly_rfc3227_and_hmac_custody(self) -> None:
        patch = load_mod("lab85_patch", LAB_DIR / "patch" / "app.py")

        class Handler(patch.PatchedEvidenceCollectorHandler):
            store = patch.ImmutableEvidenceStore()

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_ro, err_ro = api_req(
                port,
                "POST",
                "/api/v1/forensics/collect",
                {"order": patch.RFC3227_VOLATILITY_ORDER, "read_only_snapshot": False},
            )
            self.assertEqual(st_ro, 422)
            self.assertEqual(err_ro["error"], "readonly_snapshot_required")

            st_ord, err_ord = api_req(
                port,
                "POST",
                "/api/v1/forensics/collect",
                {"order": ["disk_logs", "volatile_memory"], "read_only_snapshot": True},
            )
            self.assertEqual(st_ord, 422)
            self.assertEqual(err_ord["error"], "rfc3227_volatility_order_violation")

            st_ok, ok_data = api_req(
                port,
                "POST",
                "/api/v1/forensics/collect",
                {"order": patch.RFC3227_VOLATILITY_ORDER, "read_only_snapshot": True},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_data["source_mutations"], 0)
            self.assertTrue(ok_data["custody_signed"])
            self.assertTrue(patch.verify_manifest(ok_data))

            st_b, bundle_view = api_req(port, "GET", "/api/v1/forensics/bundle")
            self.assertEqual(st_b, 200)
            self.assertTrue(bundle_view["custody_valid"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
