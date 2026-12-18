"""Verificación automatizada del Lab 35: canonicalización y frontera de rutas."""

import http.client
import importlib.util
import json
from pathlib import Path
import threading
import unittest
from urllib.parse import quote

LAB_DIR = Path(__file__).resolve().parent.parent


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def api_get(port: int, path: str) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    conn.request("GET", path)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab35PathCanonicalization(unittest.TestCase):
    def test_baseline_reads_public_report_and_initializes_directories(self) -> None:
        vuln = load_mod("lab35_vuln", LAB_DIR / "src" / "app.py")
        self.assertTrue(vuln.PUBLIC_DIR.is_dir())
        self.assertTrue(vuln.PRIVATE_DIR.is_dir())
        self.assertTrue((vuln.PUBLIC_DIR / "q1_summary.txt").is_file())
        self.assertTrue((vuln.PRIVATE_DIR / "vault_ref.txt").is_file())

        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.QuipuReportsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_get(port, "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["path_mode"], "unconfined-concat")

            st_ok, ok_data = api_get(port, "/api/v1/reports/read?file=q1_summary.txt")
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_data["mode"], "concatenated-path")
            self.assertIn("Quipu Reports", ok_data["content"])

            st_miss, _ = api_get(port, "/api/v1/reports/read")
            self.assertEqual(st_miss, 400)

            st_nf, _ = api_get(port, "/api/v1/reports/read?file=missing_report.txt")
            self.assertEqual(st_nf, 404)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_strict_filename_and_canonical_boundary(self) -> None:
        patch = load_mod("lab35_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))
        self.assertTrue(patch.PUBLIC_DIR.is_dir())
        self.assertTrue(patch.PRIVATE_DIR.is_dir())

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedQuipuReportsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        outside_target = patch.BASE_DIR / "outside_benign.txt"
        symlink_probe = patch.PUBLIC_DIR / "symlink_probe.txt"
        try:
            port = srv.server_address[1]
            st_h, health = api_get(port, "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["path_mode"], "canonicalized-boundary")

            st_ok, ok_data = api_get(port, "/api/v1/reports/read?file=q1_summary.txt")
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_data["mode"], "canonicalized-boundary")
            self.assertIn("Quipu Reports", ok_data["content"])

            st_miss, _ = api_get(port, "/api/v1/reports/read")
            self.assertEqual(st_miss, 400)

            st_dup, _ = api_get(port, "/api/v1/reports/read?file=q1_summary.txt&file=other.txt")
            self.assertEqual(st_dup, 400)

            for bad_file in (
                "q1_summary.json",
                "sub/q1_summary.txt",
                "<conceptual_placeholder>",
                "../other.txt",
                "../../other.txt",
                "/etc/passwd",
                ".txt",
                "q1_summary.txt\n",
                "q1_summary.txt\x00.txt",
            ):
                st_bad, _ = api_get(port, f"/api/v1/reports/read?file={quote(bad_file, safe='')}")
                self.assertIn(st_bad, (400, 403))

            st_nf, _ = api_get(port, "/api/v1/reports/read?file=nonexistent_q2.txt")
            self.assertEqual(st_nf, 404)

            outside_target.write_text("benign outside content\n", encoding="utf-8")
            symlink_probe.symlink_to(outside_target)
            st_sym, err_sym = api_get(port, "/api/v1/reports/read?file=symlink_probe.txt")
            self.assertEqual(st_sym, 403)
            self.assertEqual(err_sym["error"], "path_outside_public_boundary")
        finally:
            if symlink_probe.is_symlink() or symlink_probe.exists():
                symlink_probe.unlink()
            if outside_target.exists():
                outside_target.unlink()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
