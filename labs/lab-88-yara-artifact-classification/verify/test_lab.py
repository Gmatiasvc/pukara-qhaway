"""Verificación automatizada del Lab 88: clasificación estructural tipo YARA."""

import base64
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


class TestLab88YaraArtifactClassification(unittest.TestCase):
    def test_baseline_trusts_extension_without_byte_inspection(self) -> None:
        vuln = load_mod("lab88_vuln", LAB_DIR / "src" / "app.py")

        class Handler(vuln.ArtifactScannerHandler):
            scanner = vuln.NaiveExtensionScanner()

        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            disguised = b"PQ_ANOMALY_TAG UNVERIFIED_BLOB_V1"
            st, res = api_req(
                port,
                "POST",
                "/api/v1/scanner/classify",
                {"filename": "notes.txt", "data_b64": base64.b64encode(disguised).decode("ascii")},
            )
            self.assertEqual(st, 200)
            self.assertEqual(res["verdict"], "clean_by_extension")
            self.assertFalse(res["content_inspected"])
            self.assertEqual(res["diag_flag"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_detects_yara_indicators_and_header_mismatches(self) -> None:
        patch = load_mod("lab88_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedArtifactScannerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            valid_txt = base64.b64encode(b"Pukara Qhaway audit summary 2026\n").decode("ascii")
            st_ok, ok_res = api_req(port, "POST", "/api/v1/scanner/classify", {"filename": "report.txt", "data_b64": valid_txt})
            self.assertEqual(st_ok, 200)
            self.assertTrue(ok_res["clean"])

            valid_png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x01" * 32).decode("ascii")
            st_png, png_res = api_req(port, "POST", "/api/v1/scanner/classify", {"filename": "diagram.png", "data_b64": valid_png})
            self.assertEqual(st_png, 200)
            self.assertTrue(png_res["clean"])

            flagged_markers = base64.b64encode(b"PQ_ANOMALY_TAG UNVERIFIED_BLOB_V1").decode("ascii")
            st_m, m_res = api_req(port, "POST", "/api/v1/scanner/classify", {"filename": "notes.txt", "data_b64": flagged_markers})
            self.assertEqual(st_m, 422)
            self.assertEqual(m_res["detail"]["rule"], "Anomalous_Disguised_Artifact")

            fake_png = base64.b64encode(b"plain text claiming to be png").decode("ascii")
            st_h, h_res = api_req(port, "POST", "/api/v1/scanner/classify", {"filename": "fake.png", "data_b64": fake_png})
            self.assertEqual(st_h, 422)
            self.assertEqual(h_res["detail"]["rule"], "Header_Mismatch")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
