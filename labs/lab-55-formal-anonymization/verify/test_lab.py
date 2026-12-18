"""Verificación automatizada del Lab 55: anonimización formal (k-anonimato y l-diversidad)."""

from collections import defaultdict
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


def api_req(port: int, method: str, path: str) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    conn.request(method, path)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab55FormalAnonymization(unittest.TestCase):
    def test_baseline_exposes_exact_quasi_identifiers_and_singleton(self) -> None:
        vuln = load_mod("lab55_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.OpenStatsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st, data = api_req(port, "GET", "/api/v1/dataset/export")
            self.assertEqual(st, 200)
            rows = data["rows"]

            classes = defaultdict(list)
            for row in rows:
                self.assertIn("zip_code", row)
                self.assertIn("exact_age", row)
                classes[(row["zip_code"], row["exact_age"], row["role"])].append(row["condition"])

            singletons = [vals for vals in classes.values() if len(vals) == 1]
            self.assertGreaterEqual(len(singletons), 1)
            self.assertIn(vuln.FLAG, [row["condition"] for row in rows])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_generalization_k3_l2_and_suppression(self) -> None:
        patch = load_mod("lab55_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.K_MIN, 3)
        self.assertEqual(patch.L_MIN, 2)

        # Verificar que el validador de invariantes rechaza violaciones explícitas
        with self.assertRaises(ValueError):
            patch.verify_anonymization_invariants(
                [{"zip_prefix": "150**", "age_band": "40-49", "role": "dir", "condition": "a"}]
            )
        with self.assertRaises(ValueError):
            patch.verify_anonymization_invariants(
                [
                    {"zip_prefix": "080**", "age_band": "40-49", "role": "op", "condition": "igual"},
                    {"zip_prefix": "080**", "age_band": "40-49", "role": "op", "condition": "igual"},
                    {"zip_prefix": "080**", "age_band": "40-49", "role": "op", "condition": "igual"},
                ]
            )
        with self.assertRaises(ValueError):
            patch.verify_anonymization_invariants(
                [{"zip_code": "15001", "zip_prefix": "150**", "age_band": "20-29", "role": "a", "condition": "x"}]
            )

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedOpenStatsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["anonymization_mode"], "k3-l2-generalized-suppressed")

            st_e, export = api_req(port, "GET", "/api/v1/dataset/export")
            self.assertEqual(st_e, 200)
            rows = export["rows"]
            self.assertEqual(export["count"], len(rows))
            self.assertEqual(export["suppressed_count"], 6)
            self.assertGreaterEqual(export["min_observed_k"], 3)
            self.assertGreaterEqual(export["min_observed_l"], 2)

            classes = defaultdict(list)
            for row in rows:
                self.assertNotIn("zip_code", row)
                self.assertNotIn("exact_age", row)
                self.assertRegex(row["zip_prefix"], r"^\d{3}\*\*$")
                self.assertRegex(row["age_band"], r"^\d+-\d+$")
                classes[(row["zip_prefix"], row["age_band"], row["role"])].append(row["condition"])

            self.assertEqual(len(classes), 3)
            for key, conditions in classes.items():
                self.assertGreaterEqual(len(conditions), 3, msg=f"Clase bajo k=3: {key}")
                self.assertGreaterEqual(len(set(conditions)), 2, msg=f"Clase bajo l=2: {key}")

            exported_roles = {row["role"] for row in rows}
            self.assertNotIn("director_general", exported_roles)
            self.assertNotIn("auditor", exported_roles)
            self.assertNotIn("operador", exported_roles)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
