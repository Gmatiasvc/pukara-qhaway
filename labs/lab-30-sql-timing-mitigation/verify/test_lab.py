"""Verificación automatizada del Lab 30: mitigación de canales temporales SQL."""

import http.client
import importlib.util
import json
from pathlib import Path
import sqlite3
import threading
import time
import unittest
from urllib.parse import quote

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


class TestLab30SqlTimingMitigation(unittest.TestCase):
    def test_baseline_lookup_reports_elapsed_ms_and_registers_compute_weight(self) -> None:
        vuln = load_mod("lab30_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.SuyayAuditHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["timing_mode"], "unparameterized-with-compute-weight")

            st_ok, found = api_req(port, "GET", "/api/v1/records/lookup?ref=AUD-100")
            self.assertEqual(st_ok, 200)
            self.assertTrue(found["found"])
            self.assertEqual(found["record"], {"ref": "AUD-100", "label": "quarterly-review"})
            self.assertIsInstance(found["elapsed_ms"], float)

            st_miss, missing = api_req(port, "GET", "/api/v1/records/lookup?ref=AUD-404")
            self.assertEqual(st_miss, 200)
            self.assertFalse(missing["found"])
            self.assertIsNone(missing["record"])
            self.assertIsInstance(missing["elapsed_ms"], float)

            # Verifica que COMPUTE_WEIGHT está registrada y aplica pausa acotada hasta 40 ms
            t0 = time.perf_counter()
            with vuln.DB_LOCK:
                val = vuln.DB.execute("SELECT COMPUTE_WEIGHT(25)").fetchone()[0]
                clamped = vuln.DB.execute("SELECT COMPUTE_WEIGHT(250)").fetchone()[0]
            elapsed_s = time.perf_counter() - t0
            self.assertEqual(val, 25)
            self.assertEqual(clamped, 40)
            self.assertGreaterEqual(elapsed_s, 0.05)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_omits_sleep_validates_ref_and_bounds_vm_opcodes(self) -> None:
        patch = load_mod("lab30_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.REF_RE.pattern, r"^[A-Z0-9-]{3,24}$")
        self.assertFalse(hasattr(patch, "compute_weight"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedSuyayAuditHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["timing_mode"], "parameterized-opcode-bounded")

            # Verifica que COMPUTE_WEIGHT no existe en la conexión SQLite endurecida
            with patch.DB_LOCK:
                patch.LIMITER.reset()
                with self.assertRaises(sqlite3.OperationalError):
                    patch.DB.execute("SELECT COMPUTE_WEIGHT(10)").fetchone()

            # Rechaza referencias inválidas que incumplen ^[A-Z0-9-]{3,24}$
            st_missing, _ = api_req(port, "GET", "/api/v1/records/lookup")
            self.assertEqual(st_missing, 400)

            invalid_refs = [
                "",
                "A1",
                "A" * 25,
                "aud-100",
                "AUD_100",
                "AUD 100",
                "AUD-100\n",
                "<conceptual_placeholder>",
            ]
            for bad_ref in invalid_refs:
                st_bad, err = api_req(port, "GET", f"/api/v1/records/lookup?ref={quote(bad_ref)}")
                self.assertEqual(st_bad, 400, f"Expected 400 for {bad_ref!r}, got {st_bad}: {err}")
                self.assertEqual(err["error"], "invalid_ref")

            # Rechaza parámetros ref duplicados (HPP)
            st_dup, _ = api_req(port, "GET", "/api/v1/records/lookup?ref=AUD-100&ref=AUD-200")
            self.assertEqual(st_dup, 400)

            # Búsqueda nominal parametrizada sin telemetría elapsed_ms
            st_ok, ok_data = api_req(port, "GET", "/api/v1/records/lookup?ref=AUD-100")
            self.assertEqual(st_ok, 200)
            self.assertTrue(ok_data["found"])
            self.assertEqual(ok_data["record"], {"ref": "AUD-100", "label": "quarterly-review"})
            self.assertEqual(ok_data["policy"], "parameterized-opcode-bounded")
            self.assertNotIn("elapsed_ms", ok_data)

            st_miss, miss_data = api_req(port, "GET", "/api/v1/records/lookup?ref=AUD-404")
            self.assertEqual(st_miss, 200)
            self.assertFalse(miss_data["found"])
            self.assertIsNone(miss_data["record"])
            self.assertNotIn("elapsed_ms", miss_data)

            # Verifica que set_progress_handler interrumpe consultas sobre el presupuesto de opcodes VM
            with patch.DB_LOCK:
                patch.LIMITER.reset()
                with self.assertRaises(sqlite3.OperationalError) as ctx:
                    patch.DB.execute(
                        "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 500) "
                        "SELECT count(*) FROM cnt"
                    ).fetchone()
                self.assertIn("interrupted", str(ctx.exception).lower())

            # Tras la interrupción, la siguiente consulta nominal reinicia el presupuesto y funciona
            st_after, after_data = api_req(port, "GET", "/api/v1/records/lookup?ref=AUD-200")
            self.assertEqual(st_after, 200)
            self.assertTrue(after_data["found"])
            self.assertEqual(after_data["record"]["ref"], "AUD-200")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
