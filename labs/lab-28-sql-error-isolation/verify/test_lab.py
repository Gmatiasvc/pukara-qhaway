"""Verificación automatizada del Lab 28: aislamiento de errores en motores relacionales."""

import http.client
import importlib.util
import inspect
import json
from pathlib import Path
import sqlite3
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


class TestLab28SqlErrorIsolation(unittest.TestCase):
    def test_baseline_lookup_and_verbose_sqlite_error(self) -> None:
        vuln = load_mod("lab28_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.MayuInventoryHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_get(port, "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["service"], "mayu-inventory")
            self.assertEqual(health["error_mode"], "verbose-sqlite-trace")

            st_ok, ok_data = api_get(port, "/api/v1/items/lookup?sku=MAYU-100")
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_data, {"sku": "MAYU-100", "stock": 42, "found": True})

            st_nf, nf_data = api_get(port, "/api/v1/items/lookup?sku=NO-EXISTE-99")
            self.assertEqual(st_nf, 404)
            self.assertEqual(nf_data["error"], "sku_not_found")

            st_miss, miss_data = api_get(port, "/api/v1/items/lookup")
            self.assertEqual(st_miss, 400)
            self.assertEqual(miss_data["error"], "missing_sku")
        finally:
            srv.shutdown()
            srv.server_close()

        # Simula fallo interno sqlite3.Error sin usar cadenas ofensivas
        empty_conn = sqlite3.connect(":memory:", check_same_thread=False)

        class BrokenBaselineHandler(vuln.MayuInventoryHandler):
            db_conn = empty_conn
            db_lock = threading.Lock()

        err_srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), BrokenBaselineHandler)
        err_t = threading.Thread(target=err_srv.serve_forever, daemon=True)
        err_t.start()
        try:
            err_port = err_srv.server_address[1]
            st_err, err_data = api_get(err_port, "/api/v1/items/lookup?sku=MAYU-100")
            self.assertEqual(st_err, 500)
            self.assertIn("sqlite_error", err_data)
            self.assertIn("raw_sql", err_data)
            self.assertEqual(err_data["debug_flag"], vuln.FLAG)
        finally:
            err_srv.shutdown()
            err_srv.server_close()
            empty_conn.close()

    def test_patched_enforces_sku_regex_parameterized_query_and_opaque_errors(self) -> None:
        patch = load_mod("lab28_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.SKU_RE.pattern, r"^[A-Z0-9-]{3,24}$")
        self.assertFalse(hasattr(patch, "FLAG"))
        lookup_src = inspect.getsource(patch.lookup_item)
        self.assertIn("WHERE sku = ?", lookup_src)

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedMayuInventoryHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_get(port, "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["service"], "mayu-inventory")
            self.assertEqual(health["error_mode"], "opaque-isolated")

            st_ok, ok_data = api_get(port, "/api/v1/items/lookup?sku=MAYU-100")
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_data, {"sku": "MAYU-100", "stock": 42, "found": True})

            st_nf, nf_data = api_get(port, "/api/v1/items/lookup?sku=NOEXISTE-99")
            self.assertEqual(st_nf, 404)
            self.assertEqual(nf_data, {"error": "sku_not_found"})

            st_miss, miss_data = api_get(port, "/api/v1/items/lookup")
            self.assertEqual(st_miss, 400)
            self.assertEqual(miss_data["error"], "missing_sku")

            for bad_sku in (
                "",
                "AB",
                "A" * 25,
                "mayu-100",
                "MAYU-100\n",
                "MAYU 100",
                "MAYU_100",
                "MAYU.100",
            ):
                st_bad, err_bad = api_get(port, f"/api/v1/items/lookup?sku={quote(bad_sku, safe='')}")
                self.assertEqual(st_bad, 400, f"Expected 400 for sku={bad_sku!r}")
                self.assertEqual(err_bad["error"], "invalid_sku_format")

            with self.assertRaises(ValueError):
                patch.lookup_item(patch.DB_CONN, patch.DB_LOCK, "mayu-invalid")
        finally:
            srv.shutdown()
            srv.server_close()

        # Simula fallo interno SQLite y verifica respuesta opaca sin fuga de esquema ni SQL
        empty_conn = sqlite3.connect(":memory:", check_same_thread=False)

        class BrokenPatchedHandler(patch.PatchedMayuInventoryHandler):
            db_conn = empty_conn
            db_lock = threading.Lock()

        err_srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), BrokenPatchedHandler)
        err_t = threading.Thread(target=err_srv.serve_forever, daemon=True)
        err_t.start()
        try:
            err_port = err_srv.server_address[1]
            st_err, err_data = api_get(err_port, "/api/v1/items/lookup?sku=MAYU-100")
            self.assertEqual(st_err, 500)
            self.assertEqual(set(err_data.keys()), {"error", "trace_id"})
            self.assertEqual(err_data["error"], "storage_unavailable")
            self.assertIsInstance(err_data["trace_id"], str)
            self.assertGreaterEqual(len(err_data["trace_id"]), 8)

            serialized = json.dumps(err_data).lower()
            for leaked_token in ("items", "sqlite", "select", "where", "no such table", "debug_flag", "pq{"):
                self.assertNotIn(leaked_token, serialized)
        finally:
            err_srv.shutdown()
            err_srv.server_close()
            empty_conn.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
