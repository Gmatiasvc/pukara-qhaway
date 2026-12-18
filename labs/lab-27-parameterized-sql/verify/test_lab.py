"""Verificación automatizada del Lab 27: consultas parametrizadas en SQL."""

import http.client
import importlib.util
import inspect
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


class TestLab27ParameterizedSQL(unittest.TestCase):
    def test_baseline_serves_nominal_catalog_and_string_format_mode(self) -> None:
        vuln = load_mod("lab27_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.QollqaCatalogHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_get(port, "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["service"], "qollqa-catalog")
            self.assertEqual(health["query_mode"], "string-format")

            st_root, root_info = api_get(port, "/")
            self.assertEqual(st_root, 200)
            self.assertIn("textiles", root_info["categories"])

            st_ok, ok_data = api_get(port, "/api/v1/products?category=textiles")
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_data["query_mode"], "string-format")
            self.assertEqual(ok_data["count"], 2)
            self.assertEqual([item["name"] for item in ok_data["items"]], ["Poncho de Alpaca", "Chullo Tradicional"])

            st_priv, priv_data = api_get(port, "/api/v1/products?category=interno")
            self.assertEqual(st_priv, 200)
            self.assertEqual(priv_data["count"], 0)

            st_miss, miss_data = api_get(port, "/api/v1/products")
            self.assertEqual(st_miss, 400)
            self.assertEqual(miss_data["error"], "missing_category")

            with vuln.DB_LOCK:
                row = vuln.DB_CONN.execute(
                    "SELECT val FROM service_metadata WHERE key = ?",
                    ("flag",),
                ).fetchone()
            self.assertEqual(row, (vuln.FLAG,))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_category_regex_and_parameterized_binding(self) -> None:
        patch = load_mod("lab27_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.CATEGORY_RE.pattern, r"^[a-z0-9_-]{1,32}$")
        self.assertFalse(hasattr(patch, "FLAG"))
        query_src = inspect.getsource(patch.query_products)
        self.assertIn("WHERE public = 1 AND category = ?", query_src)

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedQollqaCatalogHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_get(port, "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["service"], "qollqa-catalog")
            self.assertEqual(health["query_mode"], "parameterized-binding")

            st_ok, ok_data = api_get(port, "/api/v1/products?category=textiles")
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_data["query_mode"], "parameterized-binding")
            self.assertEqual(ok_data["count"], 2)

            st_empty, empty_data = api_get(port, "/api/v1/products?category=cat_01-nuevo")
            self.assertEqual(st_empty, 200)
            self.assertEqual(empty_data["count"], 0)
            self.assertEqual(empty_data["items"], [])

            st_priv, priv_data = api_get(port, "/api/v1/products?category=interno")
            self.assertEqual(st_priv, 200)
            self.assertEqual(priv_data["count"], 0)

            st_miss, err_miss = api_get(port, "/api/v1/products")
            self.assertEqual(st_miss, 400)
            self.assertEqual(err_miss["error"], "missing_category")

            for bad_category in (
                "",
                "TEXTILES",
                "textiles\n",
                "categoria con espacios",
                "cat.punto",
                "cat!",
                "a" * 33,
            ):
                st_bad, err_bad = api_get(port, f"/api/v1/products?category={quote(bad_category, safe='')}")
                self.assertEqual(st_bad, 400, f"Expected 400 for category={bad_category!r}")
                self.assertEqual(err_bad["error"], "invalid_category_format")

            with self.assertRaises(ValueError):
                patch.query_products(patch.DB_CONN, patch.DB_LOCK, "INVALIDO!")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
