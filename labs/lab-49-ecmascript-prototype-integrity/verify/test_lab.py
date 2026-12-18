"""Verificación automatizada del Lab 49: integridad de prototipos y bloqueo de claves reservadas."""

import http.client
import importlib.util
import json
from pathlib import Path
import threading
from types import MappingProxyType
import unittest

LAB_DIR = Path(__file__).resolve().parent.parent


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def api_req(port: int, method: str, path: str, body: object = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    headers = {"Content-Type": "application/json"}
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab49EcmascriptPrototypeIntegrity(unittest.TestCase):
    def test_baseline_mutates_shared_prototype_and_unlocks_admin_status(self) -> None:
        vuln = load_mod("lab49_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.KunturConfigMergerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_before, before = api_req(port, "GET", "/api/v1/admin/status")
            self.assertEqual(st_before, 403)
            self.assertFalse(before["is_admin"])

            st_merge, merged = api_req(
                port,
                "POST",
                "/api/v1/preferences/merge",
                {"__proto__": {"is_admin": True}, "theme": "dark"},
            )
            self.assertEqual(st_merge, 200)
            self.assertEqual(merged["merged"]["theme"], "dark")

            st_after, after = api_req(port, "GET", "/api/v1/admin/status")
            self.assertEqual(st_after, 200)
            self.assertTrue(after["is_admin"])
            self.assertIn("PQ{", after["flag"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_blocks_forbidden_keys_at_all_depths_and_keeps_immutable_defaults(self) -> None:
        patch = load_mod("lab49_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.FORBIDDEN_KEYS, {"__proto__", "constructor", "prototype"})
        self.assertFalse(hasattr(patch, "DEFAULT_PROTOTYPE"))
        self.assertIsInstance(patch.IMMUTABLE_DEFAULTS, MappingProxyType)
        with self.assertRaises(TypeError):
            patch.IMMUTABLE_DEFAULTS["is_admin"] = True

        frozen_res = patch.merge_preferences_safe({"theme": "contrast"})
        self.assertIsInstance(frozen_res, MappingProxyType)

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedKunturConfigMergerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            # Nominal merge works and does not leak to other requests or defaults
            st_ok, ok_data = api_req(
                port,
                "POST",
                "/api/v1/preferences/merge",
                {"theme": "dark", "ui": {"density": "compact"}},
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(ok_data["prototype_guard"])
            self.assertEqual(ok_data["merged"]["theme"], "dark")
            self.assertEqual(ok_data["merged"]["ui"]["density"], "compact")

            # Subsequent request keeps original immutable defaults
            st_ok2, ok_data2 = api_req(port, "POST", "/api/v1/preferences/merge", {})
            self.assertEqual(st_ok2, 200)
            self.assertEqual(ok_data2["merged"]["theme"], "light")
            self.assertEqual(ok_data2["merged"]["ui"]["density"], "comfortable")

            # Forbidden keys rejected at top-level, nested dict, and list items
            for bad_payload in (
                {"__proto__": {"is_admin": True}},
                {"constructor": {"prototype": {"is_admin": True}}},
                {"prototype": {"role": "admin"}},
                {"nested": {"deep": {"__proto__": {"is_admin": True}}}},
                {"nested": {"constructor": "x"}},
                {"items": [{"prototype": {"is_admin": True}}]},
                ["not-an-object"],
            ):
                st_bad, _ = api_req(port, "POST", "/api/v1/preferences/merge", bad_payload)
                self.assertEqual(st_bad, 400)

            st_adm, adm = api_req(port, "GET", "/api/v1/admin/status")
            self.assertEqual(st_adm, 403)
            self.assertFalse(adm["is_admin"])
            self.assertNotIn("flag", adm)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
