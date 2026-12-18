"""Verificación automatizada del Lab 39: deserialización declarativa estricta."""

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


def api_req(port: int, method: str, path: str, body: object = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    headers = {"Content-Type": "application/json"}
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab39DeclarativeDeserialization(unittest.TestCase):
    def test_baseline_imports_preference_and_exposes_factory_registry(self) -> None:
        vuln = load_mod("lab39_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.ConfigSyncHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_s, schema = api_req(port, "GET", "/api/v1/config/schema")
            self.assertEqual(st_s, 200)
            self.assertIn("preference", schema["registered_factories"])
            self.assertGreater(len(schema["registered_factories"]), 1)

            st_ok, ok_data = api_req(
                port,
                "POST",
                "/api/v1/config/import",
                {"type": "preference", "key": "theme", "value": "dark"},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_data["status"], "imported")
            self.assertEqual(ok_data["key"], "theme")

            st_unk, _ = api_req(port, "POST", "/api/v1/config/import", {"type": "<conceptual_placeholder>"})
            self.assertEqual(st_unk, 400)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_strict_preference_schema_only(self) -> None:
        patch = load_mod("lab39_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FACTORIES"))
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedConfigSyncHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_ok, ok_data = api_req(
                port,
                "POST",
                "/api/v1/config/import",
                {"type": "preference", "key": "locale", "value": "es-PE"},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_data["validation"], "strict-declarative-schema")

            for invalid_payload in (
                {"type": "<conceptual_placeholder>", "key": "a", "value": "b"},
                {"type": "preference", "key": 123, "value": "b"},
                {"type": "preference", "key": "a", "value": True},
                {"type": "preference", "key": "a", "value": "b", "extra": "x"},
                ["preference", "a", "b"],
            ):
                st_bad, _ = api_req(port, "POST", "/api/v1/config/import", invalid_payload)
                self.assertEqual(st_bad, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
