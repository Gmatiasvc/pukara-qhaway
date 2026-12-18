"""Verificación automatizada del Lab 65: dimensionamiento con aritmética verificada."""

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
    headers = {"Content-Type": "application/json"}
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab65CheckedIntegerSizing(unittest.TestCase):
    def test_baseline_nominal_allocate_and_status(self) -> None:
        vuln = load_mod("lab65_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.BufferSizerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["arithmetic_mode"], "unchecked-uint32-wrap")

            st_a, alloc = api_req(
                port, "POST", "/api/v1/buffer/allocate", {"count": 32, "item_size": 64}
            )
            self.assertEqual(st_a, 201)
            self.assertEqual(alloc["alloc_size"], 2048)
            self.assertTrue(alloc["consistent"])

            st_s, status = api_req(port, "GET", "/api/v1/buffer/status")
            self.assertEqual(st_s, 200)
            self.assertEqual(status["integrity_state"], "consistent")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_positive_integers_and_checked_bounds(self) -> None:
        patch = load_mod("lab65_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedBufferSizerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["arithmetic_mode"], "checked-arbitrary-int-sizing")

            # 1. Asignación nominal dentro de MAX_BUFFER_BYTES
            st_ok, ok = api_req(
                port, "POST", "/api/v1/buffer/allocate", {"count": 128, "item_size": 256}
            )
            self.assertEqual(st_ok, 201)
            self.assertEqual(ok["alloc_size"], 32768)
            self.assertTrue(ok["consistent"])

            # 2. Rechazar valores no positivos (<= 0) -> 400
            for bad_dims in (
                {"count": 0, "item_size": 16},
                {"count": -4, "item_size": 16},
                {"count": 4, "item_size": 0},
                {"count": 4, "item_size": -8},
            ):
                st_np, err_np = api_req(port, "POST", "/api/v1/buffer/allocate", bad_dims)
                self.assertEqual(st_np, 400)
                self.assertEqual(err_np["error"], "non_positive_dimension")

            # 3. Rechazar booleanos o tipos no enteros -> 400
            for bad_types in (
                {"count": True, "item_size": 16},
                {"count": 16, "item_size": False},
                {"count": "16", "item_size": 8},
                {"count": 16.5, "item_size": 8},
            ):
                st_tp, err_tp = api_req(port, "POST", "/api/v1/buffer/allocate", bad_types)
                self.assertEqual(st_tp, 400)
                self.assertEqual(err_tp["error"], "invalid_integer_parameter")

            # 4. Rechazar multiplicaciones que exceden MAX_BUFFER_BYTES o cruzarían 2^32 / 2^64 -> 400
            for oversized in (
                {"count": patch.MAX_BUFFER_BYTES // 4 + 1, "item_size": 4},
                {"count": 1 << 30, "item_size": 4},
                {"count": 1 << 62, "item_size": 8},
                {"count": 1, "item_size": patch.MAX_BUFFER_BYTES + 1},
            ):
                st_ov, err_ov = api_req(port, "POST", "/api/v1/buffer/allocate", oversized)
                self.assertEqual(st_ov, 400)
                self.assertEqual(err_ov["error"], "buffer_size_exceeds_limit")

            # 5. Estado final limpio, sin reservas inconsistentes ni marcadores filtrados
            st_s, status = api_req(port, "GET", "/api/v1/buffer/status")
            self.assertEqual(st_s, 200)
            self.assertEqual(status["integrity_state"], "consistent")
            self.assertEqual(status["allocation_count"], 1)
            self.assertNotIn("diagnostic_trailer", status)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
