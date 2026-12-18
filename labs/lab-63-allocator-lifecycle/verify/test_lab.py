"""Verificación automatizada del Lab 63: ciclo de vida generacional y borrado determinista."""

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


class TestLab63AllocatorLifecycle(unittest.TestCase):
    def test_baseline_nominal_alloc_read_free(self) -> None:
        vuln = load_mod("lab63_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.ArenaTrackerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["lifecycle_mode"], "unversioned-slot-reuse")

            st_a, alloc = api_req(
                port,
                "POST",
                "/api/v1/arena/alloc",
                {"owner": "worker-a", "data": "nominal-payload"},
            )
            self.assertEqual(st_a, 201)
            handle = alloc["handle"]

            st_r, read_res = api_req(port, "GET", f"/api/v1/arena/read?handle={handle}")
            self.assertEqual(st_r, 200)
            self.assertEqual(read_res["data"], "nominal-payload")

            st_f, free_res = api_req(port, "POST", "/api/v1/arena/free", {"handle": handle})
            self.assertEqual(st_f, 200)
            self.assertTrue(free_res["freed"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_generational_handles_wipe_and_410(self) -> None:
        patch = load_mod("lab63_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedArenaTrackerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["lifecycle_mode"], "generational-wipe-guard")

            # 1. Asignación y lectura nominal con manejador generacional
            st_a1, alloc1 = api_req(
                port,
                "POST",
                "/api/v1/arena/alloc",
                {"owner": "tenant-1", "data": "buffer-alpha"},
            )
            self.assertEqual(st_a1, 201)
            self.assertEqual(alloc1["slot_id"], 0)
            self.assertEqual(alloc1["generation"], 1)
            handle_gen1 = alloc1["handle"]

            st_r1, read1 = api_req(port, "GET", f"/api/v1/arena/read?handle={handle_gen1}")
            self.assertEqual(st_r1, 200)
            self.assertEqual(read1["data"], "buffer-alpha")

            # 2. Liberación limpia memoria e incrementa generación
            st_f1, free1 = api_req(port, "POST", "/api/v1/arena/free", {"handle": handle_gen1})
            self.assertEqual(st_f1, 200)
            self.assertTrue(free1["wiped"])
            self.assertEqual(free1["next_generation"], 2)
            self.assertIsNone(patch.SLOTS[0]["data"])
            self.assertEqual(patch.SLOTS[0]["generation"], 2)

            # 3. Lectura o liberación posterior con generación vencida devuelve 410 Gone
            st_stale_r, err_stale_r = api_req(port, "GET", f"/api/v1/arena/read?handle={handle_gen1}")
            self.assertEqual(st_stale_r, 410)
            self.assertEqual(err_stale_r["error"], "stale_generation_handle")

            st_stale_f, err_stale_f = api_req(port, "POST", "/api/v1/arena/free", {"handle": handle_gen1})
            self.assertEqual(st_stale_f, 410)
            self.assertEqual(err_stale_f["error"], "stale_generation_handle")

            # Lectura con generación nueva pero ranura aún libre también devuelve 410 Gone
            st_unalloc, err_unalloc = api_req(port, "GET", "/api/v1/arena/read?slot_id=0&generation=2")
            self.assertEqual(st_unalloc, 410)
            self.assertEqual(err_unalloc["error"], "slot_not_allocated")

            # 4. Reasignación de la misma ranura: manejador antiguo sigue rechazado con 410
            st_a2, alloc2 = api_req(
                port,
                "POST",
                "/api/v1/arena/alloc",
                {"owner": "tenant-2", "data": "buffer-beta"},
            )
            self.assertEqual(st_a2, 201)
            self.assertEqual(alloc2["slot_id"], 0)
            self.assertEqual(alloc2["generation"], 2)

            st_stale_after, err_after = api_req(port, "GET", f"/api/v1/arena/read?handle={handle_gen1}")
            self.assertEqual(st_stale_after, 410)
            self.assertEqual(err_after["error"], "stale_generation_handle")

            st_r2, read2 = api_req(port, "GET", f"/api/v1/arena/read?handle={alloc2['handle']}")
            self.assertEqual(st_r2, 200)
            self.assertEqual(read2["data"], "buffer-beta")

            # 5. Formato inválido de manejador devuelve 400
            st_bad, err_bad = api_req(port, "GET", "/api/v1/arena/read?handle=slot-0")
            self.assertEqual(st_bad, 400)
            self.assertEqual(err_bad["error"], "invalid_handle_format")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
