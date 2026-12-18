"""Verificación automatizada del Lab 64: máquina de estados y prevención de double-free."""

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


class TestLab64DoubleFreePrevention(unittest.TestCase):
    def test_baseline_nominal_alloc_inspect_free(self) -> None:
        vuln = load_mod("lab64_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.ChunkPoolHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["pool_mode"], "unchecked-freelist")

            st_a, alloc = api_req(
                port,
                "POST",
                "/api/v1/pool/alloc",
                {"owner": "worker-1", "purpose": "packet-buf"},
            )
            self.assertEqual(st_a, 201)
            chunk_id = alloc["chunk_id"]

            st_i, insp = api_req(port, "POST", "/api/v1/pool/inspect", {"chunk_id": chunk_id})
            self.assertEqual(st_i, 200)
            self.assertFalse(insp["aliased"])
            self.assertEqual(insp["reserved_metadata"], "<redacted>")

            st_f, free_res = api_req(
                port,
                "POST",
                "/api/v1/pool/free",
                {"chunk_id": chunk_id, "alloc_id": alloc["alloc_id"]},
            )
            self.assertEqual(st_f, 200)
            self.assertTrue(free_res["freed"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_state_machine_and_rejects_double_free(self) -> None:
        patch = load_mod("lab64_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedChunkPoolHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["pool_mode"], "state-machine-quarantine-guard")

            # 1. Liberar un bloque en estado FREED (no asignado) -> 409 Conflict
            st_unalloc, err_unalloc = api_req(
                port, "POST", "/api/v1/pool/free", {"chunk_id": "chunk-0"}
            )
            self.assertEqual(st_unalloc, 409)
            self.assertEqual(err_unalloc["error"], "double_free_or_unallocated_chunk")
            self.assertEqual(err_unalloc["state"], patch.STATE_FREED)

            # 2. Asignar chunk-0 -> ALLOCATED, liberar -> QUARANTINED
            st_a1, a1 = api_req(port, "POST", "/api/v1/pool/alloc", {"owner": "svc-a", "purpose": "ring"})
            self.assertEqual(st_a1, 201)
            self.assertEqual(a1["state"], patch.STATE_ALLOCATED)
            cid0 = a1["chunk_id"]

            st_f1, f1 = api_req(port, "POST", "/api/v1/pool/free", {"chunk_id": cid0})
            self.assertEqual(st_f1, 200)
            self.assertEqual(f1["state"], patch.STATE_QUARANTINED)

            # 3. Liberación duplicada mientras está QUARANTINED -> 409 Conflict
            st_df_q, err_df_q = api_req(port, "POST", "/api/v1/pool/free", {"chunk_id": cid0})
            self.assertEqual(st_df_q, 409)
            self.assertEqual(err_df_q["state"], patch.STATE_QUARANTINED)

            # 4. Otro ciclo alloc/free drena cid0 de cuarentena a FREED
            _, a2 = api_req(port, "POST", "/api/v1/pool/alloc", {"owner": "svc-b", "purpose": "queue"})
            _, _ = api_req(port, "POST", "/api/v1/pool/free", {"chunk_id": a2["chunk_id"]})

            st_ins0, ins0 = api_req(port, "POST", "/api/v1/pool/inspect", {"chunk_id": cid0})
            self.assertEqual(st_ins0, 200)
            self.assertEqual(ins0["state"], patch.STATE_FREED)
            self.assertTrue(ins0["in_freelist"])

            # Liberación duplicada mientras está FREED -> 409 Conflict
            st_df_f, err_df_f = api_req(port, "POST", "/api/v1/pool/free", {"chunk_id": cid0})
            self.assertEqual(st_df_f, 409)
            self.assertEqual(err_df_f["state"], patch.STATE_FREED)

            # 5. Prueba de concurrencia con Lock: dos liberaciones simultáneas sobre el mismo bloque
            _, a3 = api_req(port, "POST", "/api/v1/pool/alloc", {"owner": "svc-c", "purpose": "concurrent"})
            barrier = threading.Barrier(2)
            results: list[int] = []
            res_lock = threading.Lock()

            def worker_free() -> None:
                barrier.wait()
                status, _ = api_req(port, "POST", "/api/v1/pool/free", {"chunk_id": a3["chunk_id"]})
                with res_lock:
                    results.append(status)

            threads = [threading.Thread(target=worker_free) for _ in range(2)]
            for th in threads:
                th.start()
            for th in threads:
                th.join()

            self.assertEqual(sorted(results), [200, 409])

            # 6. Verificar invariantes globales del pool (sin alias en freelist ni secretos)
            st_sum, summary = api_req(port, "POST", "/api/v1/pool/inspect", {})
            self.assertEqual(st_sum, 200)
            self.assertTrue(summary["freelist_unique"])
            self.assertFalse(summary["aliased"])
            self.assertNotIn("reserved_canary", json.dumps(summary))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
