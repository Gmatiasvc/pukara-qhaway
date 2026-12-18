"""Verificación automatizada del Lab 60: cota de búfer y canary con hmac.compare_digest."""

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


class TestLab60StackMemoryIntegrity(unittest.TestCase):
    def test_baseline_nominal_write_and_diag(self) -> None:
        vuln = load_mod("lab60_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.FrameModelHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["stack_mode"], "unbounded-no-canary-check")

            st_w, wr = api_req(port, "POST", "/api/v1/stack/write", {"data": "nominal-123"})
            self.assertEqual(st_w, 200)
            self.assertEqual(wr["written"], 11)
            self.assertEqual(wr["control_slot"], "user")

            st_d, diag = api_req(port, "GET", "/api/v1/stack/diag")
            self.assertEqual(st_d, 200)
            self.assertEqual(diag["privilege"], "standard")
            self.assertNotIn("diag_token", diag)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_bounds_random_canary_and_compare_digest(self) -> None:
        patch = load_mod("lab60_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.BUFFER_CAPACITY, 16)

        # Dos instancias independientes deben generar canaries aleatorios distintos
        m1 = patch.ProtectedFrameModel()
        m2 = patch.ProtectedFrameModel()
        self.assertEqual(len(m1.slots), 18)
        self.assertNotEqual(m1._expected_canary, m2._expected_canary)

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedFrameModelHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["stack_mode"], "bounded-random-canary-guard")

            # 1. Escrituras dentro de cota (0..16) exitosas
            for sample in ("", "alpha", "A" * 16):
                st_ok, res_ok = api_req(port, "POST", "/api/v1/stack/write", {"data": sample})
                self.assertEqual(st_ok, 200)
                self.assertEqual(res_ok["written"], len(sample))
                self.assertEqual(res_ok["control_slot"], "user")
                self.assertTrue(res_ok["canary_verified"])

            # 2. Exceder cota de 16 caracteres debe rechazarse con 400
            for oversized in ("B" * 17, "C" * 32):
                st_oob, err_oob = api_req(port, "POST", "/api/v1/stack/write", {"data": oversized})
                self.assertEqual(st_oob, 400)
                self.assertEqual(err_oob["error"], "buffer_bounds_exceeded")

            # 3. Transición válida permitida vs transición elevada rechazada
            st_tr_ok, tr_ok = api_req(
                port, "POST", "/api/v1/stack/transition", {"target_state": "inspect"}
            )
            self.assertEqual(st_tr_ok, 200)
            self.assertEqual(tr_ok["control_slot"], "inspect")

            st_tr_bad, tr_bad = api_req(
                port, "POST", "/api/v1/stack/transition", {"target_state": "admin"}
            )
            self.assertEqual(st_tr_bad, 403)
            self.assertEqual(tr_bad["error"], "disallowed_control_transition")

            # 4. Alterar el canary en memoria debe bloquear escritura, transición y diagnóstico (403)
            model = patch._get_model(srv)
            with model.lock:
                model.slots[patch.CANARY_INDEX] = "corrupted_canary_value"

            st_w_403, err_w = api_req(port, "POST", "/api/v1/stack/write", {"data": "safe"})
            self.assertEqual(st_w_403, 403)
            self.assertEqual(err_w["error"], "stack_canary_mismatch")

            st_t_403, err_t = api_req(
                port, "POST", "/api/v1/stack/transition", {"target_state": "user"}
            )
            self.assertEqual(st_t_403, 403)
            self.assertEqual(err_t["error"], "stack_canary_mismatch")

            st_d_403, err_d = api_req(port, "GET", "/api/v1/stack/diag")
            self.assertEqual(st_d_403, 403)
            self.assertEqual(err_d["error"], "stack_canary_mismatch")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
