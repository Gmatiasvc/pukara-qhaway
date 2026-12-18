"""Verificación automatizada del Lab 43: límites de longitud y validación lineal O(n) de regex."""

import http.client
import importlib.util
import json
from pathlib import Path
import threading
import time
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


class TestLab43RegexComplexityBounds(unittest.TestCase):
    def test_baseline_validates_nominal_patterns_and_reports_healthy_status(self) -> None:
        vuln = load_mod("lab43_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.PachaValidatorHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["engine_mode"], "unbounded-regex-backtracking-sim")

            st_ok, res_ok = api_req(
                port,
                "POST",
                "/api/v1/validate/pattern",
                {"pattern": "^[a-z0-9_-]+$", "text": "chaski-worker-01"},
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["matched"])
            self.assertEqual(res_ok["complexity"], "O(n)")

            st_st, status = api_req(port, "GET", "/api/v1/validate/status")
            self.assertEqual(st_st, 200)
            self.assertFalse(status["budget_exceeded"])
            self.assertNotIn("internal_diag", status)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_length_64_rejects_nested_quantifiers_and_runs_linear_nfa(self) -> None:
        patch = load_mod("lab43_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))
        self.assertEqual(patch.MAX_INPUT_LENGTH, 64)

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedPachaValidatorHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]

            # 1. Rechaza longitud > 64 y acepta longitud exacta == 64
            st_long, err_long = api_req(
                port,
                "POST",
                "/api/v1/validate/pattern",
                {"pattern": "^[a-z]+$", "text": "a" * 65},
            )
            self.assertEqual(st_long, 400)
            self.assertEqual(err_long["error"], "input_too_long")

            st_64, res_64 = api_req(
                port,
                "POST",
                "/api/v1/validate/pattern",
                {"pattern": "^[a-z]+$", "text": "a" * 64},
            )
            self.assertEqual(st_64, 200)
            self.assertTrue(res_64["matched"])
            self.assertEqual(res_64["complexity"], "O(n)")
            self.assertEqual(res_64["steps"], 65)

            # 2. Rechaza cuantificadores anidados, alternancias repetidas, retro-referencias y lookarounds
            unsafe_patterns = (
                "(a+)+",
                "(a*)*",
                "([a-z]+)+",
                "(a{1,5})+",
                "(a|aa)+",
                "(a|b)+",
                "a++",
                "(a)\\1",
                "(?=a)a+",
                "a{1,100}",
                "a" * 65,
            )
            for bad_pat in unsafe_patterns:
                st_bad, err_bad = api_req(
                    port,
                    "POST",
                    "/api/v1/validate/pattern",
                    {"pattern": bad_pat, "text": "aaaa"},
                )
                self.assertEqual(st_bad, 400, f"Patrón inseguro debería rechazarse: {bad_pat}")
                self.assertEqual(err_bad["error"], "unsafe_or_invalid_pattern")

            # 3. Evalúa patrones lineales deterministas en tiempo O(n) y baja latencia
            linear_cases = (
                ("^[a-z0-9_-]+$", "chaski-node-09", True),
                ("^order-[0-9]{1,8}$", "order-123456", True),
                ("^order-[0-9]{1,8}$", "order-123456789", False),
                ("^(prod|staging)-[a-z]{2,8}$", "prod-lima", True),
                ("^(prod|staging)-[a-z]{2,8}$", "dev-lima", False),
                (r"^\d{4}-\d{2}-\d{2}$", "2026-12-18", True),
            )
            t0 = time.monotonic()
            for pat, txt, expected_match in linear_cases:
                st_ok, res_ok = api_req(
                    port,
                    "POST",
                    "/api/v1/validate/pattern",
                    {"pattern": pat, "text": txt},
                )
                self.assertEqual(st_ok, 200)
                self.assertEqual(res_ok["matched"], expected_match)
                self.assertEqual(res_ok["engine"], "thompson-nfa-linear")
                self.assertEqual(res_ok["steps"], len(txt) + 1)
            self.assertLess(time.monotonic() - t0, 1.0)

            # 4. Status no expone flags ni diagnósticos internos
            st_status, status = api_req(port, "GET", "/api/v1/validate/status")
            self.assertEqual(st_status, 200)
            self.assertEqual(status["status"], "ok")
            self.assertNotIn("internal_diag", status)
            self.assertNotIn("flag", status)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
