"""Verificación automatizada del Lab 58: análisis estático de flujo con ast.NodeVisitor."""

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


class TestLab58StaticDataflowAnalysis(unittest.TestCase):
    def test_baseline_approves_nominal_syntax_only_artifact(self) -> None:
        vuln = load_mod("lab58_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.SastGateHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["analysis_mode"], "syntax-only")

            st_ok, scan_res = api_req(
                port,
                "POST",
                "/api/v1/sast/scan",
                {
                    "artifact_id": "nominal-service",
                    "source": "def compute_total(a, b):\n    return a + b\n",
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(scan_res["approved"])

            st_sum, summary = api_req(port, "GET", "/api/v1/release/summary")
            self.assertEqual(st_sum, 200)
            self.assertFalse(summary["permissive_release"])
            self.assertNotIn("release_token", summary)

            st_syn, syn_err = api_req(
                port,
                "POST",
                "/api/v1/sast/scan",
                {"source": "def broken(: pass"},
            )
            self.assertEqual(st_syn, 400)
            self.assertEqual(syn_err["error"], "syntax_error")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_ast_taint_tracking_and_sanitizer_requirement(self) -> None:
        patch = load_mod("lab58_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedSastGateHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["analysis_mode"], "ast-taint-dataflow-guard")

            # 1. Código nominal sanitizado explícitamente debe aprobarse (200)
            sanitized_sources = [
                (
                    "sanitized-query",
                    "def handler():\n"
                    "    raw = get_param('q')\n"
                    "    clean = sanitize_param(raw)\n"
                    "    return run_query(clean)\n",
                ),
                (
                    "sanitized-inline",
                    "def render_view(user_input):\n"
                    "    return render_raw(sanitize_param(user_input))\n",
                ),
                (
                    "sanitized-branches",
                    "def branch_safe(flag):\n"
                    "    raw = get_param('k')\n"
                    "    if flag:\n"
                    "        val = sanitize_param(raw)\n"
                    "    else:\n"
                    "        val = 'default'\n"
                    "    return run_query(val)\n",
                ),
            ]
            for art_id, src in sanitized_sources:
                st_ok, res_ok = api_req(
                    port,
                    "POST",
                    "/api/v1/sast/scan",
                    {"artifact_id": art_id, "source": src},
                )
                self.assertEqual(st_ok, 200, msg=f"Falló {art_id}: {res_ok}")
                self.assertTrue(res_ok["approved"])
                self.assertEqual(res_ok["findings"], [])

            # 2. Flujos contaminados sin sanitizar deben bloquearse con 422
            unsanitized_sources = [
                (
                    "direct-user-input",
                    "def handle(user_input):\n    return run_query(user_input)\n",
                    "run_query",
                ),
                (
                    "propagated-fstring",
                    "def search():\n"
                    "    term = get_param('term')\n"
                    "    stmt = f'SELECT * FROM items WHERE name = {term}'\n"
                    "    return run_query(stmt)\n",
                    "run_query",
                ),
                (
                    "render-raw-sink",
                    "def preview():\n"
                    "    val = get_param('bio').strip()\n"
                    "    return render_raw(val)\n",
                    "render_raw",
                ),
                (
                    "partial-branch-sanitize",
                    "def partial(cond):\n"
                    "    val = get_param('id')\n"
                    "    if cond:\n"
                    "        val = sanitize_param(val)\n"
                    "    return run_query(val)\n",
                    "run_query",
                ),
                (
                    "helper-return-taint",
                    "def read_source():\n"
                    "    return get_param('k')\n"
                    "def exec_sink():\n"
                    "    q = read_source()\n"
                    "    return run_query(q)\n",
                    "run_query",
                ),
            ]
            for art_id, src, expected_sink in unsanitized_sources:
                st_blk, res_blk = api_req(
                    port,
                    "POST",
                    "/api/v1/sast/scan",
                    {"artifact_id": art_id, "source": src},
                )
                self.assertEqual(st_blk, 422, msg=f"No bloqueó {art_id}: {res_blk}")
                self.assertFalse(res_blk["approved"])
                self.assertTrue(res_blk["blocked"])
                self.assertEqual(res_blk["error"], "unsanitized_dataflow_detected")
                self.assertEqual(res_blk["findings"][0]["sink"], expected_sink)

            # 3. Resumen de liberación sin secretos ni artefactos bloqueados
            st_sum, summary = api_req(port, "GET", "/api/v1/release/summary")
            self.assertEqual(st_sum, 200)
            self.assertEqual(summary["blocked_count"], len(unsanitized_sources))
            approved_ids = {item["artifact_id"] for item in summary["approved_artifacts"]}
            self.assertIn("sanitized-query", approved_ids)
            self.assertNotIn("direct-user-input", approved_ids)
            self.assertNotIn("PQ{", json.dumps(summary))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
