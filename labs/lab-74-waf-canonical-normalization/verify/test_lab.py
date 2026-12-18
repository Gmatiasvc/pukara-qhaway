"""Verificación automatizada del Lab 74: normalización canónica previa al filtro WAF."""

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


class TestLab74WafCanonicalNormalization(unittest.TestCase):
    def test_baseline_blocks_literal_prefix_and_normalizes_after_waf(self) -> None:
        vuln = load_mod("lab74_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.ChaskiEdgeWAFHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["waf_mode"], "naive-literal-prefix")

            st_ok, res_ok = api_req(
                port,
                "POST",
                "/api/v1/waf/inspect",
                {"request_path": "/api/v1/public/status"},
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["allowed"])
            self.assertEqual(res_ok["backend_canonical_path"], "/api/v1/public/status")

            st_lit, err_lit = api_req(
                port,
                "POST",
                "/api/v1/waf/inspect",
                {"request_path": "/admin"},
            )
            self.assertEqual(st_lit, 403)
            self.assertFalse(err_lit["allowed"])

            # Demuestra desfase: WAF evalúa ruta cruda antes de la normalización del backend
            st_unnorm, res_unnorm = api_req(
                port,
                "POST",
                "/api/v1/waf/inspect",
                {"request_path": "/API/v1/public//status"},
            )
            self.assertEqual(st_unnorm, 200)
            self.assertEqual(res_unnorm["waf_inspected_raw"], "/API/v1/public//status")
            self.assertEqual(res_unnorm["backend_canonical_path"], "/api/v1/public/status")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_bounded_decoding_and_canonical_waf_filtering(self) -> None:
        patch = load_mod("lab74_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedChaskiEdgeWAFHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["waf_mode"], "canonical-decode-normpath-waf")

            # 1. Rutas públicas legítimas normalizan a su forma canónica -> 200
            for raw_path, expected_canonical in (
                ("/api/v1/public/status", "/api/v1/public/status"),
                ("/API/v1/public//docs/Guide.json", "/api/v1/public/docs/guide.json"),
                ("/api/v1/public/%73tatus", "/api/v1/public/status"),
                ("/administrator-docs/overview", "/administrator-docs/overview"),
            ):
                st_ok, res_ok = api_req(
                    port, "POST", "/api/v1/waf/inspect", {"request_path": raw_path}
                )
                self.assertEqual(st_ok, 200, f"Se esperaba 200 para {raw_path}")
                self.assertTrue(res_ok["allowed"])
                self.assertEqual(res_ok["canonical_path"], expected_canonical)

            # 2. Doble codificación porcentual y secuencias malformadas -> 400
            for bad_enc, expected_err in (
                ("/%2561dmin", "double_encoding_rejected"),
                ("/api/%252e%252e/admin", "double_encoding_rejected"),
                ("/%252fadmin", "double_encoding_rejected"),
                ("/api/%2", "malformed_percent_encoding"),
                ("/api/%zz/status", "malformed_percent_encoding"),
                ("/api/v1\\admin", "invalid_request_path_characters"),
                ("/api/v1/%5cadmin", "disallowed_decoded_characters"),
            ):
                st_400, err_400 = api_req(
                    port, "POST", "/api/v1/waf/inspect", {"request_path": bad_enc}
                )
                self.assertEqual(st_400, 400, f"Se esperaba 400 para {bad_enc}")
                self.assertEqual(err_400["error"], expected_err)

            # 3. Todas las formas canónicas equivalentes a prefijos restringidos -> 403
            restricted_variants = (
                "/admin",
                "/ADMIN/users",
                "//admin/panel",
                "/%61dmin/config",
                "/api/v1/public/../../../admin",
                "/api/v1/./%2e%2e/%2e%2e/admin/keys",
                "/internal/metrics",
                "/public/../INTERNAL/secrets",
            )
            for restricted in restricted_variants:
                st_403, err_403 = api_req(
                    port, "POST", "/api/v1/waf/inspect", {"request_path": restricted}
                )
                self.assertEqual(st_403, 403, f"Se esperaba 403 para {restricted}")
                self.assertFalse(err_403["allowed"])
                self.assertEqual(err_403["error"], "waf_restricted_prefix_blocked")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
