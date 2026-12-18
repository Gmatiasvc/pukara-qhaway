"""Verificación automatizada del Lab 89: arquitectura endurecida de servicios API."""

import http.client
import importlib.util
import inspect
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


def api_req(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=req_headers)
    resp = conn.getresponse()
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, resp_headers, data


class TestLab89HardenedAPIArchitecture(unittest.TestCase):
    def test_baseline_allows_missing_tenant_filter_and_exposes_internal_dto_fields(self) -> None:
        vuln = load_mod("lab89_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.AmachayCoreAPIHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, hdr_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["security_mode"], "unhardened-baseline")
            self.assertNotIn("x-content-type-options", hdr_h)

            # Consulta nominal acotada a tenant-alpha
            st_ok, _, ok_data = api_req(
                port,
                "POST",
                "/api/v1/projects/search",
                {"query": "PRJ-ALPHA", "tenant_id": "tenant-alpha"},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_data["count"], 2)

            # Sin filtro por tenant_id expone el proyecto privado con internal_notes=FLAG
            st_cross, _, cross_data = api_req(
                port,
                "POST",
                "/api/v1/projects/search",
                {"query": "PRJ-VAULT", "include_internal": True},
            )
            self.assertEqual(st_cross, 200)
            self.assertEqual(cross_data["count"], 1)
            self.assertEqual(cross_data["items"][0]["tenant_id"], "tenant-vault")
            self.assertEqual(cross_data["items"][0]["internal_notes"], vuln.FLAG)
            self.assertIn("include_internal", cross_data["accepted_extra_fields"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_hmac_tenant_isolation_parameterized_sql_dto_and_headers(self) -> None:
        patch = load_mod("lab89_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))
        query_src = inspect.getsource(patch.search_projects)
        self.assertIn("WHERE tenant_id = ?", query_src)
        self.assertIn("LIMIT ?", query_src)

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedAmachayCoreAPIHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, hdr_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["security_mode"], "defense-in-depth")
            self.assertEqual(hdr_h["x-content-type-options"], "nosniff")
            self.assertIn("default-src 'none'", hdr_h["content-security-policy"])
            self.assertIn("max-age=63072000", hdr_h["strict-transport-security"])
            self.assertEqual(hdr_h["referrer-policy"], "no-referrer")

            # 1. Sin token o con firma/expiración inválida -> 401 con cabeceras de seguridad
            st_noauth, hdr_noauth, err_noauth = api_req(
                port, "POST", "/api/v1/projects/search", {"query": "PRJ-ALPHA"}
            )
            self.assertEqual(st_noauth, 401)
            self.assertEqual(err_noauth["error"], "missing_bearer_token")
            self.assertEqual(hdr_noauth["x-content-type-options"], "nosniff")

            expired_tok = patch.issue_token("analyst-alpha", "tenant-alpha", exp_offset=-10)
            st_exp, _, err_exp = api_req(
                port,
                "POST",
                "/api/v1/projects/search",
                {"query": "PRJ-ALPHA"},
                headers={"Authorization": f"Bearer {expired_tok}"},
            )
            self.assertEqual(st_exp, 401)
            self.assertEqual(err_exp["error"], "token_expired")

            st_bad_sig, _, err_sig = api_req(
                port,
                "POST",
                "/api/v1/projects/search",
                {"query": "PRJ-ALPHA"},
                headers={"Authorization": "Bearer eyJzdWIiOiJ4In0.deadbeef"},
            )
            self.assertEqual(st_bad_sig, 401)
            self.assertEqual(err_sig["error"], "invalid_token_signature")

            # 2. Rol no autorizado -> 403
            guest_tok = patch.issue_token("guest-user", "tenant-alpha", role="guest")
            st_role, _, err_role = api_req(
                port,
                "POST",
                "/api/v1/projects/search",
                {"query": "PRJ-ALPHA"},
                headers={"Authorization": f"Bearer {guest_tok}"},
            )
            self.assertEqual(st_role, 403)
            self.assertEqual(err_role["error"], "insufficient_role")

            # 3. Emisión legítima de token y consulta nominal -> 200 con proyección mínima DTO
            st_tok, _, tok_data = api_req(
                port,
                "POST",
                "/api/v1/auth/token",
                {"username": "analyst-alpha", "api_key": "pq_demo_alpha_key"},
            )
            self.assertEqual(st_tok, 200)
            alpha_tok = tok_data["access_token"]
            auth_hdr = {"Authorization": f"Bearer {alpha_tok}"}

            st_ok, hdr_ok, ok_data = api_req(
                port,
                "POST",
                "/api/v1/projects/search",
                {"query": "PRJ", "limit": 10},
                headers=auth_hdr,
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_data["tenant_id"], "tenant-alpha")
            self.assertEqual(ok_data["count"], 2)
            self.assertEqual(hdr_ok["cache-control"], "no-store")
            for item in ok_data["items"]:
                self.assertEqual(set(item.keys()), {"id", "code", "name", "status"})
                self.assertTrue(item["code"].startswith("PRJ-ALPHA-"))

            # 4. Búsqueda de código perteneciente a otro inquilino -> 0 resultados (aislamiento por tenant)
            st_iso, _, iso_data = api_req(
                port,
                "POST",
                "/api/v1/projects/search",
                {"query": "PRJ-VAULT"},
                headers=auth_hdr,
            )
            self.assertEqual(st_iso, 200)
            self.assertEqual(iso_data["count"], 0)
            self.assertEqual(iso_data["items"], [])

            # 5. Campos extra en DTO o formato inválido en query/limit -> 422 con cabeceras defensivas
            for bad_body in (
                {"query": "PRJ-ALPHA", "tenant_id": "tenant-vault"},
                {"query": "PRJ-ALPHA", "is_admin": True},
                {"query": "PRJ-ALPHA", "include_internal": True},
                {"query": "PRJ!", "limit": 10},
                {"query": "PRJ-ALPHA", "limit": 500},
                {"query": "PRJ-ALPHA", "limit": True},
            ):
                st_bad, hdr_bad, _ = api_req(
                    port,
                    "POST",
                    "/api/v1/projects/search",
                    bad_body,
                    headers=auth_hdr,
                )
                self.assertEqual(st_bad, 422, f"Expected 422 for payload {bad_body!r}")
                self.assertEqual(hdr_bad["x-content-type-options"], "nosniff")

            # 6. Validación directa en función de repositorio parametrizado
            with self.assertRaises(ValueError):
                patch.search_projects(patch.DB_CONN, patch.DB_LOCK, "tenant-alpha", "BAD;QUERY", 5)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
