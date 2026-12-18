"""Verificación automatizada del Lab 21: integridad de DTOs y autorización funcional RBAC."""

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


def api_req(port: int, method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab21FunctionalAuthzDto(unittest.TestCase):
    def test_vulnerable_allows_role_mass_assignment_and_bfla_export(self) -> None:
        vuln = load_mod("lab21_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.WorkspaceHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            status, login = api_req(
                port,
                "POST",
                "/api/v1/auth/login",
                {"username": "colaborador", "password": "pq_demo_21_chaski_member"},
            )
            self.assertEqual(status, 200)
            token = login["token"]

            st_patch, patched = api_req(port, "PATCH", "/api/v1/profile", {"role": "admin"}, token=token)
            self.assertEqual(st_patch, 200)
            self.assertEqual(patched["profile"]["role"], "admin")

            st_exp, exp = api_req(port, "GET", "/api/v1/admin/audit-export", token=token)
            self.assertEqual(st_exp, 200)
            self.assertEqual(exp["flag"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()
            vuln.DB.close()

    def test_patched_enforces_dto_allowlist_and_admin_rbac(self) -> None:
        patch = load_mod("lab21_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedWorkspaceHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            _, login_member = api_req(
                port,
                "POST",
                "/api/v1/auth/login",
                {"username": "colaborador", "password": "pq_demo_21_chaski_member"},
            )
            member_tok = login_member["token"]

            # Intento de Mass Assignment debe fallar con 400 y conservar role == "member"
            st_bad, err_bad = api_req(
                port,
                "PATCH",
                "/api/v1/profile",
                {"display_name": "Ana Mod", "role": "admin"},
                token=member_tok,
            )
            self.assertEqual(st_bad, 400)
            self.assertIn("disallowed_dto_fields", err_bad["error"])

            # Edición legítima de campos en lista blanca funciona
            st_ok, ok_prof = api_req(
                port,
                "PATCH",
                "/api/v1/profile",
                {"display_name": "Ana Quispe Editada", "locale": "qu-PE"},
                token=member_tok,
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_prof["profile"]["role"], "member")
            self.assertEqual(ok_prof["profile"]["locale"], "qu-PE")

            # Export administrativo debe rechazar rol member con 403
            st_denied, denied = api_req(port, "GET", "/api/v1/admin/audit-export", token=member_tok)
            self.assertEqual(st_denied, 403)
            self.assertEqual(denied["error"], "admin_role_required")

            # Administrador legítimo obtiene 200
            _, login_admin = api_req(
                port,
                "POST",
                "/api/v1/auth/login",
                {"username": "admin_chaski", "password": "pq_demo_21_chaski_admin_priv"},
            )
            st_adm, adm_data = api_req(port, "GET", "/api/v1/admin/audit-export", token=login_admin["token"])
            self.assertEqual(st_adm, 200)
            self.assertEqual(adm_data["status"], "rbac-verified")
        finally:
            srv.shutdown()
            srv.server_close()
            patch.DB.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
