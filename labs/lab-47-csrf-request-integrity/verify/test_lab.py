"""Verificación automatizada del Lab 47: integridad de peticiones entre sitios (CSRF)."""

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


def api_req(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict, dict[str, str]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=req_headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, data, resp_headers


def extract_cookie_pair(set_cookie_header: str) -> str:
    return set_cookie_header.split(";", 1)[0].strip()


class TestLab47CsrfRequestIntegrity(unittest.TestCase):
    def test_baseline_accepts_cookie_only_cross_origin_update_and_exports_flag(self) -> None:
        vuln = load_mod("lab47_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.IntiSettingsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_s, _, hdr_s = api_req(port, "POST", "/api/v1/auth/session", {"user": "analista"})
            self.assertEqual(st_s, 200)
            set_cookie = hdr_s.get("set-cookie", "")
            self.assertNotIn("SameSite=", set_cookie)
            cookie_hdr = extract_cookie_pair(set_cookie)

            st_u, upd, _ = api_req(
                port,
                "POST",
                "/api/v1/settings/email",
                {"email": "externo@untrusted.test"},
                headers={"Cookie": cookie_hdr, "Origin": "https://untrusted.test"},
            )
            self.assertEqual(st_u, 200)
            self.assertEqual(upd["email"], "externo@untrusted.test")
            self.assertFalse(upd["csrf_checked"])

            st_e, exp, _ = api_req(port, "GET", "/api/v1/settings/export", headers={"Cookie": cookie_hdr})
            self.assertEqual(st_e, 200)
            self.assertIn("PQ{", exp["flag"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_samesite_origin_and_hmac_csrf_token(self) -> None:
        patch = load_mod("lab47_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.ALLOWED_ORIGIN, "https://app.inti.local")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedIntiSettingsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_s, sess_data, hdr_s = api_req(port, "POST", "/api/v1/auth/session", {"user": "analista"})
            self.assertEqual(st_s, 200)
            set_cookie = hdr_s.get("set-cookie", "")
            self.assertIn("SameSite=Lax", set_cookie)
            self.assertIn("HttpOnly", set_cookie)
            cookie_hdr = extract_cookie_pair(set_cookie)
            csrf_token = sess_data["csrf_token"]

            # Missing Origin -> 403
            st_no_orig, _, _ = api_req(
                port,
                "POST",
                "/api/v1/settings/email",
                {"email": "cambio@inti.local"},
                headers={"Cookie": cookie_hdr, "X-CSRF-Token": csrf_token},
            )
            self.assertEqual(st_no_orig, 403)

            # Wrong Origin -> 403
            st_bad_orig, _, _ = api_req(
                port,
                "POST",
                "/api/v1/settings/email",
                {"email": "cambio@inti.local"},
                headers={
                    "Cookie": cookie_hdr,
                    "Origin": "https://other.test",
                    "X-CSRF-Token": csrf_token,
                },
            )
            self.assertEqual(st_bad_orig, 403)

            # Missing CSRF token -> 403
            st_no_tok, _, _ = api_req(
                port,
                "POST",
                "/api/v1/settings/email",
                {"email": "cambio@inti.local"},
                headers={"Cookie": cookie_hdr, "Origin": "https://app.inti.local"},
            )
            self.assertEqual(st_no_tok, 403)

            # Divergent CSRF token -> 403
            st_bad_tok, _, _ = api_req(
                port,
                "POST",
                "/api/v1/settings/email",
                {"email": "cambio@inti.local"},
                headers={
                    "Cookie": cookie_hdr,
                    "Origin": "https://app.inti.local",
                    "X-CSRF-Token": "0" * 64,
                },
            )
            self.assertEqual(st_bad_tok, 403)

            # Valid Origin + valid session cookie + valid session-bound CSRF token -> 200
            st_ok, ok_data, _ = api_req(
                port,
                "POST",
                "/api/v1/settings/email",
                {"email": "validado@inti.local"},
                headers={
                    "Cookie": cookie_hdr,
                    "Origin": "https://app.inti.local",
                    "Sec-Fetch-Site": "same-origin",
                    "X-CSRF-Token": csrf_token,
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_data["email"], "validado@inti.local")
            self.assertTrue(ok_data["csrf_verified"])

            st_e, exp, _ = api_req(port, "GET", "/api/v1/settings/export", headers={"Cookie": cookie_hdr})
            self.assertEqual(st_e, 200)
            self.assertEqual(exp["email"], "validado@inti.local")
            self.assertNotIn("flag", exp)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
