"""Verificación automatizada del Lab 48: gobierno de políticas CORS con lista blanca exacta."""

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


def raw_req(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
) -> tuple[int, str, dict[str, str]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    conn.request(method, path, headers=headers or {})
    resp = conn.getresponse()
    body = resp.read().decode("utf-8")
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, body, resp_headers


class TestLab48CorsPolicyGovernance(unittest.TestCase):
    def test_baseline_reflects_arbitrary_origin_with_credentials_and_flag(self) -> None:
        vuln = load_mod("lab48_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.AndesDataApiHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            ext_origin = "https://external-reader.test"
            st_opt, _, hdr_opt = raw_req(
                port,
                "OPTIONS",
                "/api/v1/profile/keys",
                headers={
                    "Origin": ext_origin,
                    "Access-Control-Request-Method": "GET",
                },
            )
            self.assertEqual(st_opt, 204)
            self.assertEqual(hdr_opt.get("access-control-allow-origin"), ext_origin)
            self.assertEqual(hdr_opt.get("access-control-allow-credentials"), "true")

            st_get, body_get, hdr_get = raw_req(
                port,
                "GET",
                "/api/v1/profile/keys",
                headers={"Origin": ext_origin},
            )
            self.assertEqual(st_get, 200)
            self.assertEqual(hdr_get.get("access-control-allow-origin"), ext_origin)
            self.assertEqual(hdr_get.get("access-control-allow-credentials"), "true")
            data = json.loads(body_get)
            self.assertIn("PQ{", data["flag"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_exact_origin_allowlist_and_vary_header(self) -> None:
        patch = load_mod("lab48_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.ALLOWED_ORIGINS, {"https://portal.andes.local"})
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedAndesDataApiHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            allowed = "https://portal.andes.local"

            st_opt, _, hdr_opt = raw_req(
                port,
                "OPTIONS",
                "/api/v1/profile/keys",
                headers={
                    "Origin": allowed,
                    "Access-Control-Request-Method": "GET",
                },
            )
            self.assertEqual(st_opt, 204)
            self.assertEqual(hdr_opt.get("access-control-allow-origin"), allowed)
            self.assertEqual(hdr_opt.get("vary"), "Origin")

            st_ok, body_ok, hdr_ok = raw_req(
                port,
                "GET",
                "/api/v1/profile/keys",
                headers={"Origin": allowed},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(hdr_ok.get("access-control-allow-origin"), allowed)
            self.assertEqual(hdr_ok.get("vary"), "Origin")
            ok_data = json.loads(body_ok)
            self.assertEqual(ok_data["cors_mode"], "exact-allowlist")
            self.assertNotIn("flag", ok_data)

            for disallowed in (
                "null",
                "http://portal.andes.local",
                "https://portal.andes.local.other.test",
                "https://sub.portal.andes.local",
                "https://external.test",
            ):
                st_bad_opt, _, hdr_bad_opt = raw_req(
                    port,
                    "OPTIONS",
                    "/api/v1/profile/keys",
                    headers={"Origin": disallowed},
                )
                self.assertEqual(st_bad_opt, 403)
                self.assertNotIn("access-control-allow-origin", hdr_bad_opt)
                self.assertNotIn("access-control-allow-credentials", hdr_bad_opt)

                st_bad_get, _, hdr_bad_get = raw_req(
                    port,
                    "GET",
                    "/api/v1/profile/keys",
                    headers={"Origin": disallowed},
                )
                self.assertEqual(st_bad_get, 403)
                self.assertNotIn("access-control-allow-origin", hdr_bad_get)
                self.assertNotIn("access-control-allow-credentials", hdr_bad_get)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
