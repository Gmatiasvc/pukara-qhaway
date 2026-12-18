"""Verificación automatizada del Lab 51: confinamiento de enlaces profundos y tokens HMAC."""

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


class TestLab51DeepLinkConfinement(unittest.TestCase):
    def test_baseline_routes_custom_scheme_without_verification(self) -> None:
        vuln = load_mod("lab51_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.ChaskiMobileRouterHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["deeplink_mode"], "unconfined-custom-scheme")

            st_d, res = api_req(
                port,
                "POST",
                "/api/v1/deeplink/dispatch",
                {"uri": "apaychay://v1/receipts", "action": "view_receipt"},
            )
            self.assertEqual(st_d, 200)
            self.assertTrue(res["dispatched"])
            self.assertEqual(res["scheme"], "apaychay")
            self.assertFalse(res["verified_app_link"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_https_verified_domain_allowlist_and_hmac_token(self) -> None:
        patch = load_mod("lab51_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedChaskiMobileRouterHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_al, assetlinks = api_req(port, "GET", "/.well-known/assetlinks.json")
            self.assertEqual(st_al, 200)
            self.assertTrue(assetlinks["verified"])
            self.assertEqual(assetlinks["domain"], "app.apaychay.local")

            valid_token = patch.issue_action_token("/v1/receipts", "view_receipt")

            # 1. Rechaza esquema personalizado apaychay:// y HTTP plano
            st_cs, err_cs = api_req(
                port,
                "POST",
                "/api/v1/deeplink/dispatch",
                {
                    "uri": "apaychay://app.apaychay.local/v1/receipts",
                    "action": "view_receipt",
                    "action_token": valid_token,
                },
            )
            self.assertEqual(st_cs, 403)
            self.assertEqual(err_cs["error"], "unverified_scheme_forbidden")

            st_http, err_http = api_req(
                port,
                "POST",
                "/api/v1/deeplink/dispatch",
                {
                    "uri": "http://app.apaychay.local/v1/receipts",
                    "action": "view_receipt",
                    "action_token": valid_token,
                },
            )
            self.assertEqual(st_http, 403)
            self.assertEqual(err_http["error"], "unverified_scheme_forbidden")

            # 2. Rechaza dominios no verificados
            st_dom, err_dom = api_req(
                port,
                "POST",
                "/api/v1/deeplink/dispatch",
                {
                    "uri": "https://untrusted.example.local/v1/receipts",
                    "action": "view_receipt",
                    "action_token": valid_token,
                },
            )
            self.assertEqual(st_dom, 403)
            self.assertEqual(err_dom["error"], "unverified_domain_forbidden")

            # 3. Rechaza rutas y acciones fuera de lista blanca y next_url arbitrario
            st_rt, err_rt = api_req(
                port,
                "POST",
                "/api/v1/deeplink/dispatch",
                {
                    "uri": "https://app.apaychay.local/internal/export-token",
                    "action": "view_receipt",
                    "action_token": valid_token,
                },
            )
            self.assertEqual(st_rt, 403)
            self.assertEqual(err_rt["error"], "route_not_allowlisted")

            st_act, err_act = api_req(
                port,
                "POST",
                "/api/v1/deeplink/dispatch",
                {
                    "uri": "https://app.apaychay.local/v1/receipts",
                    "action": "export_session",
                    "action_token": valid_token,
                },
            )
            self.assertEqual(st_act, 403)
            self.assertEqual(err_act["error"], "action_not_allowlisted")

            st_next, err_next = api_req(
                port,
                "POST",
                "/api/v1/deeplink/dispatch",
                {
                    "uri": "https://app.apaychay.local/v1/receipts",
                    "action": "view_receipt",
                    "next_url": "https://other.local/cb",
                    "action_token": valid_token,
                },
            )
            self.assertEqual(st_next, 400)
            self.assertEqual(err_next["error"], "arbitrary_next_url_forbidden")

            # 4. Rechaza tokens sin firma, alterados, expirados o con estado no verificado
            st_no_tok, err_no_tok = api_req(
                port,
                "POST",
                "/api/v1/deeplink/dispatch",
                {"uri": "https://app.apaychay.local/v1/receipts", "action": "view_receipt"},
            )
            self.assertEqual(st_no_tok, 403)
            self.assertEqual(err_no_tok["error"], "missing_or_malformed_action_token")

            tampered_tok = valid_token[:-1] + ("0" if not valid_token.endswith("0") else "1")
            st_tam, err_tam = api_req(
                port,
                "POST",
                "/api/v1/deeplink/dispatch",
                {
                    "uri": "https://app.apaychay.local/v1/receipts",
                    "action": "view_receipt",
                    "action_token": tampered_tok,
                },
            )
            self.assertEqual(st_tam, 403)
            self.assertEqual(err_tam["error"], "invalid_action_token_signature")

            unverified_tok = patch.issue_action_token(
                "/v1/receipts",
                "view_receipt",
                verification_state="unverified",
            )
            st_unv, err_unv = api_req(
                port,
                "POST",
                "/api/v1/deeplink/dispatch",
                {
                    "uri": "https://app.apaychay.local/v1/receipts",
                    "action": "view_receipt",
                    "action_token": unverified_tok,
                },
            )
            self.assertEqual(st_unv, 403)
            self.assertEqual(err_unv["error"], "invalid_verification_state")

            expired_tok = patch.issue_action_token(
                "/v1/receipts",
                "view_receipt",
                ttl_seconds=10,
                now=int(time.time()) - 60,
            )
            st_exp, err_exp = api_req(
                port,
                "POST",
                "/api/v1/deeplink/dispatch",
                {
                    "uri": "https://app.apaychay.local/v1/receipts",
                    "action": "view_receipt",
                    "action_token": expired_tok,
                },
            )
            self.assertEqual(st_exp, 403)
            self.assertEqual(err_exp["error"], "action_token_expired")

            wrong_route_tok = patch.issue_action_token("/v1/profile", "view_profile")
            st_sub, err_sub = api_req(
                port,
                "POST",
                "/api/v1/deeplink/dispatch",
                {
                    "uri": "https://app.apaychay.local/v1/receipts",
                    "action": "view_receipt",
                    "action_token": wrong_route_tok,
                },
            )
            self.assertEqual(st_sub, 403)
            self.assertEqual(err_sub["error"], "token_route_or_action_mismatch")

            # 5. Acepta App Link HTTPS válido sobre dominio verificado y token HMAC válido
            st_ok, ok_res = api_req(
                port,
                "POST",
                "/api/v1/deeplink/dispatch",
                {
                    "uri": "https://app.apaychay.local/v1/receipts?id=REC-2026",
                    "action": "view_receipt",
                    "action_token": valid_token,
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(ok_res["dispatched"])
            self.assertTrue(ok_res["verified_app_link"])
            self.assertEqual(ok_res["scheme"], "https")
            self.assertEqual(ok_res["domain"], "app.apaychay.local")
            self.assertEqual(ok_res["route"], "/v1/receipts")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
