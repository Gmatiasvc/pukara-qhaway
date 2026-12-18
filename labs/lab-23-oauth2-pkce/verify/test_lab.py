"""Verificación automatizada del Lab 23: allowlist exacta de redirect_uri, state y PKCE S256."""

import http.client
import importlib.util
import json
from pathlib import Path
import secrets
import threading
import unittest
import urllib.parse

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


class TestLab23OAuth2Pkce(unittest.TestCase):
    def test_vulnerable_accepts_prefix_redirect_without_state_or_pkce(self) -> None:
        vuln = load_mod("lab23_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.IntiSsoHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            q = urllib.parse.urlencode(
                {
                    "response_type": "code",
                    "client_id": "inti-portal",
                    "redirect_uri": "http://app.inti.local.evil.test/steal",
                }
            )
            st_auth, auth_data = api_req(port, "GET", f"/oauth/authorize?{q}")
            self.assertEqual(st_auth, 200)
            code = auth_data["code"]

            st_tok, tok_data = api_req(
                port,
                "POST",
                "/oauth/token",
                {"grant_type": "authorization_code", "client_id": "inti-portal", "code": code},
            )
            self.assertEqual(st_tok, 200)

            st_user, user_data = api_req(port, "GET", "/api/v1/userinfo", token=tok_data["access_token"])
            self.assertEqual(st_user, 200)
            self.assertEqual(user_data["flag"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_exact_redirect_state_and_pkce_s256(self) -> None:
        patch = load_mod("lab23_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedIntiSsoHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            verifier = secrets.token_urlsafe(48)
            challenge = patch.compute_s256_challenge(verifier)

            # 1. Rechaza redirect_uri por prefijo
            for bad_uri in ("http://app.inti.local.evil.test/cb", "http://app.inti.local/callback/open-redir"):
                q = urllib.parse.urlencode(
                    {
                        "response_type": "code",
                        "client_id": "inti-portal",
                        "redirect_uri": bad_uri,
                        "state": "state_nonce_123",
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                    }
                )
                st, err = api_req(port, "GET", f"/oauth/authorize?{q}")
                self.assertEqual(st, 400)
                self.assertEqual(err["error"], "invalid_redirect_uri")

            # 2. Rechaza ausencia de state y PKCE plain
            q_no_state = urllib.parse.urlencode(
                {
                    "response_type": "code",
                    "client_id": "inti-portal",
                    "redirect_uri": "http://app.inti.local/callback",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                }
            )
            self.assertEqual(api_req(port, "GET", f"/oauth/authorize?{q_no_state}")[0], 400)

            q_plain = urllib.parse.urlencode(
                {
                    "response_type": "code",
                    "client_id": "inti-portal",
                    "redirect_uri": "http://app.inti.local/callback",
                    "state": "state_nonce_123",
                    "code_challenge": verifier,
                    "code_challenge_method": "plain",
                }
            )
            self.assertEqual(api_req(port, "GET", f"/oauth/authorize?{q_plain}")[0], 400)

            # 3. Emisión válida + rechazo por code_verifier incorrecto (consume el code en 1 uso)
            q_ok = urllib.parse.urlencode(
                {
                    "response_type": "code",
                    "client_id": "inti-portal",
                    "redirect_uri": "http://app.inti.local/callback",
                    "state": "state_nonce_123",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                }
            )
            st_ok, auth_ok = api_req(port, "GET", f"/oauth/authorize?{q_ok}")
            self.assertEqual(st_ok, 200)
            st_bad_pkce, err_pkce = api_req(
                port,
                "POST",
                "/oauth/token",
                {
                    "grant_type": "authorization_code",
                    "client_id": "inti-portal",
                    "redirect_uri": "http://app.inti.local/callback",
                    "code": auth_ok["code"],
                    "code_verifier": "wrong_verifier_" + "x" * 40,
                },
            )
            self.assertEqual(st_bad_pkce, 400)
            self.assertEqual(err_pkce["error"], "pkce_verification_failed")

            # 4. Flujo completo exitoso con PKCE S256 válido
            _, auth_ok2 = api_req(port, "GET", f"/oauth/authorize?{q_ok}")
            st_tok, tok = api_req(
                port,
                "POST",
                "/oauth/token",
                {
                    "grant_type": "authorization_code",
                    "client_id": "inti-portal",
                    "redirect_uri": "http://app.inti.local/callback",
                    "code": auth_ok2["code"],
                    "code_verifier": verifier,
                },
            )
            self.assertEqual(st_tok, 200)
            st_u, uinfo = api_req(port, "GET", "/api/v1/userinfo", token=tok["access_token"])
            self.assertEqual(st_u, 200)
            self.assertEqual(uinfo["status"], "pkce-verified")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
