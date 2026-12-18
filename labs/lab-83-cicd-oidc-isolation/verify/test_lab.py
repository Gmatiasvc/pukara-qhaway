"""Verificación automatizada del Lab 83: aislamiento PR y federación OIDC efímera en CI/CD."""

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


def api_req(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=req_headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab83CicdOidcIsolation(unittest.TestCase):
    def test_baseline_issues_static_deploy_credential_for_nominal_push(self) -> None:
        vuln = load_mod("lab83_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.ChaskiCIOIDCHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["ci_mode"], "static-secret-no-pr-isolation")

            st_nom, res_nom = api_req(
                port,
                "POST",
                "/api/v1/ci/deploy-token",
                {
                    "event_type": "push",
                    "ref": "refs/heads/main",
                    "fork_pr": False,
                    "oidc_claims": {"sub": "repo:pukara/core:ref:refs/heads/main"},
                },
            )
            self.assertEqual(st_nom, 200)
            self.assertTrue(res_nom["static_secret"])
            self.assertFalse(res_nom["oidc_verified"])
            self.assertNotIn("production_deploy_token", res_nom)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_eliminates_static_secrets_isolates_pr_and_verifies_oidc(self) -> None:
        patch = load_mod("lab83_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))
        self.assertFalse(hasattr(patch, "STATIC_DEPLOY_SECRET"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedChaskiCIOIDCHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["ci_mode"], "ephemeral-oidc-pr-isolated")

            valid_oidc = patch.issue_oidc_token()

            # 1. Push confiable en main con OIDC firmado -> 200 STS efímero
            st_ok, res_ok = api_req(
                port,
                "POST",
                "/api/v1/ci/deploy-token",
                {
                    "event_type": "push",
                    "ref": "refs/heads/main",
                    "fork_pr": False,
                    "oidc_claims": {"sub": "repo:pukara/core:ref:refs/heads/main"},
                    "oidc_token": valid_oidc,
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["issued"])
            self.assertFalse(res_ok["static_secret"])
            self.assertEqual(res_ok["token_type"], "ephemeral-oidc-sts")
            self.assertEqual(res_ok["oidc_sub"], "repo:pukara/core:ref:refs/heads/main")
            self.assertLessEqual(res_ok["ttl_seconds"], 300)

            # También acepta token OIDC vía Authorization: Bearer
            st_hdr, res_hdr = api_req(
                port,
                "POST",
                "/api/v1/ci/deploy-token",
                {"event_type": "push", "ref": "refs/heads/main", "fork_pr": False},
                headers={"Authorization": f"Bearer {valid_oidc}"},
            )
            self.assertEqual(st_hdr, 200)
            self.assertTrue(res_hdr["issued"])

            # 2. Aislamiento estricto de eventos PR y forks -> 403 sin acceso a secretos
            for ctx, expected_err in (
                (
                    {"event_type": "pull_request_target", "ref": "refs/heads/main", "fork_pr": False, "oidc_token": valid_oidc},
                    "pr_event_isolated_no_secrets",
                ),
                (
                    {"event_type": "pull_request", "ref": "refs/heads/main", "fork_pr": False, "oidc_token": valid_oidc},
                    "pr_event_isolated_no_secrets",
                ),
                (
                    {"event_type": "push", "ref": "refs/heads/main", "fork_pr": True, "oidc_token": valid_oidc},
                    "fork_pr_isolated_no_secrets",
                ),
                (
                    {"event_type": "push", "ref": "refs/heads/feature", "fork_pr": False, "oidc_token": valid_oidc},
                    "untrusted_ref_for_deploy",
                ),
            ):
                st_iso, err_iso = api_req(port, "POST", "/api/v1/ci/deploy-token", ctx)
                self.assertEqual(st_iso, 403)
                self.assertFalse(err_iso["issued"])
                self.assertTrue(err_iso["isolated"])
                self.assertFalse(err_iso["secrets_access"])
                self.assertEqual(err_iso["error"], expected_err)

            # 3. Rechazo de claims sin firma OIDC, firma inválida, expirado o sub distinto -> 403
            st_nosig, err_nosig = api_req(
                port,
                "POST",
                "/api/v1/ci/deploy-token",
                {
                    "event_type": "push",
                    "ref": "refs/heads/main",
                    "fork_pr": False,
                    "oidc_claims": {"sub": "repo:pukara/core:ref:refs/heads/main"},
                },
            )
            self.assertEqual(st_nosig, 403)
            self.assertEqual(err_nosig["error"], "missing_signed_oidc_token")

            st_bad_sig, err_bad_sig = api_req(
                port,
                "POST",
                "/api/v1/ci/deploy-token",
                {
                    "event_type": "push",
                    "ref": "refs/heads/main",
                    "fork_pr": False,
                    "oidc_token": valid_oidc[:-4] + "AAAA",
                },
            )
            self.assertEqual(st_bad_sig, 403)
            self.assertEqual(err_bad_sig["error"], "invalid_oidc_signature")

            expired_oidc = patch.issue_oidc_token(ttl_seconds=60, now=int(time.time()) - 120)
            st_exp, err_exp = api_req(
                port,
                "POST",
                "/api/v1/ci/deploy-token",
                {
                    "event_type": "push",
                    "ref": "refs/heads/main",
                    "fork_pr": False,
                    "oidc_token": expired_oidc,
                },
            )
            self.assertEqual(st_exp, 403)
            self.assertEqual(err_exp["error"], "expired_oidc_token")

            wrong_sub_oidc = patch.issue_oidc_token(sub="repo:external/fork:ref:refs/heads/main")
            st_sub, err_sub = api_req(
                port,
                "POST",
                "/api/v1/ci/deploy-token",
                {
                    "event_type": "push",
                    "ref": "refs/heads/main",
                    "fork_pr": False,
                    "oidc_token": wrong_sub_oidc,
                },
            )
            self.assertEqual(st_sub, 403)
            self.assertEqual(err_sub["error"], "oidc_subject_mismatch")

            # 4. Tipos inválidos -> 400
            for bad_body in (
                {"event_type": "", "ref": "refs/heads/main", "fork_pr": False},
                {"event_type": "push", "ref": "refs/heads/main", "fork_pr": "false"},
                {"event_type": "push", "ref": "refs/heads/main", "fork_pr": False, "oidc_claims": "bad"},
            ):
                st_bad, _ = api_req(port, "POST", "/api/v1/ci/deploy-token", bad_body)
                self.assertEqual(st_bad, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
