"""Verificación automatizada del Lab 81: IMDSv2 con token HMAC, bloqueo proxy y mínimo privilegio IAM."""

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
    req_headers = dict(headers or {})
    raw_body = json.dumps(body) if body is not None else None
    if raw_body is not None:
        req_headers.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=raw_body, headers=req_headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab81CloudIamImdsv2(unittest.TestCase):
    def test_baseline_serves_imdsv1_wildcard_credentials_without_token(self) -> None:
        vuln = load_mod("lab81_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.PhuyuMetadataIAMHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["imds_mode"], "imdsv1-unauthenticated-wildcard")

            st_c, creds = api_req(port, "GET", "/latest/meta-data/iam/credentials")
            self.assertEqual(st_c, 200)
            self.assertEqual(creds["imds_version"], "v1")
            self.assertFalse(creds["token_required"])
            self.assertEqual(creds["policy"]["Statement"][0]["Action"], "*")
            self.assertEqual(creds["session_token"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_imdsv2_ttl_proxy_block_hmac_and_least_privilege(self) -> None:
        patch = load_mod("lab81_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedPhuyuMetadataIAMHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["imds_mode"], "imdsv2-strict-least-privilege")

            # 1. GET sin token IMDSv2 -> 401
            st_no_tok, err_no_tok = api_req(port, "GET", "/latest/meta-data/iam/credentials")
            self.assertEqual(st_no_tok, 401)
            self.assertEqual(err_no_tok["error"], "metadata_token_required")

            # 2. GET sobre /latest/api/token debe rechazarse con 405 (exige PUT)
            st_get_tok, err_get_tok = api_req(port, "GET", "/latest/api/token")
            self.assertEqual(st_get_tok, 405)
            self.assertEqual(err_get_tok["error"], "method_not_allowed")

            # 3. PUT /latest/api/token sin TTL o fuera de rango 1..21600 -> 400
            st_missing_ttl, err_missing = api_req(port, "PUT", "/latest/api/token")
            self.assertEqual(st_missing_ttl, 400)
            self.assertEqual(err_missing["error"], "missing_ttl_header")

            for bad_ttl in ("0", "-10", "21601", "abc"):
                st_bad_ttl, err_bad_ttl = api_req(
                    port,
                    "PUT",
                    "/latest/api/token",
                    headers={"X-aws-ec2-metadata-token-ttl-seconds": bad_ttl},
                )
                self.assertEqual(st_bad_ttl, 400)
                self.assertEqual(err_bad_ttl["error"], "invalid_token_ttl")

            # 4. Rechazo de X-Forwarded-For en PUT y en GET -> 403
            st_xff_put, err_xff_put = api_req(
                port,
                "PUT",
                "/latest/api/token",
                headers={
                    "X-aws-ec2-metadata-token-ttl-seconds": "60",
                    "X-Forwarded-For": "203.0.113.10",
                },
            )
            self.assertEqual(st_xff_put, 403)
            self.assertEqual(err_xff_put["error"], "proxy_hop_forbidden")

            # 5. Emisión válida en límites 1 y 21600 -> 200
            st_tok1, tok1_data = api_req(
                port,
                "PUT",
                "/latest/api/token",
                headers={"X-aws-ec2-metadata-token-ttl-seconds": "1"},
            )
            self.assertEqual(st_tok1, 200)
            self.assertEqual(tok1_data["ttl_seconds"], 1)

            st_tok, tok_data = api_req(
                port,
                "PUT",
                "/latest/api/token",
                headers={"X-aws-ec2-metadata-token-ttl-seconds": "21600"},
            )
            self.assertEqual(st_tok, 200)
            token = tok_data["token"]

            # GET con token válido + X-Forwarded-For -> 403
            st_xff_get, err_xff_get = api_req(
                port,
                "GET",
                "/latest/meta-data/iam/credentials",
                headers={
                    "X-aws-ec2-metadata-token": token,
                    "X-Forwarded-For": "198.51.100.5",
                },
            )
            self.assertEqual(st_xff_get, 403)
            self.assertEqual(err_xff_get["error"], "proxy_hop_forbidden")

            # 6. Token manipulado o expirado -> 401
            st_bad_sig, err_bad_sig = api_req(
                port,
                "GET",
                "/latest/meta-data/iam/credentials",
                headers={"X-aws-ec2-metadata-token": token[:-4] + "0000"},
            )
            self.assertEqual(st_bad_sig, 401)
            self.assertEqual(err_bad_sig["error"], "invalid_metadata_token")

            expired_tok, _ = patch.issue_imds_token(ttl_seconds=60, now=int(time.time()) - 120)
            st_exp, err_exp = api_req(
                port,
                "GET",
                "/latest/meta-data/iam/credentials",
                headers={"X-aws-ec2-metadata-token": expired_tok},
            )
            self.assertEqual(st_exp, 401)
            self.assertEqual(err_exp["error"], "expired_metadata_token")

            # 7. Flujo nominal IMDSv2 -> 200 con rol de mínimo privilegio sin comodines
            st_ok, creds = api_req(
                port,
                "GET",
                "/latest/meta-data/iam/credentials",
                headers={"X-aws-ec2-metadata-token": token},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(creds["imds_version"], "v2")
            self.assertEqual(creds["role"], patch.LEAST_PRIVILEGE_ROLE)
            stmt = creds["policy"]["Statement"][0]
            self.assertNotEqual(stmt["Action"], "*")
            self.assertIsInstance(stmt["Action"], list)
            self.assertTrue(all("*" not in action for action in stmt["Action"]))
            self.assertTrue(all("*" not in res for res in stmt["Resource"]))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
