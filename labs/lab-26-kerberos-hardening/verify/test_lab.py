"""Verificación automatizada del Lab 26: pre-autenticación Kerberos, AES-256 exclusivo y ACL por SPN."""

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


class TestLab26KerberosHardening(unittest.TestCase):
    def test_vulnerable_allows_asrep_without_preauth_rc4_and_permissive_tgs(self) -> None:
        vuln = load_mod("lab26_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.KdcHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_as, as_rep = api_req(
                port,
                "POST",
                "/api/v1/kdc/as-req",
                {"principal": "svc_legacy", "etype": "RC4_HMAC"},
            )
            self.assertEqual(st_as, 200)
            self.assertFalse(as_rep["preauth_enforced"])
            self.assertEqual(as_rep["etype"], "RC4_HMAC")

            st_tgs, tgs_rep = api_req(
                port,
                "POST",
                "/api/v1/kdc/tgs-req",
                {"tgt": as_rep["tgt"], "spn": "HTTP/vault.wamani.local", "etype": "RC4_HMAC"},
            )
            self.assertEqual(st_tgs, 200)
            self.assertEqual(tgs_rep["critical_config"]["flag"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_preauth_aes256_and_spn_acl(self) -> None:
        patch = load_mod("lab26_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedKdcHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            # 1. Rechaza RC4_HMAC
            st_rc4, err_rc4 = api_req(
                port,
                "POST",
                "/api/v1/kdc/as-req",
                {"principal": "analyst", "etype": "RC4_HMAC"},
            )
            self.assertEqual(st_rc4, 400)
            self.assertEqual(err_rc4["error"], "unsupported_weak_etype")

            # 2. Rechaza ausencia de pre-autenticación y timestamp expirado
            st_nopre, err_nopre = api_req(
                port,
                "POST",
                "/api/v1/kdc/as-req",
                {"principal": "analyst", "etype": "AES256_CTS_HMAC_SHA1"},
            )
            self.assertEqual(st_nopre, 401)
            self.assertEqual(err_nopre["error"], "kdc_err_preauth_required")

            stale_pa = patch.make_pa_timestamp("analyst", patch.ACCOUNTS["analyst"]["key"], ts=int(time.time()) - 900)
            st_skew, err_skew = api_req(
                port,
                "POST",
                "/api/v1/kdc/as-req",
                {"principal": "analyst", "etype": "AES256_CTS_HMAC_SHA1", "pa_enc_timestamp": stale_pa},
            )
            self.assertEqual(st_skew, 401)
            self.assertEqual(err_skew["error"], "kdc_err_skew")

            # 3. Rechaza cualquier cuenta con DONT_REQUIRE_PREAUTH
            insecure_map = {"bad_acct": {"key": "k", "dont_require_preauth": True, "supported_etypes": ["AES256_CTS_HMAC_SHA1"]}}
            st_insec, err_insec = patch.process_as_req({"principal": "bad_acct", "etype": "AES256_CTS_HMAC_SHA1"}, accounts=insecure_map)
            self.assertEqual(st_insec, 403)
            self.assertEqual(err_insec["error"], "account_insecure_dont_require_preauth")

            # 4. Pre-auth válido con AES256 funciona y aplica ACL estricta por SPN
            valid_pa = patch.make_pa_timestamp("analyst", patch.ACCOUNTS["analyst"]["key"])
            st_ok, as_ok = api_req(
                port,
                "POST",
                "/api/v1/kdc/as-req",
                {"principal": "analyst", "etype": "AES256_CTS_HMAC_SHA1", "pa_enc_timestamp": valid_pa},
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(as_ok["preauth_enforced"])

            # analyst no autorizado para HTTP/vault.wamani.local -> 403
            st_denied, err_denied = api_req(
                port,
                "POST",
                "/api/v1/kdc/tgs-req",
                {"tgt": as_ok["tgt"], "spn": "HTTP/vault.wamani.local", "etype": "AES256_CTS_HMAC_SHA1"},
            )
            self.assertEqual(st_denied, 403)
            self.assertEqual(err_denied["error"], "kdc_err_policy_acl_denied")

            # analyst autorizado para HTTP/erp.wamani.local -> 200
            st_erp, tgs_erp = api_req(
                port,
                "POST",
                "/api/v1/kdc/tgs-req",
                {"tgt": as_ok["tgt"], "spn": "HTTP/erp.wamani.local", "etype": "AES256_CTS_HMAC_SHA1"},
            )
            self.assertEqual(st_erp, 200)
            self.assertEqual(tgs_erp["acl_policy"], "strict-per-spn-acl")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
