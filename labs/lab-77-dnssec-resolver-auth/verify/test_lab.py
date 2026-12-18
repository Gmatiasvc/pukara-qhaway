"""Verificación automatizada del Lab 77: autenticación DNSSEC con RRSIG HMAC-SHA256."""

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


class TestLab77DnssecResolverAuth(unittest.TestCase):
    def test_baseline_resolves_nominal_record_without_rrsig_enforcement(self) -> None:
        vuln = load_mod("lab77_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.TinkiyDNSValidatorHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["dnssec_mode"], "unauthenticated-rrset")

            valid_sig = vuln.sign_rrset("api.tinkiy.local", "10.40.10.20")
            st_ok, res_ok = api_req(
                port,
                "POST",
                "/api/v1/dns/resolve",
                {
                    "qname": "api.tinkiy.local",
                    "rdata": "10.40.10.20",
                    "rrsig": valid_sig,
                    "key_tag": vuln.TRUST_ANCHOR["key_tag"],
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["resolved"])
            self.assertEqual(res_ok["rcode"], "NOERROR")
            self.assertNotIn("internal_record", res_ok)

            # Escenario base no valida RRSIG: responde 200 NOERROR incluso sin firma
            st_uns, res_uns = api_req(
                port,
                "POST",
                "/api/v1/dns/resolve",
                {"qname": "api.tinkiy.local", "rdata": "10.40.10.20"},
            )
            self.assertEqual(st_uns, 200)
            self.assertTrue(res_uns["resolved"])
            self.assertFalse(res_uns["dnssec_validated"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_hmac_rrsig_temporal_validity_and_servfail(self) -> None:
        patch = load_mod("lab77_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedTinkiyDNSValidatorHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["dnssec_mode"], "strict-hmac-rrsig-validated")

            # 1. RRset legítimo con firma HMAC-SHA256 válida y TTL vigente -> 200 NOERROR
            valid_sig = patch.sign_rrset("api.tinkiy.local", "10.40.10.20", ttl=300)
            st_ok, res_ok = api_req(
                port,
                "POST",
                "/api/v1/dns/resolve",
                {
                    "qname": "API.tinkiy.local.",
                    "rdata": "10.40.10.20",
                    "rrsig": valid_sig,
                    "key_tag": patch.TRUST_ANCHOR_KEY_TAG,
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["resolved"])
            self.assertTrue(res_ok["dnssec_validated"])
            self.assertEqual(res_ok["rcode"], "NOERROR")
            self.assertEqual(res_ok["qname"], "api.tinkiy.local")

            # 2. Registro sin firma -> 403 SERVFAIL
            st_uns, err_uns = api_req(
                port,
                "POST",
                "/api/v1/dns/resolve",
                {
                    "qname": "api.tinkiy.local",
                    "rdata": "10.40.10.20",
                    "key_tag": patch.TRUST_ANCHOR_KEY_TAG,
                },
            )
            self.assertEqual(st_uns, 403)
            self.assertEqual(err_uns["rcode"], "SERVFAIL")
            self.assertEqual(err_uns["error"], "unsigned_rrset")

            # 3. Alteración de rdata, qname o ttl manteniendo firma original -> 403 SERVFAIL
            for altered_body in (
                {
                    "qname": "api.tinkiy.local",
                    "rdata": "192.0.2.99",
                    "rrsig": valid_sig,
                    "key_tag": patch.TRUST_ANCHOR_KEY_TAG,
                },
                {
                    "qname": "mail.tinkiy.local",
                    "rdata": "10.40.10.20",
                    "rrsig": valid_sig,
                    "key_tag": patch.TRUST_ANCHOR_KEY_TAG,
                },
                {
                    "qname": "api.tinkiy.local",
                    "rdata": "10.40.10.20",
                    "ttl": 600,
                    "rrsig": valid_sig,
                    "key_tag": patch.TRUST_ANCHOR_KEY_TAG,
                },
            ):
                st_alt, err_alt = api_req(port, "POST", "/api/v1/dns/resolve", altered_body)
                self.assertEqual(st_alt, 403)
                self.assertEqual(err_alt["rcode"], "SERVFAIL")

            # 4. Firma expirada y firma aún no vigente -> 403 SERVFAIL
            expired_sig = patch.sign_rrset(
                "api.tinkiy.local", "10.40.10.20", ttl=60, now=int(time.time()) - 120
            )
            st_exp, err_exp = api_req(
                port,
                "POST",
                "/api/v1/dns/resolve",
                {
                    "qname": "api.tinkiy.local",
                    "rdata": "10.40.10.20",
                    "ttl": 60,
                    "rrsig": expired_sig,
                    "key_tag": patch.TRUST_ANCHOR_KEY_TAG,
                },
            )
            self.assertEqual(st_exp, 403)
            self.assertEqual(err_exp["rcode"], "SERVFAIL")
            self.assertEqual(err_exp["error"], "rrsig_expired")

            future_sig = patch.sign_rrset(
                "api.tinkiy.local", "10.40.10.20", ttl=300, now=int(time.time()) + 300
            )
            st_fut, err_fut = api_req(
                port,
                "POST",
                "/api/v1/dns/resolve",
                {
                    "qname": "api.tinkiy.local",
                    "rdata": "10.40.10.20",
                    "ttl": 300,
                    "rrsig": future_sig,
                    "key_tag": patch.TRUST_ANCHOR_KEY_TAG,
                },
            )
            self.assertEqual(st_fut, 403)
            self.assertEqual(err_fut["rcode"], "SERVFAIL")
            self.assertEqual(err_fut["error"], "rrsig_not_yet_valid")

            # 5. key_tag desconocido o zona fuera de ancla de confianza -> 403 SERVFAIL
            st_kt, err_kt = api_req(
                port,
                "POST",
                "/api/v1/dns/resolve",
                {
                    "qname": "api.tinkiy.local",
                    "rdata": "10.40.10.20",
                    "rrsig": valid_sig,
                    "key_tag": 9999,
                },
            )
            self.assertEqual(st_kt, 403)
            self.assertEqual(err_kt["rcode"], "SERVFAIL")
            self.assertEqual(err_kt["error"], "unknown_trust_anchor_key_tag")

            st_zone, err_zone = api_req(
                port,
                "POST",
                "/api/v1/dns/resolve",
                {
                    "qname": "api.external.example",
                    "rdata": "10.40.10.20",
                    "rrsig": valid_sig,
                    "key_tag": patch.TRUST_ANCHOR_KEY_TAG,
                },
            )
            self.assertEqual(st_zone, 403)
            self.assertEqual(err_zone["rcode"], "SERVFAIL")
            self.assertEqual(err_zone["error"], "untrusted_zone_no_anchor")

            # 6. Entradas malformadas -> 400
            for bad_body in (
                {"qname": "", "rdata": "10.40.10.20"},
                {"qname": "api.tinkiy.local", "rdata": "10.40.10.20", "ttl": True},
                {"qname": "api.tinkiy.local\n", "rdata": "10.40.10.20"},
            ):
                st_bad, _ = api_req(port, "POST", "/api/v1/dns/resolve", bad_body)
                self.assertEqual(st_bad, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
