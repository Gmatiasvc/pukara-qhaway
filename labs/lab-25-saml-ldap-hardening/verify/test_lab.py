"""Verificación automatizada del Lab 25: SAML XSW y escape LDAP RFC 4515."""

import http.client
import importlib.util
import json
from pathlib import Path
import threading
import unittest
import urllib.parse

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


def wrap_xsw_assertion(sample_xml: str, forged_name_id: str) -> str:
    unsigned_evil = f'<Assertion ID="xsw-evil"><Subject><NameID>{forged_name_id}</NameID></Subject></Assertion>'
    return sample_xml.replace("<Assertion ", unsigned_evil + "<Assertion ", 1)


class TestLab25SamlLdapHardening(unittest.TestCase):
    def test_vulnerable_allows_xsw_and_ldap_filter_injection(self) -> None:
        vuln = load_mod("lab25_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.SamlLdapHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_s, sample = api_req(port, "GET", "/api/v1/saml/sample")
            self.assertEqual(st_s, 200)

            wrapped = wrap_xsw_assertion(sample["saml_xml"], "admin_secops")
            st_acs, acs = api_req(port, "POST", "/api/v1/saml/acs", {"saml_xml": wrapped})
            self.assertEqual(st_acs, 200)
            self.assertEqual(acs["authenticated_as"], "admin_secops")
            self.assertEqual(acs["flag"], vuln.FLAG)

            inj_q = urllib.parse.urlencode({"q": "alice)(role=privileged"})
            st_ldap, ldap = api_req(port, "GET", f"/api/v1/directory/search?{inj_q}")
            self.assertEqual(st_ldap, 200)
            notes = [e.get("note", "") for e in ldap["entries"]]
            self.assertIn(vuln.FLAG, notes)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_blocks_xsw_checks_audience_ttl_and_escapes_rfc4515(self) -> None:
        patch = load_mod("lab25_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedSamlLdapHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            # 1. Rechaza aserción envuelta (XSW)
            _, sample = api_req(port, "GET", "/api/v1/saml/sample")
            wrapped = wrap_xsw_assertion(sample["saml_xml"], "admin_secops")
            st_xsw, err_xsw = api_req(port, "POST", "/api/v1/saml/acs", {"saml_xml": wrapped})
            self.assertEqual(st_xsw, 400)
            self.assertEqual(err_xsw["error"], "ambiguous_saml_structure")

            # 2. Rechaza Audience incorrecto y aserción expirada
            bad_aud = patch.build_sample_saml(audience="other.sp.local")
            self.assertEqual(api_req(port, "POST", "/api/v1/saml/acs", {"saml_xml": bad_aud})[0], 403)
            expired = patch.build_sample_saml(not_before_offset=-1200, not_on_or_after_offset=-60)
            self.assertEqual(api_req(port, "POST", "/api/v1/saml/acs", {"saml_xml": expired})[0], 403)

            # 3. Acepta aserción SAML válida
            st_ok, ok_acs = api_req(port, "POST", "/api/v1/saml/acs", {"saml_xml": sample["saml_xml"]})
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_acs["authenticated_as"], "alice")

            # 4. Escape RFC 4515 neutraliza metacaracteres y comodines LDAP
            self.assertEqual(
                patch.escape_rfc4515("\\*()\x00"),
                r"\5c\2a\28\29\00",
            )
            for payload in ("alice)(role=privileged", "*"):
                q = urllib.parse.urlencode({"q": payload})
                st_l, res_l = api_req(port, "GET", f"/api/v1/directory/search?{q}")
                self.assertEqual(st_l, 200)
                self.assertEqual(res_l["count"], 0)

            # Búsqueda legítima sí encuentra a alice
            st_alice, res_alice = api_req(port, "GET", "/api/v1/directory/search?q=alice")
            self.assertEqual(st_alice, 200)
            self.assertEqual(res_alice["count"], 1)
            self.assertEqual(res_alice["entries"][0]["uid"], "alice")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
