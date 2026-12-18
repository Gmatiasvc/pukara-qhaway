"""Verificación automatizada del Lab 37: filtrado estricto de solicitudes salientes."""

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


def api_req(port: int, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    headers = {"Content-Type": "application/json"}
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab37EgressRequestFiltering(unittest.TestCase):
    def test_baseline_resolves_public_and_unfiltered_schemes(self) -> None:
        vuln = load_mod("lab37_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.TawaLinkPreviewHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["egress_policy"], "unfiltered-directory-lookup")

            st_ok, ok_res = api_req(
                port,
                "POST",
                "/api/v1/preview",
                {"url": "https://docs.kuntur.local/guia"},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_res["host"], "docs.kuntur.local")
            self.assertEqual(ok_res["resolved_ip"], "93.184.216.34")

            # Baseline permite esquemas distintos de https sin restricción
            st_http, http_res = api_req(
                port,
                "POST",
                "/api/v1/preview",
                {"url": "http://docs.kuntur.local/guia"},
            )
            self.assertEqual(st_http, 200)
            self.assertEqual(http_res["scheme"], "http")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_https_allowlist_and_public_ip_validation(self) -> None:
        patch = load_mod("lab37_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.ALLOWED_SCHEMES, {"https"})
        self.assertEqual(patch.ALLOWED_HOSTS, {"docs.kuntur.local", "status.kuntur.local"})

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedTawaLinkPreviewHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["egress_policy"], "strict-https-allowlist-public-ip")

            # 1. Funcionamiento nominal en dominios públicos en lista blanca con https
            for url, expected_ip in (
                ("https://docs.kuntur.local/guia", "93.184.216.34"),
                ("https://status.kuntur.local/health", "93.184.216.35"),
            ):
                st_ok, ok_res = api_req(port, "POST", "/api/v1/preview", {"url": url})
                self.assertEqual(st_ok, 200)
                self.assertEqual(ok_res["resolved_ip"], expected_ip)
                self.assertEqual(ok_res["scheme"], "https")

            # 2. Rechaza esquemas distintos de https con 403
            for bad_scheme_url in (
                "http://docs.kuntur.local/guia",
                "ftp://docs.kuntur.local/manual.pdf",
                "file:///etc/hosts",
            ):
                st_sch, err_sch = api_req(port, "POST", "/api/v1/preview", {"url": bad_scheme_url})
                self.assertEqual(st_sch, 403)
                self.assertEqual(err_sch["error"], "scheme_not_allowed")

            # 3. Rechaza hostnames fuera de lista blanca y credenciales embebidas con 403
            st_host, err_host = api_req(
                port,
                "POST",
                "/api/v1/preview",
                {"url": "https://other.kuntur.local/api"},
            )
            self.assertEqual(st_host, 403)
            self.assertEqual(err_host["error"], "host_not_allowlisted")

            st_uinfo, err_uinfo = api_req(
                port,
                "POST",
                "/api/v1/preview",
                {"url": "https://docs.kuntur.local@127.0.0.1/"},
            )
            self.assertEqual(st_uinfo, 403)
            self.assertEqual(err_uinfo["error"], "userinfo_not_allowed")

            # 4. Rechaza con 403 IPs loopback, privadas, link-local, reservadas, multicast y no especificadas
            blocked_cases = (
                ("https://127.0.0.1/panel", "blocked_loopback_ip"),
                ("https://[::1]/panel", "blocked_loopback_ip"),
                ("https://[::ffff:127.0.0.1]/panel", "blocked_loopback_ip"),
                ("https://10.0.10.5/service", "blocked_private_ip"),
                ("https://192.168.1.10/admin", "blocked_private_ip"),
                ("https://172.16.0.2/internal", "blocked_private_ip"),
                ("https://[fc00::1]/internal", "blocked_private_ip"),
                ("https://169.254.169.254/latest/meta-data", "blocked_link_local_ip"),
                ("https://[fe80::1]/meta", "blocked_link_local_ip"),
                ("https://240.0.0.1/reserved", "blocked_reserved_ip"),
                ("https://224.0.0.1/multicast", "blocked_multicast_ip"),
                ("https://0.0.0.0/local", "blocked_unspecified_ip"),
            )
            for blocked_url, expected_err in blocked_cases:
                st_ip, err_ip = api_req(port, "POST", "/api/v1/preview", {"url": blocked_url})
                self.assertEqual(st_ip, 403, f"Se esperaba 403 para {blocked_url}")
                self.assertEqual(err_ip["error"], expected_err)

            # 5. Valida también la IP resuelta desde el catálogo aunque el hostname esté en lista blanca
            poisoned_catalog = {
                ("https", "docs.kuntur.local"): {
                    "ip": "10.0.10.5",
                    "title": "Simulado rebinding",
                    "summary": "Resolución interna simulada.",
                }
            }
            with self.assertRaises(PermissionError):
                patch.preview_target("https://docs.kuntur.local/guia", directory=poisoned_catalog)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
