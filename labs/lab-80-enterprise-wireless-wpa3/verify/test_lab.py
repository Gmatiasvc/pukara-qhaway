"""Verificación automatizada del Lab 80: WPA3 exclusivo, PMF obligatorio y pin RADIUS."""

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


class TestLab80EnterpriseWirelessWpa3(unittest.TestCase):
    def test_baseline_allows_nominal_association_and_lacks_pmf_radius_enforcement(self) -> None:
        vuln = load_mod("lab80_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.WamaniWLANPolicyHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["wlan_mode"], "legacy-downgrade-permissive")

            st_ok, res_ok = api_req(
                port,
                "POST",
                "/api/v1/wlan/associate",
                {
                    "suite": "WPA3-Enterprise",
                    "pmf_mode": "required",
                    "radius_cert_sha256": vuln.EXPECTED_RADIUS_CERT_SHA256,
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["associated"])
            self.assertTrue(res_ok["radius_cert_pinned"])
            self.assertNotIn("corporate_network_key", res_ok)

            # Escenario base acepta asociación sin PMF obligatorio ni pin RADIUS
            st_deg, res_deg = api_req(
                port,
                "POST",
                "/api/v1/wlan/associate",
                {"suite": "WPA2-Enterprise", "pmf_mode": "disabled"},
            )
            self.assertEqual(st_deg, 200)
            self.assertTrue(res_deg["associated"])
            self.assertFalse(res_deg["radius_cert_pinned"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_wpa3_suites_pmf_required_and_exact_radius_pin(self) -> None:
        patch = load_mod("lab80_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))
        self.assertEqual(patch.ALLOWED_SUITES, frozenset({"WPA3-Enterprise", "WPA3-SAE"}))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedWamaniWLANPolicyHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["wlan_mode"], "strict-wpa3-pmf-radius-pinned")

            # 1. Ambas suites WPA3 con PMF required y pin RADIUS exacto -> 200
            for suite in ("WPA3-Enterprise", "WPA3-SAE"):
                st_ok, res_ok = api_req(
                    port,
                    "POST",
                    "/api/v1/wlan/associate",
                    {
                        "suite": suite,
                        "pmf_mode": "required",
                        "radius_cert_sha256": patch.EXPECTED_RADIUS_CERT_SHA256,
                    },
                )
                self.assertEqual(st_ok, 200)
                self.assertTrue(res_ok["associated"])
                self.assertTrue(res_ok["pmf_80211w_enforced"])
                self.assertTrue(res_ok["radius_cert_pinned"])

            # 2. Suites heredadas o variantes no exactas -> 403
            for bad_suite in ("WPA2-PSK", "WPA2-Enterprise", "Open", "wpa3-enterprise", "WPA3-Enterprise "):
                st_s, err_s = api_req(
                    port,
                    "POST",
                    "/api/v1/wlan/associate",
                    {
                        "suite": bad_suite,
                        "pmf_mode": "required",
                        "radius_cert_sha256": patch.EXPECTED_RADIUS_CERT_SHA256,
                    },
                )
                self.assertEqual(st_s, 403, f"Se esperaba 403 para suite={bad_suite!r}")
                self.assertEqual(err_s["error"], "insecure_wlan_suite_rejected")

            # 3. PMF disabled, optional o no exacto -> 403
            for bad_pmf in ("disabled", "optional", "REQUIRED", "required "):
                st_p, err_p = api_req(
                    port,
                    "POST",
                    "/api/v1/wlan/associate",
                    {
                        "suite": "WPA3-Enterprise",
                        "pmf_mode": bad_pmf,
                        "radius_cert_sha256": patch.EXPECTED_RADIUS_CERT_SHA256,
                    },
                )
                self.assertEqual(st_p, 403, f"Se esperaba 403 para pmf_mode={bad_pmf!r}")
                self.assertEqual(err_p["error"], "pmf_required")

            # 4. Huella RADIUS ausente, en mayúsculas o alterada -> 403
            st_miss_pin, err_miss_pin = api_req(
                port,
                "POST",
                "/api/v1/wlan/associate",
                {"suite": "WPA3-Enterprise", "pmf_mode": "required"},
            )
            self.assertEqual(st_miss_pin, 403)
            self.assertEqual(err_miss_pin["error"], "radius_cert_pin_required")

            for bad_pin in (
                "0" * 64,
                patch.EXPECTED_RADIUS_CERT_SHA256.upper(),
                f" {patch.EXPECTED_RADIUS_CERT_SHA256}",
            ):
                st_pin, err_pin = api_req(
                    port,
                    "POST",
                    "/api/v1/wlan/associate",
                    {
                        "suite": "WPA3-Enterprise",
                        "pmf_mode": "required",
                        "radius_cert_sha256": bad_pin,
                    },
                )
                self.assertEqual(st_pin, 403)
                self.assertEqual(err_pin["error"], "radius_cert_pin_mismatch")

            # 5. Campos faltantes o tipos inválidos -> 400
            for bad_body in (
                {"pmf_mode": "required"},
                {"suite": "WPA3-Enterprise"},
                {"suite": "", "pmf_mode": "required"},
            ):
                st_bad, _ = api_req(port, "POST", "/api/v1/wlan/associate", bad_body)
                self.assertEqual(st_bad, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
