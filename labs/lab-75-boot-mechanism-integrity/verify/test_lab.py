"""Verificación automatizada del Lab 75: integridad SHA-256 canónica y manifiesto HMAC en arranque."""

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


class TestLab75BootMechanismIntegrity(unittest.TestCase):
    def test_baseline_loads_nominal_unit_without_signature_verification(self) -> None:
        vuln = load_mod("lab75_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.SuyayBootGuardHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["boot_mode"], "unsigned-unit-loader")

            nominal_unit = dict(vuln.BASELINE_UNITS["suyay-telemetry.service"])
            st_v, res_v = api_req(port, "POST", "/api/v1/boot/verify", {"unit": nominal_unit})
            self.assertEqual(st_v, 200)
            self.assertTrue(res_v["loaded"])
            self.assertFalse(res_v["integrity_verified"])
            self.assertEqual(res_v["status"], "active")
            self.assertNotIn("runtime_config", res_v)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_canonical_sha256_hmac_and_quarantines_unsigned(self) -> None:
        patch = load_mod("lab75_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))

        # Verifica canonicalización determinista independiente del orden de claves
        unit_a = dict(patch.APPROVED_UNITS["suyay-telemetry.service"])
        unit_b = {k: unit_a[k] for k in reversed(list(unit_a.keys()))}
        self.assertEqual(patch.canonical_unit_sha256(unit_a), patch.canonical_unit_sha256(unit_b))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedSuyayBootGuardHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["boot_mode"], "sha256-hmac-signed-manifest")

            # 1. Unidad aprobada con sha256 canónico y HMAC válido -> 200
            manifest = patch.SIGNED_BOOT_MANIFEST["suyay-telemetry.service"]
            st_ok, res_ok = api_req(
                port,
                "POST",
                "/api/v1/boot/verify",
                {
                    "unit": unit_b,
                    "manifest_sha256": manifest["sha256"],
                    "manifest_hmac": manifest["hmac"],
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["verified"])
            self.assertFalse(res_ok["quarantined"])
            self.assertEqual(res_ok["sha256"], manifest["sha256"])

            # 2. Unidad sin firma de manifiesto -> cuarentena y 403
            st_uns, err_uns = api_req(
                port,
                "POST",
                "/api/v1/boot/verify",
                {"unit": unit_a},
            )
            self.assertEqual(st_uns, 403)
            self.assertTrue(err_uns["quarantined"])
            self.assertEqual(err_uns["error"], "unit_quarantined_unsigned")

            # 3. Descriptor alterado reutilizando el manifiesto original -> hash mismatch (403)
            altered_unit = dict(unit_a)
            altered_unit["exec_start"] = "/usr/local/bin/suyay-telemetry --mode=debug"
            st_alt, err_alt = api_req(
                port,
                "POST",
                "/api/v1/boot/verify",
                {
                    "unit": altered_unit,
                    "manifest_sha256": manifest["sha256"],
                    "manifest_hmac": manifest["hmac"],
                },
            )
            self.assertEqual(st_alt, 403)
            self.assertTrue(err_alt["quarantined"])
            self.assertEqual(err_alt["error"], "unit_quarantined_hash_mismatch")

            # 4. Descriptor alterado con hash recalculado pero firma HMAC forjada -> 403
            altered_sha = patch.canonical_unit_sha256(altered_unit)
            st_hmac, err_hmac = api_req(
                port,
                "POST",
                "/api/v1/boot/verify",
                {
                    "unit": altered_unit,
                    "manifest_sha256": altered_sha,
                    "manifest_hmac": "0" * 64,
                },
            )
            self.assertEqual(st_hmac, 403)
            self.assertTrue(err_hmac["quarantined"])
            self.assertEqual(err_hmac["error"], "unit_quarantined_invalid_hmac")

            # 5. Unidad fuera de catálogo aprobado incluso con HMAC sintético -> 403
            custom_unit = {
                "unit_name": "suyay-custom.service",
                "exec_start": "/usr/local/bin/suyay-custom",
                "user": "suyay-svc",
                "wanted_by": "multi-user.target",
                "restart": "no",
            }
            custom_sha = patch.canonical_unit_sha256(custom_unit)
            st_unlisted, err_unlisted = api_req(
                port,
                "POST",
                "/api/v1/boot/verify",
                {
                    "unit": custom_unit,
                    "manifest_sha256": custom_sha,
                    "manifest_hmac": patch.sign_boot_manifest("suyay-custom.service", custom_sha),
                },
            )
            self.assertEqual(st_unlisted, 403)
            self.assertTrue(err_unlisted["quarantined"])
            self.assertEqual(err_unlisted["error"], "unit_quarantined_untrusted_unit")

            # 6. Estado de unidades refleja la cuarentena sin filtrar claves
            st_u, units_data = api_req(port, "GET", "/api/v1/boot/units")
            self.assertEqual(st_u, 200)
            self.assertEqual(len(units_data["quarantined_units"]), 4)

            # 7. Esquema inválido o inyección de salto de línea -> 400
            bad_unit = dict(unit_a)
            bad_unit["exec_start"] = "/usr/local/bin/app\nExecStartPost=/bin/true"
            st_bad, _ = api_req(port, "POST", "/api/v1/boot/verify", {"unit": bad_unit})
            self.assertEqual(st_bad, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
