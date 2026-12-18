"""Verificación automatizada del Lab 52: fijación estricta de pines SPKI en TLS móvil."""

import base64
import hashlib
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


class TestLab52MobileCertificatePinning(unittest.TestCase):
    def test_baseline_accepts_device_trusted_chain_without_pin_check(self) -> None:
        vuln = load_mod("lab52_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.PukaraPinGuardHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["pinning_mode"], "device-store-only-unpinned")

            st_pins, pins = api_req(port, "GET", "/api/v1/tls/pins")
            self.assertEqual(st_pins, 200)
            self.assertFalse(pins["pinning_enforced"])

            st_ok, res = api_req(
                port,
                "POST",
                "/api/v1/tls/pin-verify",
                {"host": "api.pukara.local", "chain": pins["sample_corporate_chain"]},
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res["verified"])
            self.assertFalse(res["pinning_enforced"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_primary_and_backup_spki_pins(self) -> None:
        patch = load_mod("lab52_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(
            patch.CORPORATE_SPKI_PINS,
            frozenset({patch.PRIMARY_SPKI_PIN, patch.BACKUP_SPKI_PIN}),
        )
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedPukaraPinGuardHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertTrue(health["pinning_enforced"])

            # 1. Acepta pin SPKI primario
            primary_chain = patch.build_cert_chain(patch.PRIMARY_SPKI_PIN)
            st_pri, res_pri = api_req(
                port,
                "POST",
                "/api/v1/tls/pin-verify",
                {"host": "api.pukara.local", "chain": primary_chain},
            )
            self.assertEqual(st_pri, 200)
            self.assertTrue(res_pri["pin_matched"])
            self.assertEqual(res_pri["pin_slot"], "primary")
            self.assertTrue(res_pri["session_released"])

            # 2. Acepta pin SPKI de respaldo rotativo
            backup_chain = patch.build_cert_chain(patch.BACKUP_SPKI_PIN)
            st_bkp, res_bkp = api_req(
                port,
                "POST",
                "/api/v1/tls/pin-verify",
                {"host": "api.pukara.local", "chain": backup_chain},
            )
            self.assertEqual(st_bkp, 200)
            self.assertTrue(res_bkp["pin_matched"])
            self.assertEqual(res_bkp["pin_slot"], "backup")

            # 3. Rechaza huella SPKI no fijada incluso con CA corporativa del sistema (403)
            other_pin = base64.b64encode(hashlib.sha256(b"other-unpinned-spki").digest()).decode("ascii")
            unpinned_chain = patch.build_cert_chain(other_pin)
            st_bad_pin, err_pin = api_req(
                port,
                "POST",
                "/api/v1/tls/pin-verify",
                {"host": "api.pukara.local", "chain": unpinned_chain},
            )
            self.assertEqual(st_bad_pin, 403)
            self.assertEqual(err_pin["error"], "spki_pin_mismatch")

            # 4. Rechaza ancla del almacén de usuario aunque presente huella igual (403)
            user_ca_chain = patch.build_cert_chain(
                patch.PRIMARY_SPKI_PIN,
                issuer="Device User Proxy CA",
                trust_store="user",
            )
            st_user, err_user = api_req(
                port,
                "POST",
                "/api/v1/tls/pin-verify",
                {"host": "api.pukara.local", "chain": user_ca_chain},
            )
            self.assertEqual(st_user, 403)
            self.assertEqual(err_user["error"], "untrusted_root_anchor")

            # 5. Rechaza certificado expirado y sujeto distinto (403)
            expired_chain = patch.build_cert_chain(patch.PRIMARY_SPKI_PIN, ttl_seconds=-10)
            st_exp, err_exp = api_req(
                port,
                "POST",
                "/api/v1/tls/pin-verify",
                {"host": "api.pukara.local", "chain": expired_chain},
            )
            self.assertEqual(st_exp, 403)
            self.assertEqual(err_exp["error"], "cert_expired")

            wrong_host_chain = patch.build_cert_chain(patch.PRIMARY_SPKI_PIN, subject="other.pukara.local")
            st_sub, err_sub = api_req(
                port,
                "POST",
                "/api/v1/tls/pin-verify",
                {"host": "api.pukara.local", "chain": wrong_host_chain},
            )
            self.assertEqual(st_sub, 403)
            self.assertEqual(err_sub["error"], "subject_mismatch")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
