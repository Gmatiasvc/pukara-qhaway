"""Verificación automatizada del Lab 53: atestación firmada y limitador de tasa deslizante."""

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
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    headers = {"Content-Type": "application/json"}
    if extra_headers:
        headers.update(extra_headers)
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab53MobileGatewayHardening(unittest.TestCase):
    def test_baseline_accepts_static_key_and_self_asserted_header_without_rate_limit(self) -> None:
        vuln = load_mod("lab53_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.TamboMobileBffHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["gateway_mode"], "unverified-client-headers-no-ratelimit")

            hdrs = {
                "X-Mobile-Api-Key": vuln.SHARED_MOBILE_API_KEY,
                "X-Device-Integrity": "passed",
            }
            for idx in range(7):
                st_t, tel = api_req(
                    port,
                    "POST",
                    "/api/v1/bff/telemetry",
                    {"device_id": "dev-01", "event": f"ping-{idx}"},
                    extra_headers={"X-Mobile-Api-Key": vuln.SHARED_MOBILE_API_KEY},
                )
                self.assertEqual(st_t, 200)
                self.assertFalse(tel["rate_limited"])

            st_p, pay = api_req(
                port,
                "POST",
                "/api/v1/bff/payouts",
                {"amount": 50, "recipient": "merchant-qa"},
                extra_headers=hdrs,
            )
            self.assertEqual(st_p, 200)
            self.assertEqual(pay["status"], "approved")
            self.assertTrue(pay["trusted_header_mode"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_challenge_attestation_and_rejects_unsigned_headers(self) -> None:
        patch = load_mod("lab53_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedTamboMobileBffHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["rate_limit_per_window"], 5)

            # 1. Rechaza cabecera autodeclarada no firmada X-Device-Integrity
            st_hdr, err_hdr = api_req(
                port,
                "POST",
                "/api/v1/bff/payouts",
                {"amount": 100, "recipient": "merchant-qa"},
                extra_headers={"X-Device-Integrity": "passed"},
            )
            self.assertEqual(st_hdr, 403)
            self.assertEqual(err_hdr["error"], "unsigned_integrity_header_rejected")

            # 2. Rechaza falta de atestación firmada
            st_miss, err_miss = api_req(
                port,
                "POST",
                "/api/v1/bff/payouts",
                {"amount": 100, "recipient": "merchant-qa"},
            )
            self.assertEqual(st_miss, 403)
            self.assertEqual(err_miss["error"], "signed_attestation_required")

            # 3. Flujo válido: obtiene nonce de desafío y firma atestación HMAC
            st_ch, ch = api_req(
                port,
                "POST",
                "/api/v1/bff/challenge",
                {"device_id": "dev-pixel-01"},
            )
            self.assertEqual(st_ch, 200)
            nonce = ch["nonce"]

            bad_att = patch.sign_device_attestation(nonce, "dev-pixel-01")
            bad_att["signature"] = "0" * 64
            st_sig, err_sig = api_req(
                port,
                "POST",
                "/api/v1/bff/payouts",
                {"amount": 100, "recipient": "merchant-qa", "attestation": bad_att},
            )
            self.assertEqual(st_sig, 403)
            self.assertEqual(err_sig["error"], "invalid_attestation_signature")

            # 4. Atestación válida sobre el nonce emitido aprueba el desembolso
            good_att = patch.sign_device_attestation(nonce, "dev-pixel-01")
            st_ok, ok_pay = api_req(
                port,
                "POST",
                "/api/v1/bff/payouts",
                {"amount": 100, "recipient": "merchant-qa", "attestation": good_att},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_pay["status"], "approved")
            self.assertEqual(ok_pay["attested_device_id"], "dev-pixel-01")

            # 5. Reutilizar el mismo nonce falla por consumo previo (anti-replay)
            st_rep, err_rep = api_req(
                port,
                "POST",
                "/api/v1/bff/payouts",
                {"amount": 100, "recipient": "merchant-qa", "attestation": good_att},
            )
            self.assertEqual(st_rep, 403)
            self.assertEqual(err_rep["error"], "nonce_already_consumed")

            # 6. Verifica expiración y veredicto insuficiente en verify_device_attestation
            st_ch2, ch2 = api_req(
                port,
                "POST",
                "/api/v1/bff/challenge",
                {"device_id": "dev-pixel-02"},
            )
            self.assertEqual(st_ch2, 200)
            state = patch._get_state(srv)
            att2 = patch.sign_device_attestation(ch2["nonce"], "dev-pixel-02")
            self.assertEqual(
                patch.verify_device_attestation(state, att2, now=time.time() + 120),
                (False, "challenge_nonce_expired"),
            )
            weak_att = patch.sign_device_attestation(
                ch2["nonce"],
                "dev-pixel-02",
                verdict="MEETS_BASIC_INTEGRITY",
            )
            self.assertEqual(
                patch.verify_device_attestation(state, weak_att),
                (False, "insufficient_integrity_verdict"),
            )
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_sliding_window_rate_limit_429(self) -> None:
        patch = load_mod("lab53_patch_rl", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.RATE_LIMIT_PER_WINDOW, 5)

        limiter = patch.SlidingWindowLimiter(limit=5, window_seconds=60)
        for i in range(5):
            allowed, rem = limiter.allow("client-a", now=1000.0 + i)
            self.assertTrue(allowed)
            self.assertEqual(rem, 4 - i)
        allowed_6, retry = limiter.allow("client-a", now=1010.0)
        self.assertFalse(allowed_6)
        self.assertGreaterEqual(retry, 1)
        allowed_after, _ = limiter.allow("client-a", now=1061.0)
        self.assertTrue(allowed_after)

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedTamboMobileBffHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            # Telemetría permite exactamente 5 peticiones y responde 429 en la sexta
            for i in range(5):
                st, res = api_req(
                    port,
                    "POST",
                    "/api/v1/bff/telemetry",
                    {"device_id": "dev-rl", "event": f"evt-{i}"},
                )
                self.assertEqual(st, 200)
                self.assertEqual(res["remaining_quota"], 4 - i)

            st_429, err_429 = api_req(
                port,
                "POST",
                "/api/v1/bff/telemetry",
                {"device_id": "dev-rl", "event": "evt-6"},
            )
            self.assertEqual(st_429, 429)
            self.assertEqual(err_429["error"], "rate_limit_exceeded")

            # Payouts también aplica RATE_LIMIT_PER_WINDOW = 5 y devuelve 429 en la sexta
            for i in range(5):
                st_c, ch = api_req(
                    port,
                    "POST",
                    "/api/v1/bff/challenge",
                    {"device_id": "dev-pay"},
                )
                self.assertEqual(st_c, 200)
                att = patch.sign_device_attestation(ch["nonce"], "dev-pay")
                st_p, _ = api_req(
                    port,
                    "POST",
                    "/api/v1/bff/payouts",
                    {"amount": 25, "recipient": f"dest-{i}", "attestation": att},
                )
                self.assertEqual(st_p, 200)

            st_p429, err_p429 = api_req(
                port,
                "POST",
                "/api/v1/bff/payouts",
                {"amount": 25, "recipient": "dest-6"},
            )
            self.assertEqual(st_p429, 429)
            self.assertEqual(err_p429["error"], "rate_limit_exceeded")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
