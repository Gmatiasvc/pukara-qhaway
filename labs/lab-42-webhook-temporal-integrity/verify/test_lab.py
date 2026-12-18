"""Verificación automatizada del Lab 42: integridad temporal, firma HMAC y anti-replay en webhooks."""

from concurrent.futures import ThreadPoolExecutor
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


def raw_req(
    port: int,
    method: str,
    path: str,
    raw_body: str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    conn.request(method, path, body=raw_body, headers=req_headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab42WebhookTemporalIntegrity(unittest.TestCase):
    def test_baseline_accepts_unsigned_and_replayed_nominal_events(self) -> None:
        vuln = load_mod("lab42_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.KunturHooksHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = raw_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["webhook_policy"], "unsigned-no-replay-protection")

            payload = json.dumps(
                {"event_id": "evt-invoice-001", "event_type": "invoice.paid", "amount": 120.0, "currency": "PEN"}
            )
            st_1, res_1 = raw_req(port, "POST", "/api/v1/webhooks/dispatch", raw_body=payload)
            self.assertEqual(st_1, 200)
            self.assertEqual(res_1["delivery_count"], 1)
            self.assertFalse(res_1["signature_verified"])

            # Baseline acepta el reenvío idéntico sin verificar nonce ni marca temporal
            st_2, res_2 = raw_req(port, "POST", "/api/v1/webhooks/dispatch", raw_body=payload)
            self.assertEqual(st_2, 200)
            self.assertEqual(res_2["delivery_count"], 2)
            self.assertTrue(res_2["replay_accepted"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_hmac_timestamp_window_and_thread_safe_nonce_cache(self) -> None:
        patch = load_mod("lab42_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedKunturHooksHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = raw_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["webhook_policy"], "hmac-sha256-timestamp-nonce")
            self.assertEqual(health["max_skew_seconds"], 300)

            now_ts = int(time.time())
            raw_body = json.dumps(
                {
                    "event_id": "evt-payout-901",
                    "event_type": "payout.settled",
                    "amount": 500.0,
                    "currency": "PEN",
                },
                separators=(",", ":"),
            )
            nonce_1 = "nonce_valid_000001"
            sig_1 = patch.sign_webhook(now_ts, nonce_1, raw_body)
            valid_headers = {
                "X-Webhook-Timestamp": str(now_ts),
                "X-Webhook-Nonce": nonce_1,
                "X-Webhook-Signature": sig_1,
            }

            # 1. Solicitud válida -> 200
            st_ok, ok_res = raw_req(port, "POST", "/api/v1/webhooks/dispatch", raw_body=raw_body, headers=valid_headers)
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_res["integrity"], "verified-hmac-ts-nonce")

            # 2. Reenvío con mismo nonce -> 409 Conflict
            st_rep, err_rep = raw_req(port, "POST", "/api/v1/webhooks/dispatch", raw_body=raw_body, headers=valid_headers)
            self.assertEqual(st_rep, 409)
            self.assertEqual(err_rep["error"], "duplicate_nonce_replay")

            # 3. Reenvío concurrente sobre el mismo nonce -> exactamente 1 éxito (200) y resto 409
            nonce_conc = "nonce_concurrent_0002"
            sig_conc = patch.sign_webhook(now_ts, nonce_conc, raw_body)
            conc_headers = {
                "X-Webhook-Timestamp": str(now_ts),
                "X-Webhook-Nonce": nonce_conc,
                "X-Webhook-Signature": sig_conc,
            }
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(
                    pool.map(
                        lambda _: raw_req(port, "POST", "/api/v1/webhooks/dispatch", raw_body=raw_body, headers=conc_headers)[0],
                        range(8),
                    )
                )
            self.assertEqual(results.count(200), 1)
            self.assertEqual(results.count(409), 7)

            # 4. Rechaza falta de cabeceras, firma inválida o cuerpo alterado
            st_miss, err_miss = raw_req(port, "POST", "/api/v1/webhooks/dispatch", raw_body=raw_body)
            self.assertEqual(st_miss, 401)
            self.assertEqual(err_miss["error"], "missing_integrity_headers")

            tampered_body = raw_body.replace("500.0", "9999.0")
            nonce_2 = "nonce_tamper_000003"
            sig_2 = patch.sign_webhook(now_ts, nonce_2, raw_body)
            st_tamp, err_tamp = raw_req(
                port,
                "POST",
                "/api/v1/webhooks/dispatch",
                raw_body=tampered_body,
                headers={
                    "X-Webhook-Timestamp": str(now_ts),
                    "X-Webhook-Nonce": nonce_2,
                    "X-Webhook-Signature": sig_2,
                },
            )
            self.assertEqual(st_tamp, 401)
            self.assertEqual(err_tamp["error"], "invalid_hmac_signature")

            # 5. Rechaza marcas temporales fuera de ventana (> 300s pasado o futuro)
            for skew in (-305, 305):
                bad_ts = now_ts + skew
                nonce_skew = f"nonce_skew_{abs(skew)}_0004"
                sig_skew = patch.sign_webhook(bad_ts, nonce_skew, raw_body)
                st_exp, err_exp = raw_req(
                    port,
                    "POST",
                    "/api/v1/webhooks/dispatch",
                    raw_body=raw_body,
                    headers={
                        "X-Webhook-Timestamp": str(bad_ts),
                        "X-Webhook-Nonce": nonce_skew,
                        "X-Webhook-Signature": sig_skew,
                    },
                )
                self.assertEqual(st_exp, 401)
                self.assertEqual(err_exp["error"], "timestamp_outside_window")

            # 6. Acepta el límite exacto de 295s dentro de ventana
            edge_ts = now_ts - 295
            nonce_edge = "nonce_edge_valid_005"
            sig_edge = patch.sign_webhook(edge_ts, nonce_edge, raw_body)
            st_edge, _ = raw_req(
                port,
                "POST",
                "/api/v1/webhooks/dispatch",
                raw_body=raw_body,
                headers={
                    "X-Webhook-Timestamp": str(edge_ts),
                    "X-Webhook-Nonce": nonce_edge,
                    "X-Webhook-Signature": sig_edge,
                },
            )
            self.assertEqual(st_edge, 200)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
