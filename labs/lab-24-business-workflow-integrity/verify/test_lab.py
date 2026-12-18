"""Verificación automatizada del Lab 24: máquina de estados finitos en flujos de órdenes."""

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


class TestLab24BusinessWorkflowIntegrity(unittest.TestCase):
    def test_vulnerable_allows_skipping_payment_directly_to_fulfilled(self) -> None:
        vuln = load_mod("lab24_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.FulfillmentHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_tr, tr_data = api_req(
                port,
                "POST",
                "/api/v1/orders/transition",
                {"order_id": "ORD-1001", "target_state": "fulfilled"},
            )
            self.assertEqual(st_tr, 200)
            self.assertEqual(tr_data["order"]["state"], "fulfilled")
            self.assertFalse(tr_data["order"]["paid"])

            st_art, art_data = api_req(port, "GET", "/api/v1/orders/ORD-1001/artifact")
            self.assertEqual(st_art, 200)
            self.assertEqual(art_data["flag"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_rejects_state_skip_with_409_and_enforces_fsm(self) -> None:
        patch = load_mod("lab24_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedFulfillmentHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            # 1. Salto directo created -> fulfilled debe fallar con 409 Conflict
            st_skip, skip_err = api_req(
                port,
                "POST",
                "/api/v1/orders/transition",
                {"order_id": "ORD-1001", "target_state": "fulfilled"},
            )
            self.assertEqual(st_skip, 409)
            self.assertEqual(skip_err["error"], "invalid_state_transition")

            # 2. Pago sin recibo verificado debe fallar con 409
            st_nopay, nopay_err = api_req(
                port,
                "POST",
                "/api/v1/orders/transition",
                {"order_id": "ORD-1001", "target_state": "paid", "payment_tx": "PAY-FORGED"},
            )
            self.assertEqual(st_nopay, 409)
            self.assertEqual(nopay_err["error"], "verified_payment_receipt_required")

            # 3. Retirar artefacto antes de pagar/despachar devuelve 409
            st_early, _ = api_req(port, "GET", "/api/v1/orders/ORD-1001/artifact")
            self.assertEqual(st_early, 409)

            # 4. Flujo legítimo created -> paid -> fulfilled funciona correctamente
            st_pay, pay_data = api_req(port, "POST", "/api/v1/payments/confirm", {"order_id": "ORD-1001"})
            self.assertEqual(st_pay, 200)
            st_paid, _ = api_req(
                port,
                "POST",
                "/api/v1/orders/transition",
                {"order_id": "ORD-1001", "target_state": "paid", "payment_tx": pay_data["payment_tx"]},
            )
            self.assertEqual(st_paid, 200)
            st_ful, _ = api_req(
                port,
                "POST",
                "/api/v1/orders/transition",
                {"order_id": "ORD-1001", "target_state": "fulfilled"},
            )
            self.assertEqual(st_ful, 200)
            st_art, art = api_req(port, "GET", "/api/v1/orders/ORD-1001/artifact")
            self.assertEqual(st_art, 200)
            self.assertEqual(art["status"], "fulfilled-after-payment")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
