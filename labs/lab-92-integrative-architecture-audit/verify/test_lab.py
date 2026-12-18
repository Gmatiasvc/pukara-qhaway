"""Verificación automatizada del Lab 92: estudio de caso integrador."""

import hashlib
import hmac
import http.client
import importlib.util
import inspect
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
    body: dict | bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    if isinstance(body, bytes):
        raw_body = body
    elif body is not None:
        raw_body = json.dumps(body).encode("utf-8")
    else:
        raw_body = None
    conn.request(method, path, body=raw_body, headers=req_headers)
    resp = conn.getresponse()
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, resp_headers, data


class TestLab92IntegrativeArchitectureAudit(unittest.TestCase):
    def test_baseline_monolith_exposes_cross_tenant_orders_and_unsigned_webhook_flag(self) -> None:
        vuln = load_mod("lab92_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.AmachayPlatformSuiteHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, _, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["architecture_mode"], "permissive-monolith")

            # Consulta acotada a tenant-alpha no expone FLAG
            st_alpha, _, alpha_res = api_req(port, "GET", "/api/v1/orders?tenant_id=tenant-alpha")
            self.assertEqual(st_alpha, 200)
            self.assertEqual(alpha_res["count"], 2)
            self.assertNotIn(vuln.FLAG, json.dumps(alpha_res))

            # Consulta sin verificación de inquilino en /api/v1/orders revela ORD-CORE-999 con FLAG
            st_all, _, all_res = api_req(port, "GET", "/api/v1/orders")
            self.assertEqual(st_all, 200)
            self.assertEqual(all_res["count"], 4)
            self.assertIn(vuln.FLAG, json.dumps(all_res))

            # Webhook firmado no expone FLAG; webhook sin firma es aceptado exponiendo FLAG
            raw_wh = json.dumps({"event_id": "evt-01", "event_type": "order.paid"}).encode("utf-8")
            sig = "sha256=" + hmac.new(vuln.WEBHOOK_SECRET, raw_wh, hashlib.sha256).hexdigest()
            st_signed, _, res_signed = api_req(
                port,
                "POST",
                "/api/v1/events/webhook",
                raw_wh,
                headers={"X-Webhook-Signature": sig},
            )
            self.assertEqual(st_signed, 200)
            self.assertTrue(res_signed["signature_verified"])
            self.assertNotIn("platform_config_marker", res_signed)

            st_unsig, _, res_unsig = api_req(port, "POST", "/api/v1/events/webhook", raw_wh)
            self.assertEqual(st_unsig, 200)
            self.assertFalse(res_unsig["signature_verified"])
            self.assertEqual(res_unsig["platform_config_marker"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_all_integrative_invariants_simultaneously(self) -> None:
        patch = load_mod("lab92_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))
        search_src = inspect.getsource(patch.search_orders)
        self.assertIn("WHERE tenant_id = ?", search_src)
        self.assertIn("LIMIT ?", search_src)

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedAmachayPlatformSuiteHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, hdr_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["architecture_mode"], "defense-in-depth-integrated")
            self.assertEqual(hdr_h["x-content-type-options"], "nosniff")

            # 1. Endpoints protegidos requieren token HMAC válido
            st_unauth, hdr_unauth, _ = api_req(port, "GET", "/api/v1/orders")
            self.assertEqual(st_unauth, 401)
            self.assertEqual(hdr_unauth["x-content-type-options"], "nosniff")

            # 2. Autenticación legítima para tenant-alpha
            st_tok, _, tok_res = api_req(
                port,
                "POST",
                "/api/v1/auth/token",
                {"username": "analyst-alpha", "api_key": "pq_demo_alpha_key"},
            )
            self.assertEqual(st_tok, 200)
            auth_hdr = {"Authorization": f"Bearer {tok_res['access_token']}"}

            # 3. /api/v1/orders estrictamente aislado por tenant_id del token y sin campos internos
            st_ord, _, ord_res = api_req(port, "GET", "/api/v1/orders", headers=auth_hdr)
            self.assertEqual(st_ord, 200)
            self.assertEqual(ord_res["tenant_id"], "tenant-alpha")
            self.assertEqual(ord_res["count"], 2)
            for item in ord_res["orders"]:
                self.assertEqual(set(item.keys()), {"id", "order_code", "status", "amount_cents", "channel"})
                self.assertTrue(item["order_code"].startswith("ORD-ALPHA-"))

            # Intento explícito de acceder a otro tenant -> 403
            st_cross, _, err_cross = api_req(
                port, "GET", "/api/v1/orders?tenant_id=tenant-core", headers=auth_hdr
            )
            self.assertEqual(st_cross, 403)
            self.assertEqual(err_cross["error"], "cross_tenant_access_forbidden")

            # 4. /api/v1/orders/search parametrizado y con validación estricta
            st_srch, _, srch_res = api_req(
                port,
                "POST",
                "/api/v1/orders/search",
                {"query": "ORD-ALPHA", "limit": 10},
                headers=auth_hdr,
            )
            self.assertEqual(st_srch, 200)
            self.assertEqual(srch_res["query_mode"], "parameterized-binding")
            self.assertEqual(srch_res["count"], 2)

            st_other, _, other_res = api_req(
                port, "GET", "/api/v1/orders/search?q=ORD-CORE-999", headers=auth_hdr
            )
            self.assertEqual(st_other, 200)
            self.assertEqual(other_res["count"], 0)

            st_bad_q, _, _ = api_req(
                port,
                "POST",
                "/api/v1/orders/search",
                {"query": "ORD!INVALID", "limit": 10},
                headers=auth_hdr,
            )
            self.assertEqual(st_bad_q, 422)

            # 5. Webhooks: firma HMAC obligatoria + ventana temporal + nonce único anti-repetición
            wh_body = json.dumps(
                {
                    "event_id": "evt-alpha-9001",
                    "event_type": "order.settled",
                    "tenant_id": "tenant-alpha",
                    "payload": {"order_code": "ORD-ALPHA-101"},
                }
            ).encode("utf-8")

            # Sin firma -> 401
            st_wh_nosig, _, _ = api_req(port, "POST", "/api/v1/events/webhook", wh_body)
            self.assertEqual(st_wh_nosig, 401)

            # Ventana temporal expirada aunque firma sea válida -> 401
            old_ts = int(time.time()) - 900
            old_hdrs = patch.sign_webhook(wh_body, old_ts, "nonce-old-0001")
            st_wh_old, _, err_old = api_req(port, "POST", "/api/v1/events/webhook", wh_body, headers=old_hdrs)
            self.assertEqual(st_wh_old, 401)
            self.assertEqual(err_old["error"], "webhook_timestamp_out_of_window")

            # Firma válida dentro de ventana con nonce único -> 200
            now_ts = int(time.time())
            good_hdrs = patch.sign_webhook(wh_body, now_ts, "nonce-unique-0001")
            st_wh_ok, _, wh_ok = api_req(port, "POST", "/api/v1/events/webhook", wh_body, headers=good_hdrs)
            self.assertEqual(st_wh_ok, 200)
            self.assertTrue(wh_ok["accepted"])
            self.assertTrue(wh_ok["signature_verified"])
            self.assertTrue(wh_ok["replay_protected"])

            # Reutilización del mismo nonce (repetición) -> 409
            st_wh_rep, _, err_rep = api_req(port, "POST", "/api/v1/events/webhook", wh_body, headers=good_hdrs)
            self.assertEqual(st_wh_rep, 409)
            self.assertEqual(err_rep["error"], "webhook_replay_detected")

            # 6. Registro de auditoría encadenado por SHA-256 verificable e inmutable
            st_chain, _, chain_res = api_req(port, "GET", "/api/v1/audit/chain", headers=auth_hdr)
            self.assertEqual(st_chain, 200)
            self.assertTrue(chain_res["chain_valid"])
            entries = chain_res["entries"]
            self.assertGreaterEqual(len(entries), 6)
            self.assertEqual(entries[0]["prev_hash"], patch.GENESIS_HASH)
            self.assertTrue(patch.verify_audit_chain(entries))
            for i in range(1, len(entries)):
                self.assertEqual(entries[i]["prev_hash"], entries[i - 1]["entry_hash"])

            # Alterar un campo rompe la verificación criptográfica de la cadena SHA-256
            tampered = [dict(e) for e in entries]
            tampered[1]["detail"] = "tampered"
            self.assertFalse(patch.verify_audit_chain(tampered))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
