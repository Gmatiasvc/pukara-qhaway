"""Verificación automatizada del Lab 41: aislamiento multi-inquilino en bróker de mensajería."""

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


def api_req(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=req_headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab41MessageBrokerIsolation(unittest.TestCase):
    def test_baseline_publishes_and_consumes_nominal_topics_without_auth(self) -> None:
        vuln = load_mod("lab41_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.ChaskiBrokerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["isolation_mode"], "unauthenticated-shared-topics")

            st_pub, pub_res = api_req(
                port,
                "POST",
                "/api/v1/broker/publish",
                {
                    "topic": "events.tenant_a.orders",
                    "publisher": "tenant_a_checkout",
                    "payload": {"order_id": "ORD-4102"},
                },
            )
            self.assertEqual(st_pub, 201)
            self.assertEqual(pub_res["topic"], "events.tenant_a.orders")

            st_con, con_res = api_req(port, "GET", "/api/v1/broker/consume?topic=events.public.announcements")
            self.assertEqual(st_con, 200)
            self.assertGreaterEqual(con_res["count"], 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_hmac_principal_and_strict_topic_acl(self) -> None:
        patch = load_mod("lab41_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedChaskiBrokerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]

            # 1. Rechaza peticiones sin token válido (también ignora cabeceras falsificadas)
            for hdrs in (
                {},
                {"X-Tenant-Id": "tenant_b"},
                {"Authorization": "Bearer malformed.token"},
                {"Authorization": f"Bearer {patch.issue_principal_token('tenant_a', ttl_seconds=-10)}"},
            ):
                st_u, err_u = api_req(port, "GET", "/api/v1/broker/consume?topic=events.public.announcements", headers=hdrs)
                self.assertEqual(st_u, 401)
                self.assertEqual(err_u["error"], "unauthorized")

            # 2. Emisión de token HMAC-SHA256 válido para tenant_a y rechazo de secreto inválido
            st_bad_cred, _ = api_req(
                port,
                "POST",
                "/api/v1/broker/token",
                {"principal": "tenant_a", "secret": "wrong"},
            )
            self.assertEqual(st_bad_cred, 401)

            st_tok, tok_res = api_req(
                port,
                "POST",
                "/api/v1/broker/token",
                {"principal": "tenant_a", "secret": patch.PRINCIPAL_SECRETS["tenant_a"]},
            )
            self.assertEqual(st_tok, 200)
            hdr_a = {"Authorization": f"Bearer {tok_res['token']}"}

            # 3. /topics solo lista tópicos visibles para tenant_a
            st_topics, topics_res = api_req(port, "GET", "/api/v1/broker/topics", headers=hdr_a)
            self.assertEqual(st_topics, 200)
            self.assertIn("events.public.announcements", topics_res["topics"])
            self.assertIn("events.tenant_a.orders", topics_res["topics"])
            self.assertTrue(all(not name.startswith("events.tenant_b.") for name in topics_res["topics"]))

            # 4. tenant_a accede a events.public.* y events.tenant_a.* (vinculando publisher al principal real)
            st_pub_a, pub_a = api_req(
                port,
                "POST",
                "/api/v1/broker/publish",
                {"topic": "events.tenant_a.telemetry", "publisher": "tenant_b", "payload": {"ok": True}},
                headers=hdr_a,
            )
            self.assertEqual(st_pub_a, 201)
            self.assertEqual(pub_a["principal"], "tenant_a")

            st_con_a, con_a = api_req(
                port,
                "GET",
                "/api/v1/broker/consume?topic=events.tenant_a.telemetry",
                headers=hdr_a,
            )
            self.assertEqual(st_con_a, 200)
            self.assertEqual(con_a["messages"][0]["publisher"], "tenant_a")

            st_con_pub, _ = api_req(
                port,
                "GET",
                "/api/v1/broker/consume?topic=events.public.announcements",
                headers=hdr_a,
            )
            self.assertEqual(st_con_pub, 200)

            # 5. tenant_a recibe 403 fuera de alcance (incluyendo tópicos inexistentes de tenant_b)
            for forbidden_topic in ("events.tenant_b.payroll", "events.tenant_b.missing"):
                st_f1, err_f1 = api_req(
                    port,
                    "GET",
                    f"/api/v1/broker/consume?topic={forbidden_topic}",
                    headers=hdr_a,
                )
                self.assertEqual(st_f1, 403)
                self.assertEqual(err_f1["error"], "topic_acl_denied")

                st_f2, err_f2 = api_req(
                    port,
                    "POST",
                    "/api/v1/broker/publish",
                    {"topic": forbidden_topic, "payload": {"x": 1}},
                    headers=hdr_a,
                )
                self.assertEqual(st_f2, 403)
                self.assertEqual(err_f2["error"], "topic_acl_denied")

            # 6. tenant_b accede a su propio prefijo y recibe 403 en events.tenant_a.*
            hdr_b = {"Authorization": f"Bearer {patch.issue_principal_token('tenant_b')}"}
            st_b_ok, b_data = api_req(
                port,
                "GET",
                "/api/v1/broker/consume?topic=events.tenant_b.payroll",
                headers=hdr_b,
            )
            self.assertEqual(st_b_ok, 200)
            self.assertEqual(b_data["messages"][0]["payload"]["settlement_ref"], "pq_demo_41_rotated_payroll_ref")

            st_b_forb, _ = api_req(
                port,
                "GET",
                "/api/v1/broker/consume?topic=events.tenant_a.orders",
                headers=hdr_b,
            )
            self.assertEqual(st_b_forb, 403)

            # 7. Rechaza sintaxis de tópico inválida o comodines con 400
            for bad_topic in ("events.tenant_a.*", "events..payroll", "tenant_a.orders"):
                st_bad, err_bad = api_req(
                    port,
                    "GET",
                    f"/api/v1/broker/consume?topic={bad_topic}",
                    headers=hdr_a,
                )
                self.assertEqual(st_bad, 400)
                self.assertEqual(err_bad["error"], "invalid_topic_name")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
