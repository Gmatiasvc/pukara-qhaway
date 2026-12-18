"""Verificación automatizada del Lab 20: BOLA multi-tenant vs UUIDv4 y filtro por tenant_id."""

import http.client
import importlib.util
import json
from pathlib import Path
import threading
import unittest
import uuid

LAB_DIR = Path(__file__).resolve().parent.parent


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def api_req(port: int, method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab20ObjectLevelAuthz(unittest.TestCase):
    def test_vulnerable_allows_cross_tenant_sequential_invoice_read(self) -> None:
        vuln = load_mod("lab20_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.BillingHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            status, login_a = api_req(port, "POST", "/api/v1/auth/login", {"username": "user_a", "password": "pq_demo_20_kuntur_a"})
            self.assertEqual(status, 200)
            token_a = login_a["token"]

            status, own_list = api_req(port, "GET", "/api/v1/invoices", token=token_a)
            self.assertEqual(status, 200)
            self.assertEqual([inv["id"] for inv in own_list["invoices"]], [101, 103])

            status, leaked = api_req(port, "GET", "/api/v1/invoices/102", token=token_a)
            self.assertEqual(status, 200)
            self.assertEqual(leaked["invoice"]["tenant_id"], "tenant_b")
            self.assertIn(vuln.FLAG, leaked["invoice"]["private_notes"])
        finally:
            srv.shutdown()
            srv.server_close()
            vuln.DB.close()

    def test_patched_enforces_uuidv4_and_uniform_404_across_tenants(self) -> None:
        patch = load_mod("lab20_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedBillingHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            _, login_a = api_req(port, "POST", "/api/v1/auth/login", {"username": "user_a", "password": "pq_demo_20_kuntur_a"})
            _, login_b = api_req(port, "POST", "/api/v1/auth/login", {"username": "user_b", "password": "pq_demo_20_kuntur_b_priv"})
            token_a = login_a["token"]
            token_b = login_b["token"]

            status, list_a = api_req(port, "GET", "/api/v1/invoices", token=token_a)
            self.assertEqual(status, 200)
            self.assertEqual(len(list_a["invoices"]), 2)
            own_uuid = list_a["invoices"][0]["id"]
            self.assertEqual(uuid.UUID(own_uuid).version, 4)

            status, own_inv = api_req(port, "GET", f"/api/v1/invoices/{own_uuid}", token=token_a)
            self.assertEqual(status, 200)
            self.assertEqual(own_inv["invoice"]["tenant_id"], "tenant_a")

            _, list_b = api_req(port, "GET", "/api/v1/invoices", token=token_b)
            tenant_b_uuid = list_b["invoices"][0]["id"]

            # Acceso cruzado con UUID real de tenant_b y con ID secuencial deben devolver 404 uniforme
            status_cross, err_cross = api_req(port, "GET", f"/api/v1/invoices/{tenant_b_uuid}", token=token_a)
            status_seq, err_seq = api_req(port, "GET", "/api/v1/invoices/102", token=token_a)
            status_missing, err_missing = api_req(port, "GET", f"/api/v1/invoices/{uuid.uuid4()}", token=token_a)
            self.assertEqual((status_cross, err_cross), (404, {"error": "invoice_not_found"}))
            self.assertEqual((status_seq, err_seq), (404, {"error": "invoice_not_found"}))
            self.assertEqual((status_missing, err_missing), (404, {"error": "invoice_not_found"}))
        finally:
            srv.shutdown()
            srv.server_close()
            patch.DB.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
