"""Verificación automatizada del Lab 73: confidencialidad mTLS estricta e identidad SPIFFE."""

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


class TestLab73InternalTransitConfidentiality(unittest.TestCase):
    def test_baseline_relays_nominal_and_unverified_mtls_peers(self) -> None:
        vuln = load_mod("lab73_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.TamboServiceMeshHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["mesh_mode"], "permissive-plaintext-allowed")

            st_ok, res_ok = api_req(
                port,
                "POST",
                "/api/v1/mesh/relay",
                {
                    "protocol": "mtls",
                    "peer_spiffe_id": "spiffe://pukara.local/ns/prod/sa/orders-api",
                    "mtls_verified": True,
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["relayed"])
            self.assertTrue(res_ok["encrypted_transit"])

            # Modo permisivo no exige verificación mTLS ni lista blanca de identidad SPIFFE
            st_unv, res_unv = api_req(
                port,
                "POST",
                "/api/v1/mesh/relay",
                {
                    "protocol": "mtls",
                    "peer_spiffe_id": "spiffe://pukara.local/ns/staging/sa/unlisted",
                    "mtls_verified": False,
                },
            )
            self.assertEqual(st_unv, 200)
            self.assertFalse(res_unv["mtls_verified"])
            self.assertNotIn("transit_capture", res_unv)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_strict_mtls_and_exact_spiffe_allowlist(self) -> None:
        patch = load_mod("lab73_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedTamboServiceMeshHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["mesh_mode"], "strict-mtls-spiffe-allowlist")

            # 1. Pares autorizados con mTLS estricto verificado -> 200
            for spiffe_id in sorted(patch.ALLOWED_SPIFFE_IDS):
                st_ok, res_ok = api_req(
                    port,
                    "POST",
                    "/api/v1/mesh/relay",
                    {
                        "protocol": "mtls",
                        "peer_spiffe_id": spiffe_id,
                        "mtls_verified": True,
                    },
                )
                self.assertEqual(st_ok, 200)
                self.assertTrue(res_ok["relayed"])
                self.assertTrue(res_ok["encrypted_transit"])

            # 2. Protocolos en texto claro o variantes no estrictas -> 403
            for bad_proto in ("http", "https", "tls", "MTLS"):
                st_p, err_p = api_req(
                    port,
                    "POST",
                    "/api/v1/mesh/relay",
                    {
                        "protocol": bad_proto,
                        "peer_spiffe_id": "spiffe://pukara.local/ns/prod/sa/orders-api",
                        "mtls_verified": True,
                    },
                )
                self.assertEqual(st_p, 403)
                self.assertEqual(err_p["error"], "strict_mtls_required")

            # 3. mtls_verified distinto de booleano True -> 403
            for bad_verified in (False, 1, "true", None):
                st_v, err_v = api_req(
                    port,
                    "POST",
                    "/api/v1/mesh/relay",
                    {
                        "protocol": "mtls",
                        "peer_spiffe_id": "spiffe://pukara.local/ns/prod/sa/orders-api",
                        "mtls_verified": bad_verified,
                    },
                )
                self.assertEqual(st_v, 403)
                self.assertEqual(err_v["error"], "mtls_peer_not_verified")

            # 4. Identidades SPIFFE fuera de lista blanca exacta o malformadas -> 403
            bad_identities = (
                "spiffe://pukara.local/ns/prod/sa/unknown-svc",
                "spiffe://other.local/ns/prod/sa/orders-api",
                "spiffe://pukara.local/ns/prod/sa/orders-api/extra",
                "spiffe://pukara.local/ns/prod/sa/orders-api ",
                "spiffe://pukara.local/ns/prod/../prod/sa/orders-api",
            )
            for bad_id in bad_identities:
                st_id, err_id = api_req(
                    port,
                    "POST",
                    "/api/v1/mesh/relay",
                    {
                        "protocol": "mtls",
                        "peer_spiffe_id": bad_id,
                        "mtls_verified": True,
                    },
                )
                self.assertEqual(st_id, 403, f"Se esperaba 403 para {bad_id}")
                self.assertEqual(err_id["error"], "unauthorized_spiffe_identity")

            # 5. Campos faltantes -> 400
            st_miss, _ = api_req(port, "POST", "/api/v1/mesh/relay", {"protocol": "mtls"})
            self.assertEqual(st_miss, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
