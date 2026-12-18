"""Verificación automatizada del Lab 78: política de pares y cryptokey routing WireGuard."""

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


class TestLab78WireGuardTunnelPolicy(unittest.TestCase):
    def test_baseline_admits_nominal_peer_and_lacks_prefix_restriction(self) -> None:
        vuln = load_mod("lab78_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.AndesTunnelGateHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["tunnel_mode"], "permissive-cryptokey-routing")

            st_ok, res_ok = api_req(
                port,
                "POST",
                "/api/v1/wg/admit",
                {
                    "peer_pubkey": vuln.BRANCH_01_PUBKEY,
                    "allowed_ips": ["10.66.10.0/24"],
                    "source_ip": "10.66.10.25",
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["admitted"])
            self.assertNotIn("internal_route_exposure", res_ok)

            # Escenario base no valida allowlist ni subredes específicas
            st_unreg, res_unreg = api_req(
                port,
                "POST",
                "/api/v1/wg/admit",
                {
                    "peer_pubkey": "unregistered-test-peer-key",
                    "allowed_ips": ["10.66.99.0/24"],
                    "source_ip": "10.66.99.5",
                },
            )
            self.assertEqual(st_unreg, 200)
            self.assertTrue(res_unreg["admitted"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_peer_allowlist_specific_non_overlapping_subnets_and_source_ip(self) -> None:
        patch = load_mod("lab78_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedAndesTunnelGateHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["tunnel_mode"], "strict-cryptokey-allowlist")

            # 1. Pares fijados con subred específica y source_ip válida -> 200
            for pubkey, cidrs, src in (
                (patch.BRANCH_01_PUBKEY, ["10.66.10.0/24"], "10.66.10.15"),
                (patch.BRANCH_01_PUBKEY, ["10.66.10.64/26"], "10.66.10.70"),
                (patch.OPS_ADMIN_PUBKEY, ["10.66.20.10/32"], "10.66.20.10"),
            ):
                st_ok, res_ok = api_req(
                    port,
                    "POST",
                    "/api/v1/wg/admit",
                    {"peer_pubkey": pubkey, "allowed_ips": cidrs, "source_ip": src},
                )
                self.assertEqual(st_ok, 200, f"Se esperaba 200 para {cidrs} / {src}")
                self.assertTrue(res_ok["admitted"])
                self.assertEqual(res_ok["source_ip"], src)

            # 2. Clave pública no registrada -> 403
            st_pub, err_pub = api_req(
                port,
                "POST",
                "/api/v1/wg/admit",
                {
                    "peer_pubkey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "allowed_ips": ["10.66.10.0/24"],
                    "source_ip": "10.66.10.15",
                },
            )
            self.assertEqual(st_pub, 403)
            self.assertEqual(err_pub["error"], "untrusted_peer_pubkey")

            # 3. Prefijo 0.0.0.0/0, ::/0 o prefijo amplio (< /24) -> 403
            for broad_cidr, expected_err in (
                ("0.0.0.0/0", "default_route_allowed_ips_forbidden"),
                ("::/0", "default_route_allowed_ips_forbidden"),
                ("10.66.0.0/16", "overly_broad_allowed_ips_prefix"),
                ("10.66.10.0/23", "overly_broad_allowed_ips_prefix"),
            ):
                st_b, err_b = api_req(
                    port,
                    "POST",
                    "/api/v1/wg/admit",
                    {
                        "peer_pubkey": patch.BRANCH_01_PUBKEY,
                        "allowed_ips": [broad_cidr],
                        "source_ip": "10.66.10.15",
                    },
                )
                self.assertEqual(st_b, 403, f"Se esperaba 403 para {broad_cidr}")
                self.assertEqual(err_b["error"], expected_err)

            # 4. Rutas solapadas dentro de la misma petición o contra otro par -> 403
            st_self_ov, err_self_ov = api_req(
                port,
                "POST",
                "/api/v1/wg/admit",
                {
                    "peer_pubkey": patch.BRANCH_01_PUBKEY,
                    "allowed_ips": ["10.66.10.0/24", "10.66.10.128/25"],
                    "source_ip": "10.66.10.130",
                },
            )
            self.assertEqual(st_self_ov, 403)
            self.assertEqual(err_self_ov["error"], "overlapping_allowed_ips_routes")

            st_peer_ov, err_peer_ov = api_req(
                port,
                "POST",
                "/api/v1/wg/admit",
                {
                    "peer_pubkey": patch.BRANCH_01_PUBKEY,
                    "allowed_ips": ["10.66.20.0/24"],
                    "source_ip": "10.66.20.10",
                },
            )
            self.assertEqual(st_peer_ov, 403)
            self.assertEqual(err_peer_ov["error"], "overlapping_peer_route_conflict")

            # 5. Subred específica fuera de la asignada al par -> 403
            st_unpinned, err_unpinned = api_req(
                port,
                "POST",
                "/api/v1/wg/admit",
                {
                    "peer_pubkey": patch.BRANCH_01_PUBKEY,
                    "allowed_ips": ["10.66.99.0/24"],
                    "source_ip": "10.66.99.10",
                },
            )
            self.assertEqual(st_unpinned, 403)
            self.assertEqual(err_unpinned["error"], "allowed_ips_not_pinned_to_peer")

            # 6. source_ip fuera de allowed_ips -> 403
            st_src, err_src = api_req(
                port,
                "POST",
                "/api/v1/wg/admit",
                {
                    "peer_pubkey": patch.BRANCH_01_PUBKEY,
                    "allowed_ips": ["10.66.10.0/24"],
                    "source_ip": "10.66.20.10",
                },
            )
            self.assertEqual(st_src, 403)
            self.assertEqual(err_src["error"], "source_ip_outside_allowed_ips")

            # 7. CIDR con bits de host o IP inválida -> 400
            for bad_body in (
                {
                    "peer_pubkey": patch.BRANCH_01_PUBKEY,
                    "allowed_ips": ["10.66.10.5/24"],
                    "source_ip": "10.66.10.5",
                },
                {
                    "peer_pubkey": patch.BRANCH_01_PUBKEY,
                    "allowed_ips": [],
                    "source_ip": "10.66.10.5",
                },
                {
                    "peer_pubkey": patch.BRANCH_01_PUBKEY,
                    "allowed_ips": ["10.66.10.0/24"],
                    "source_ip": "invalid-ip",
                },
            ):
                st_bad, _ = api_req(port, "POST", "/api/v1/wg/admit", bad_body)
                self.assertEqual(st_bad, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
