"""Verificación automatizada del Lab 33: Origin allowlist, token HMAC-SHA256 y validación RPC gRPC."""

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


def http_req(
    port: int,
    method: str,
    path: str,
    body: object = None,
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


class TestLab33WebSocketGrpcSecurity(unittest.TestCase):
    def test_vulnerable_accepts_any_origin_and_unsigned_x_role(self) -> None:
        vuln = load_mod("lab33_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.KunturStreamHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            # 1. Handshake WS acepta Origin externo sin token y entrega eventos internos con FLAG
            st_ws, res_ws = http_req(
                port,
                "GET",
                "/ws/handshake",
                headers={"Origin": "https://evil.example"},
            )
            self.assertEqual(st_ws, 200)
            self.assertEqual(res_ws["handshake"], "accepted")
            self.assertEqual(res_ws["events"][1]["flag"], vuln.FLAG)

            # 2. Llamada gRPC confía en x-role: admin sin firma ni validación de esquema
            st_rpc, res_rpc = http_req(
                port,
                "POST",
                "/grpc/TelemetryService/GetSummary",
                body={"node_id": 999, "window_seconds": "unlimited"},
                headers={"x-role": "admin"},
            )
            self.assertEqual(st_rpc, 200)
            self.assertEqual(res_rpc["internal_events"]["flag"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_exact_origin_hmac_token_and_rpc_schema(self) -> None:
        patch = load_mod("lab33_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedKunturStreamHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            viewer_tok = patch.issue_stream_token("operator", "viewer")
            admin_tok = patch.issue_stream_token("admin_kuntur", "admin")
            expired_tok = patch.issue_stream_token("operator", "viewer", ttl_seconds=-10)
            tampered_tok = viewer_tok[:-4] + "0000"

            # 1. Rechaza orígenes no incluidos exactamente en la lista blanca
            for bad_origin in (
                None,
                "http://portal.kuntur.local",
                "https://evil.example",
                "https://portal.kuntur.local.evil.example",
                "https://sub.portal.kuntur.local",
            ):
                hdrs = {"Authorization": f"Bearer {viewer_tok}"}
                if bad_origin is not None:
                    hdrs["Origin"] = bad_origin
                st, res = http_req(port, "GET", "/ws/handshake", headers=hdrs)
                self.assertEqual(st, 403, f"Expected 403 for origin={bad_origin}, got {st}: {res}")
                self.assertEqual(res["error"], "forbidden_origin")

            # 2. Con Origin exacto, rechaza token ausente, manipulado o expirado
            for bad_tok in ("", "invalid", tampered_tok, expired_tok):
                hdrs = {"Origin": "https://portal.kuntur.local"}
                if bad_tok:
                    hdrs["Authorization"] = f"Bearer {bad_tok}"
                st, res = http_req(port, "GET", "/ws/handshake", headers=hdrs)
                self.assertEqual(st, 401)
                self.assertEqual(res["error"], "invalid_or_missing_token")

            # 3. Handshake WS autorizado (Origin exacto + HMAC válido) sin flag
            st_ws_ok, res_ws_ok = http_req(
                port,
                "GET",
                "/ws/handshake",
                headers={
                    "Origin": "https://portal.kuntur.local",
                    "Authorization": f"Bearer {viewer_tok}",
                },
            )
            self.assertEqual(st_ws_ok, 200)
            self.assertEqual(res_ws_ok["channel"], "kuntur-public-telemetry")
            self.assertNotIn("flag", json.dumps(res_ws_ok))

            # 4. gRPC rechaza x-role: admin sin token HMAC válido
            st_noauth, res_noauth = http_req(
                port,
                "POST",
                "/grpc/TelemetryService/GetSummary",
                body={"node_id": "kuntur-core-01"},
                headers={"x-role": "admin"},
            )
            self.assertEqual(st_noauth, 401)
            self.assertEqual(res_noauth["grpc_status"], "UNAUTHENTICATED")

            # 5. gRPC valida estrictamente tipos y campos del mensaje RPC
            bad_rpc_bodies = [
                {},
                {"node_id": 123},
                {"node_id": "INVALID_NODE!"},
                {"node_id": "kuntur-core-01", "window_seconds": True},
                {"node_id": "kuntur-core-01", "window_seconds": 5},
                {"node_id": "kuntur-core-01", "include_internal": "yes"},
                {"node_id": "kuntur-core-01", "extra": "unexpected"},
            ]
            for bad_body in bad_rpc_bodies:
                st_inv, res_inv = http_req(
                    port,
                    "POST",
                    "/grpc/TelemetryService/GetSummary",
                    body=bad_body,
                    headers={"Authorization": f"Bearer {viewer_tok}"},
                )
                self.assertEqual(st_inv, 400, f"Expected 400 for body={bad_body}, got {st_inv}: {res_inv}")
                self.assertEqual(res_inv["grpc_status"], "INVALID_ARGUMENT")

            # 6. Token viewer no puede solicitar include_internal aunque falsifique x-role: admin
            st_perm, res_perm = http_req(
                port,
                "POST",
                "/grpc/TelemetryService/GetSummary",
                body={"node_id": "kuntur-core-01", "include_internal": True},
                headers={"Authorization": f"Bearer {viewer_tok}", "x-role": "admin"},
            )
            self.assertEqual(st_perm, 403)
            self.assertEqual(res_perm["grpc_status"], "PERMISSION_DENIED")

            # 7. Llamada RPC válida con token admin (sin flag)
            st_ok, res_ok = http_req(
                port,
                "POST",
                "/grpc/TelemetryService/GetSummary",
                body={"node_id": "kuntur-core-01", "window_seconds": 300, "include_internal": True},
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(res_ok["grpc_status"], "OK")
            self.assertEqual(res_ok["internal_events"]["policy"], "hardened-grpc")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
