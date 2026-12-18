"""Verificación automatizada del Lab 40: consistencia de enmarcado HTTP RFC 9112."""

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


class TestLab40HttpFramingConsistency(unittest.TestCase):
    def test_baseline_forwards_public_requests_and_blocks_direct_internal(self) -> None:
        vuln = load_mod("lab40_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.EdgeProxyHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_acl, _ = api_req(port, "GET", "/internal/audit")
            self.assertEqual(st_acl, 403)

            benign_cl = (
                "POST /api/v1/public/ping HTTP/1.1\r\n"
                "Host: edge.pukara.local\r\n"
                "Content-Length: 4\r\n"
                "\r\n"
                "ping"
            )
            st_ok, ok_res = api_req(port, "POST", "/api/v1/proxy/forward", {"raw_request": benign_cl})
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_res["edge_framing"], "content-length")
            self.assertEqual(ok_res["backend_responses"][0]["status"], 200)

            # Baseline demuestra divergencia de enmarcado entre borde (CL) y backend (TE)
            dual_benign = (
                "POST /api/v1/public/ping HTTP/1.1\r\n"
                "Host: edge.pukara.local\r\n"
                "Content-Length: 5\r\n"
                "Transfer-Encoding: chunked\r\n"
                "\r\n"
                "0\r\n\r\n"
            )
            st_div, div_res = api_req(port, "POST", "/api/v1/proxy/forward", {"raw_request": dual_benign})
            self.assertEqual(st_div, 200)
            self.assertEqual(div_res["edge_framing"], "content-length")
            self.assertEqual(div_res["backend_responses"][0]["backend_framing"], "chunked")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_rfc9112_framing_rules(self) -> None:
        patch = load_mod("lab40_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedEdgeProxyHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_acl, _ = api_req(port, "GET", "/internal/audit")
            self.assertEqual(st_acl, 403)

            # 1. Rechaza coexistencia simultánea de Content-Length y Transfer-Encoding
            cl_and_te = (
                "POST /api/v1/public/ping HTTP/1.1\r\n"
                "Host: edge.pukara.local\r\n"
                "Content-Length: 5\r\n"
                "Transfer-Encoding: chunked\r\n"
                "\r\n"
                "0\r\n\r\n"
            )
            st_1, err_1 = api_req(port, "POST", "/api/v1/proxy/forward", {"raw_request": cl_and_te})
            self.assertEqual(st_1, 400)
            self.assertEqual(err_1["error"], "ambiguous_framing_cl_and_te")

            # 2. Rechaza valores Content-Length duplicados inconsistentes
            dup_cl = (
                "POST /api/v1/public/ping HTTP/1.1\r\n"
                "Host: edge.pukara.local\r\n"
                "Content-Length: 4\r\n"
                "Content-Length: 8\r\n"
                "\r\n"
                "ping"
            )
            st_2, err_2 = api_req(port, "POST", "/api/v1/proxy/forward", {"raw_request": dup_cl})
            self.assertEqual(st_2, 400)
            self.assertEqual(err_2["error"], "conflicting_duplicate_content_length")

            # 3. Rechaza Transfer-Encoding ofuscado o nombres de encabezado inválidos
            obf_te = (
                "POST /api/v1/public/ping HTTP/1.1\r\n"
                "Host: edge.pukara.local\r\n"
                "Transfer-Encoding: xchunked\r\n"
                "\r\n"
                "0\r\n\r\n"
            )
            st_3, err_3 = api_req(port, "POST", "/api/v1/proxy/forward", {"raw_request": obf_te})
            self.assertEqual(st_3, 400)
            self.assertEqual(err_3["error"], "unsupported_or_obfuscated_transfer_encoding")

            bad_hdr = (
                "POST /api/v1/public/ping HTTP/1.1\r\n"
                "Host: edge.pukara.local\r\n"
                "Transfer-Encoding : chunked\r\n"
                "\r\n"
                "0\r\n\r\n"
            )
            st_4, err_4 = api_req(port, "POST", "/api/v1/proxy/forward", {"raw_request": bad_hdr})
            self.assertEqual(st_4, 400)
            self.assertEqual(err_4["error"], "invalid_header_name")

            # 4. Acepta peticiones válidas con un único mecanismo de enmarcado consistente
            clean_chunked = (
                "POST /api/v1/public/ping HTTP/1.1\r\n"
                "Host: edge.pukara.local\r\n"
                "Transfer-Encoding: chunked\r\n"
                "\r\n"
                "4\r\nping\r\n0\r\n\r\n"
            )
            st_ok, ok_res = api_req(port, "POST", "/api/v1/proxy/forward", {"raw_request": clean_chunked})
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_res["edge_framing"], "chunked")
            self.assertEqual(ok_res["backend_responses"][0]["response"]["body_length"], 4)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
