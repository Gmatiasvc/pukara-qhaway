"""Verificación automatizada del Lab 59: validación de límites en parser de tramas."""

import hashlib
import http.client
import importlib.util
import json
from pathlib import Path
import struct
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


def build_frame(magic: bytes, declared_len: int, payload: bytes) -> str:
    return (magic + struct.pack(">H", declared_len) + payload).hex()


class TestLab59CoverageGuidedFuzzing(unittest.TestCase):
    def test_baseline_parses_nominal_frame(self) -> None:
        vuln = load_mod("lab59_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.FrameParserHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["parser_mode"], "unbounded-naive-unpack")

            nominal_payload = b"telemetry-ok"
            st_p, parsed = api_req(
                port,
                "POST",
                "/api/v1/frames/parse",
                {"frame_hex": build_frame(b"PQF1", len(nominal_payload), nominal_payload)},
            )
            self.assertEqual(st_p, 200)
            self.assertTrue(parsed["ok"])
            self.assertEqual(parsed["declared_len"], len(nominal_payload))
            self.assertEqual(
                parsed["payload_sha256"],
                hashlib.sha256(nominal_payload).hexdigest(),
            )
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_header_magic_max_payload_and_exact_length(self) -> None:
        patch = load_mod("lab59_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.MAGIC, b"PQF1")
        self.assertEqual(patch.MAX_PAYLOAD, 256)

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedFrameParserHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["parser_mode"], "bounded-exact-frame")

            # 1. Tramas nominales válidas (vacía, intermedia y límite exacto de 256 bytes)
            for payload in (b"", b"pacha-sensor-01", b"X" * 256):
                st_ok, res_ok = api_req(
                    port,
                    "POST",
                    "/api/v1/frames/parse",
                    {"frame_hex": build_frame(b"PQF1", len(payload), payload)},
                )
                self.assertEqual(st_ok, 200)
                self.assertTrue(res_ok["ok"])
                self.assertEqual(res_ok["declared_len"], len(payload))
                self.assertEqual(res_ok["actual_len"], len(payload))
                self.assertEqual(res_ok["payload_sha256"], hashlib.sha256(payload).hexdigest())

            # 2. Mutaciones fronterizas rechazadas con 400 limpio y sin volcados internos
            boundary_cases = [
                ("b0", (b"PQF1\x00").hex(), "frame_too_short"),
                ("b1", (b"PQF").hex(), "frame_too_short"),
                ("b2", build_frame(b"BAD!", 3, b"abc"), "invalid_magic"),
                ("b3", build_frame(b"PQF1", 257, b"A" * 257), "payload_exceeds_max_size"),
                ("b4", build_frame(b"PQF1", 65535, b"A"), "payload_exceeds_max_size"),
                ("b5", build_frame(b"PQF1", 10, b"short"), "payload_length_mismatch"),
                ("b6", build_frame(b"PQF1", 2, b"ab_trailing"), "payload_length_mismatch"),
                ("b7", "not-hex-zz", "invalid_hex"),
                ("b8", "5051463", "invalid_hex"),
                ("b9", "", "invalid_hex"),
            ]
            for label, frame_hex, expected_err in boundary_cases:
                st_err, err_data = api_req(
                    port,
                    "POST",
                    "/api/v1/frames/parse",
                    {"frame_hex": frame_hex},
                )
                self.assertEqual(st_err, 400, msg=f"Caso {label}: {err_data}")
                self.assertEqual(err_data["error"], expected_err, msg=f"Caso {label}")
                serialized = json.dumps(err_data)
                self.assertNotIn("PQ{", serialized)
                self.assertNotIn("diagnostic_dump", serialized)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
