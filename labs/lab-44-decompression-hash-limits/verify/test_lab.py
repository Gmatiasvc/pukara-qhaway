"""Verificación automatizada del Lab 44: límites de descompresión zlib y complejidad JSON."""

import base64
import hashlib
import http.client
import importlib.util
import json
from pathlib import Path
import threading
import unittest
import zlib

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


def make_varied_payload(target_len: int) -> bytes:
    """Genera bytes pseudoaleatorios deterministas con baja compresibilidad (~1x-2x)."""
    chunks = bytearray()
    counter = 0
    while len(chunks) < target_len:
        chunks.extend(hashlib.sha256(f"suyay-{counter}".encode("ascii")).digest())
        counter += 1
    return bytes(chunks[:target_len])


class TestLab44DecompressionHashLimits(unittest.TestCase):
    def test_baseline_ingests_nominal_bundle_and_reports_healthy_diag(self) -> None:
        vuln = load_mod("lab44_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.SuyayArchiveHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["ingest_policy"], "unbounded-zlib-and-json")

            raw_data = b"registro-suyay-001\nregistro-suyay-002\n"
            zlib_b64 = base64.b64encode(zlib.compress(raw_data)).decode("ascii")
            meta_str = json.dumps({"env": "qa", "tags": {"owner": "suyay"}})

            st_in, res_in = api_req(
                port,
                "POST",
                "/api/v1/ingest/bundle",
                {"zlib_b64": zlib_b64, "metadata_json": meta_str},
            )
            self.assertEqual(st_in, 200)
            self.assertFalse(res_in["overload_triggered"])
            self.assertEqual(res_in["decompressed_bytes"], len(raw_data))

            st_diag, diag = api_req(port, "GET", "/api/v1/ingest/diag")
            self.assertEqual(st_diag, 200)
            self.assertFalse(diag["overload_detected"])
            self.assertNotIn("flag", diag)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_decompression_bytes_ratio_json_size_depth_and_keys(self) -> None:
        patch = load_mod("lab44_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))
        self.assertEqual(patch.MAX_EXPANSION_RATIO, 20.0)
        self.assertEqual(patch.MAX_JSON_DEPTH, 5)
        self.assertEqual(patch.MAX_JSON_KEYS, 100)

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedSuyayArchiveHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]

            # 1. Caso nominal dentro de todos los límites (depth=5, keys=100) -> 200
            nominal_bytes = make_varied_payload(512)
            nominal_b64 = base64.b64encode(zlib.compress(nominal_bytes)).decode("ascii")
            boundary_meta = {"l1": {"l2": {"l3": {"l4": {"l5": "ok"}}}}}
            for idx in range(95):
                boundary_meta[f"k{idx}"] = idx
            st_ok, ok_res = api_req(
                port,
                "POST",
                "/api/v1/ingest/bundle",
                {"zlib_b64": nominal_b64, "metadata_json": json.dumps(boundary_meta)},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_res["policy"], "bounded-zlib-and-json-limits")
            self.assertEqual(ok_res["json_depth"], 5)
            self.assertEqual(ok_res["json_keys"], 100)

            # 2. Excede MAX_DECOMPRESSED_BYTES (16384) manteniendo razón <= 20x -> 413
            oversized_raw = b"".join(
                f"line-{i:04d}-suyay-archive-entry\n".encode("ascii") for i in range(600)
            )
            self.assertGreater(len(oversized_raw), patch.MAX_DECOMPRESSED_BYTES)
            oversized_comp = zlib.compress(oversized_raw)
            self.assertLessEqual(len(oversized_comp), patch.MAX_COMPRESSED_BYTES)
            self.assertLessEqual(len(oversized_raw) / len(oversized_comp), patch.MAX_EXPANSION_RATIO)

            st_dec, err_dec = api_req(
                port,
                "POST",
                "/api/v1/ingest/bundle",
                {
                    "zlib_b64": base64.b64encode(oversized_comp).decode("ascii"),
                    "metadata_json": '{"env": "qa"}',
                },
            )
            self.assertEqual(st_dec, 413)
            self.assertEqual(err_dec["error"], "decompressed_size_exceeded")

            # 3. Excede razón de expansión (> 20x) con tamaño descomprimido pequeño -> 413
            high_ratio_raw = b"S" * 2048
            high_ratio_comp = zlib.compress(high_ratio_raw, level=9)
            self.assertGreater(len(high_ratio_raw) / len(high_ratio_comp), patch.MAX_EXPANSION_RATIO)
            st_rat, err_rat = api_req(
                port,
                "POST",
                "/api/v1/ingest/bundle",
                {
                    "zlib_b64": base64.b64encode(high_ratio_comp).decode("ascii"),
                    "metadata_json": '{"env": "qa"}',
                },
            )
            self.assertEqual(st_rat, 413)
            self.assertEqual(err_rat["error"], "expansion_ratio_exceeded")

            # 4. Excede tamaño máximo de metadata_json -> 413
            huge_meta = json.dumps({"blob": "x" * (patch.MAX_METADATA_JSON_BYTES + 100)})
            st_mjs, err_mjs = api_req(
                port,
                "POST",
                "/api/v1/ingest/bundle",
                {"zlib_b64": nominal_b64, "metadata_json": huge_meta},
            )
            self.assertEqual(st_mjs, 413)
            self.assertEqual(err_mjs["error"], "metadata_json_too_large")

            # 5. Excede profundidad JSON > 5 (tanto dicts como listas anidadas) -> 400
            for deep_obj in (
                {"a": {"b": {"c": {"d": {"e": {"f": 1}}}}}},
                {"a": [{"b": [{"c": [1]}]}]},
            ):
                st_dep, err_dep = api_req(
                    port,
                    "POST",
                    "/api/v1/ingest/bundle",
                    {"zlib_b64": nominal_b64, "metadata_json": json.dumps(deep_obj)},
                )
                self.assertEqual(st_dep, 400)
                self.assertEqual(err_dep["error"], "json_max_depth_exceeded")

            # 6. Excede número máximo de claves > 100 -> 400
            many_keys_obj = {f"k{i}": i for i in range(101)}
            st_keys, err_keys = api_req(
                port,
                "POST",
                "/api/v1/ingest/bundle",
                {"zlib_b64": nominal_b64, "metadata_json": json.dumps(many_keys_obj)},
            )
            self.assertEqual(st_keys, 400)
            self.assertEqual(err_keys["error"], "json_max_keys_exceeded")

            # 7. Rechaza Base64 inválido, stream zlib truncado o datos residuales -> 400
            valid_stream = zlib.compress(b"hello")
            for bad_b64, expected_err in (
                ("no es base64!", "invalid_base64"),
                (base64.b64encode(valid_stream[:-2]).decode("ascii"), "incomplete_zlib_stream"),
                (base64.b64encode(valid_stream + b"EXTRA").decode("ascii"), "trailing_zlib_data"),
            ):
                st_bad, err_bad = api_req(
                    port,
                    "POST",
                    "/api/v1/ingest/bundle",
                    {"zlib_b64": bad_b64, "metadata_json": '{"env": "qa"}'},
                )
                self.assertEqual(st_bad, 400)
                self.assertEqual(err_bad["error"], expected_err)

            # 8. Diagnóstico no expone flags
            st_diag, diag = api_req(port, "GET", "/api/v1/ingest/diag")
            self.assertEqual(st_diag, 200)
            self.assertEqual(diag["status"], "ok")
            self.assertNotIn("flag", diag)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
