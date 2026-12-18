"""Verificación automatizada del Lab 36: validación estricta de archivos cargados."""

import base64
import http.client
import importlib.util
import json
from pathlib import Path
import re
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


class TestLab36UploadValidation(unittest.TestCase):
    def test_baseline_trusts_client_filename_and_content_type_without_magic_check(self) -> None:
        vuln = load_mod("lab36_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.WasiUploadsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["validation_mode"], "client-headers-only")

            st_ok, ok_res = api_req(
                port,
                "POST",
                "/api/v1/uploads",
                {
                    "filename": "comprobante.pdf",
                    "content_type": "application/pdf",
                    "data_b64": base64.b64encode(b"%PDF-1.4\n%nominal\n").decode("ascii"),
                },
            )
            self.assertEqual(st_ok, 201)
            self.assertEqual(ok_res["file"]["storage_name"], "comprobante.pdf")

            # Baseline acepta contenido arbitrario declarando content_type PDF sin revisar firma mágica
            st_spoof, spoof_res = api_req(
                port,
                "POST",
                "/api/v1/uploads",
                {
                    "filename": "nota_texto.pdf",
                    "content_type": "application/pdf",
                    "data_b64": base64.b64encode(b"texto plano sin firma pdf").decode("ascii"),
                },
            )
            self.assertEqual(st_spoof, 201)
            self.assertEqual(spoof_res["file"]["filename"], "nota_texto.pdf")

            st_inv, inv = api_req(port, "GET", "/api/v1/uploads/inventory")
            self.assertEqual(st_inv, 200)
            self.assertEqual(inv["count"], 2)
            self.assertFalse(inv["config_override_active"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_strict_base64_size_magic_bytes_and_uuid_names(self) -> None:
        patch = load_mod("lab36_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedWasiUploadsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["validation_mode"], "strict-magic-bytes")

            # 1. PDF válido: ignora filename y content_type del cliente y asigna <uuid4>.pdf
            pdf_payload = b"%PDF-1.7\n%contenido valido\n"
            st_pdf, pdf_res = api_req(
                port,
                "POST",
                "/api/v1/uploads",
                {
                    "filename": "manifest.json",
                    "content_type": "application/json",
                    "data_b64": base64.b64encode(pdf_payload).decode("ascii"),
                },
            )
            self.assertEqual(st_pdf, 201)
            self.assertRegex(pdf_res["file"]["stored_name"], r"^[0-9a-f]{32}\.pdf$")
            self.assertEqual(pdf_res["file"]["content_type"], "application/pdf")
            self.assertNotEqual(pdf_res["file"]["stored_name"], "manifest.json")

            # 2. PNG válido justo en el límite exacto de 65536 bytes -> <uuid4>.png
            png_header = b"\x89PNG\r\n\x1a\n"
            png_boundary = png_header + (b"\x00" * (65536 - len(png_header)))
            st_png, png_res = api_req(
                port,
                "POST",
                "/api/v1/uploads",
                {
                    "filename": "avatar_cliente.bin",
                    "content_type": "application/octet-stream",
                    "data_b64": base64.b64encode(png_boundary).decode("ascii"),
                },
            )
            self.assertEqual(st_png, 201)
            self.assertRegex(png_res["file"]["stored_name"], r"^[0-9a-f]{32}\.png$")
            self.assertEqual(png_res["file"]["content_type"], "image/png")
            self.assertEqual(png_res["file"]["size_bytes"], 65536)

            # 3. Rechaza Base64 no estricto o corrupto
            for bad_b64 in ("JVBE RjEt", "JVBERi0", "no_es_base64!@#", "ábcd"):
                st_b64, err_b64 = api_req(
                    port,
                    "POST",
                    "/api/v1/uploads",
                    {"filename": "doc.pdf", "content_type": "application/pdf", "data_b64": bad_b64},
                )
                self.assertEqual(st_b64, 400)
                self.assertEqual(err_b64["error"], "invalid_base64")

            # 4. Rechaza archivos mayores a 65536 bytes aunque tengan cabecera PDF válida
            oversized = b"%PDF-" + (b"A" * (65537 - 5))
            st_big, err_big = api_req(
                port,
                "POST",
                "/api/v1/uploads",
                {
                    "filename": "grande.pdf",
                    "content_type": "application/pdf",
                    "data_b64": base64.b64encode(oversized).decode("ascii"),
                },
            )
            self.assertEqual(st_big, 413)
            self.assertEqual(err_big["error"], "payload_too_large")

            # 5. Rechaza bytes sin cabecera mágica permitida aunque finjan ser PDF/PNG
            for fake_bytes in (b'{"override": true}', b"GIF89a\x01\x00", b"<html>hello</html>"):
                st_magic, err_magic = api_req(
                    port,
                    "POST",
                    "/api/v1/uploads",
                    {
                        "filename": "falso.pdf",
                        "content_type": "application/pdf",
                        "data_b64": base64.b64encode(fake_bytes).decode("ascii"),
                    },
                )
                self.assertEqual(st_magic, 415)
                self.assertEqual(err_magic["error"], "unsupported_magic_signature")

            # 6. Inventario no expone estado interno ni nombres de cliente
            st_inv, inv = api_req(port, "GET", "/api/v1/uploads/inventory")
            self.assertEqual(st_inv, 200)
            self.assertEqual(inv["count"], 2)
            self.assertNotIn("internal_state", inv)
            for item in inv["files"]:
                self.assertTrue(re.fullmatch(r"[0-9a-f]{32}\.(pdf|png)", item["stored_name"]))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
