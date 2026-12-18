"""Verificación automatizada del Lab 66: inspección estática de binarios compilados."""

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


class TestLab66StaticBinaryInspection(unittest.TestCase):
    def test_baseline_catalog_and_nominal_release_inspect(self) -> None:
        vuln = load_mod("lab66_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.SymbolAuditHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["audit_mode"], "permissive-debug-approval")

            st_c, catalog = api_req(port, "GET", "/api/v1/binary/catalog")
            self.assertEqual(st_c, 200)
            ids = {item["artifact_id"] for item in catalog["artifacts"]}
            self.assertIn("chaski-worker-v2.1-release", ids)

            st_i, report = api_req(
                port,
                "POST",
                "/api/v1/binary/inspect",
                {"artifact_id": "chaski-worker-v2.1-release"},
            )
            self.assertEqual(st_i, 200)
            self.assertTrue(report["approved"])
            self.assertTrue(report["stripped"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_stripped_rodata_scan_and_kms_ref(self) -> None:
        patch = load_mod("lab66_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedSymbolAuditHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["audit_mode"], "stripped-rodata-kms-gate")

            # 1. Artefacto limpio del catálogo aprobado (200)
            st_ok, ok = api_req(
                port,
                "POST",
                "/api/v1/binary/inspect",
                {"artifact_id": "chaski-worker-v2.1-release"},
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(ok["approved"])
            self.assertEqual(ok["rodata_findings"], 0)

            # 2. Artefacto debug del catálogo rechazado con 422 y múltiples violaciones
            st_dbg, dbg = api_req(
                port,
                "POST",
                "/api/v1/binary/inspect",
                {"artifact_id": "kuntur-agent-v2.1-debug"},
            )
            self.assertEqual(st_dbg, 422)
            self.assertFalse(dbg["approved"])
            codes = {v["code"] for v in dbg["violations"]}
            self.assertEqual(
                codes,
                {
                    "unstripped_binary",
                    "non_zero_symtab",
                    "embedded_rodata_secret",
                    "missing_or_invalid_kms_ref",
                },
            )
            self.assertNotIn("pq_synthetic_unhardened_literal", json.dumps(dbg))

            # 3. Rechazar stripped=False aun con symtab_entries=0 -> 422
            st_unst, unst = api_req(
                port,
                "POST",
                "/api/v1/binary/inspect",
                {
                    "artifact_id": "inline-unstripped",
                    "stripped": False,
                    "symtab_entries": 0,
                    "symtab": [],
                    "rodata": ["service=ok"],
                    "kms_ref": "kms://vault.pukara.internal/keys/app-key",
                },
            )
            self.assertEqual(st_unst, 422)
            self.assertEqual([v["code"] for v in unst["violations"]], ["unstripped_binary"])

            # 4. Rechazar symtab_entries > 0 aun con stripped=True -> 422
            st_sym, sym = api_req(
                port,
                "POST",
                "/api/v1/binary/inspect",
                {
                    "artifact_id": "inline-symtab",
                    "stripped": True,
                    "symtab_entries": 12,
                    "symtab": [],
                    "rodata": ["service=ok"],
                    "kms_ref": "kms://vault.pukara.internal/keys/app-key",
                },
            )
            self.assertEqual(st_sym, 422)
            self.assertEqual([v["code"] for v in sym["violations"]], ["non_zero_symtab"])

            # 5. Rechazar cadena sensible en .rodata sin eco del literal secreto -> 422
            st_sec, sec = api_req(
                port,
                "POST",
                "/api/v1/binary/inspect",
                {
                    "artifact_id": "inline-rodata-secret",
                    "stripped": True,
                    "symtab_entries": 0,
                    "symtab": [],
                    "rodata": ["app/1.0", "API_KEY=pq_test_embedded_value"],
                    "kms_ref": "vault://kms.pukara.internal/transit/keys/app-key",
                },
            )
            self.assertEqual(st_sec, 422)
            self.assertEqual([v["code"] for v in sec["violations"]], ["embedded_rodata_secret"])
            self.assertNotIn("pq_test_embedded_value", json.dumps(sec))

            # 6. Rechazar referencia KMS local/inválida -> 422
            st_kms, kms = api_req(
                port,
                "POST",
                "/api/v1/binary/inspect",
                {
                    "artifact_id": "inline-bad-kms",
                    "stripped": True,
                    "symtab_entries": 0,
                    "symtab": [],
                    "rodata": ["app/1.0", "health:ok"],
                    "kms_ref": "local://hardcoded",
                },
            )
            self.assertEqual(st_kms, 422)
            self.assertEqual([v["code"] for v in kms["violations"]], ["missing_or_invalid_kms_ref"])

            # 7. Artefacto inline completamente endurecido aprobado -> 200
            st_clean, clean = api_req(
                port,
                "POST",
                "/api/v1/binary/inspect",
                {
                    "artifact_id": "inline-hardened",
                    "stripped": True,
                    "symtab_entries": 0,
                    "symtab": [],
                    "rodata": ["app/1.0", "health:ok"],
                    "kms_ref": "vault://kms.pukara.internal/transit/keys/app-key",
                },
            )
            self.assertEqual(st_clean, 200)
            self.assertTrue(clean["approved"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
