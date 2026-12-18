"""Verificación automatizada del Lab 54: cifrado AEAD por campo e índice ciego HMAC."""

import base64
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


class TestLab54FieldLevelEncryption(unittest.TestCase):
    def test_baseline_stores_and_dumps_plaintext_pii(self) -> None:
        vuln = load_mod("lab54_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.PatientVaultHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["storage_mode"], "plaintext-sqlite")

            st_d, dump = api_req(port, "GET", "/api/v1/records/dump")
            self.assertEqual(st_d, 200)
            self.assertGreaterEqual(dump["count"], 3)
            joined = json.dumps(dump)
            self.assertIn(vuln.FLAG, joined)
            self.assertIn("000112233", joined)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_aead_envelopes_blind_index_and_authz(self) -> None:
        patch = load_mod("lab54_patch", LAB_DIR / "patch" / "app.py")

        # Verificar derivación independiente de claves por campo y aleatoriedad de nonce
        self.assertNotEqual(
            patch.derive_field_key("national_id", "enc"),
            patch.derive_field_key("diagnosis", "enc"),
        )
        self.assertNotEqual(
            patch.derive_field_key("national_id", "enc"),
            patch.derive_field_key("national_id", "mac"),
        )

        env_a = json.loads(patch.seal_field("diagnosis", "Diagnostico de prueba", "PAT-TEST"))
        env_b = json.loads(patch.seal_field("diagnosis", "Diagnostico de prueba", "PAT-TEST"))
        self.assertNotEqual(env_a["nonce_b64"], env_b["nonce_b64"])
        self.assertNotEqual(env_a["ct_b64"], env_b["ct_b64"])
        self.assertEqual(
            patch.unseal_field("diagnosis", json.dumps(env_a), "PAT-TEST"),
            "Diagnostico de prueba",
        )

        # Alteración del ciphertext o intercambio entre registros/campos debe fallar la etiqueta HMAC
        tampered = dict(env_a)
        ct_raw = bytearray(base64.b64decode(tampered["ct_b64"]))
        ct_raw[0] ^= 0xFF
        tampered["ct_b64"] = base64.b64encode(bytes(ct_raw)).decode("ascii")
        with self.assertRaises(ValueError):
            patch.unseal_field("diagnosis", json.dumps(tampered), "PAT-TEST")
        with self.assertRaises(ValueError):
            patch.unseal_field("diagnosis", json.dumps(env_a), "PAT-OTHER")
        with self.assertRaises(ValueError):
            patch.unseal_field("national_id", json.dumps(env_a), "PAT-TEST")

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedPatientVaultHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            auth_headers = {"Authorization": f"Bearer {patch.AUTHORIZED_READ_TOKEN}"}

            # Sin autorización debe rechazar dump, search y POST
            st_unauth, err_unauth = api_req(port, "GET", "/api/v1/records/dump")
            self.assertEqual(st_unauth, 401)
            self.assertEqual(err_unauth["error"], "authorization_required")

            st_search_unauth, _ = api_req(port, "GET", "/api/v1/records/search?national_id=000112233")
            self.assertEqual(st_search_unauth, 401)

            # Creación nominal y búsqueda exacta vía índice ciego
            st_new, created = api_req(
                port,
                "POST",
                "/api/v1/records",
                {
                    "record_code": "PAT-205",
                    "patient_alias": "Paciente Prueba",
                    "national_id": "000778899",
                    "diagnosis": "Evaluación preventiva",
                },
                headers=auth_headers,
            )
            self.assertEqual(st_new, 201)
            self.assertTrue(created["sealed"])
            self.assertEqual(created["national_id_bidx"], patch.compute_blind_index("000778899"))

            st_found, found = api_req(
                port,
                "GET",
                "/api/v1/records/search?national_id=000778899",
                headers=auth_headers,
            )
            self.assertEqual(st_found, 200)
            self.assertEqual(found["count"], 1)
            self.assertEqual(found["matches"][0]["diagnosis"], "Evaluación preventiva")
            self.assertEqual(found["matches"][0]["national_id"], "000778899")

            # Búsqueda sobre registro reservado denegada
            st_res, err_res = api_req(
                port,
                "GET",
                "/api/v1/records/search?national_id=000999001",
                headers=auth_headers,
            )
            self.assertEqual(st_res, 403)
            self.assertEqual(err_res["error"], "restricted_tier_denied")

            # Dump autorizado y SQLite crudo no contienen ningún campo PII en texto plano
            st_dump, dump = api_req(port, "GET", "/api/v1/records/dump", headers=auth_headers)
            self.assertEqual(st_dump, 200)
            dump_text = json.dumps(dump, ensure_ascii=False)
            for sensitive in ("000112233", "000778899", "000999001", "Evaluación preventiva", "Diagnóstico reservado"):
                self.assertNotIn(sensitive, dump_text)

            with patch.DB_LOCK:
                raw_rows = patch.DB_CONN.execute(
                    "SELECT record_code, national_id_bidx, national_id_enc, diagnosis_enc FROM patients"
                ).fetchall()
            raw_db_text = json.dumps(raw_rows, ensure_ascii=False)
            for sensitive in ("000112233", "000778899", "000999001", "Evaluación preventiva", "Control metabólico"):
                self.assertNotIn(sensitive, raw_db_text)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
