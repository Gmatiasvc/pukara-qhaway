"""Verificación automatizada del Lab 50: resguardo criptográfico respaldado por hardware."""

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


class TestLab50HardwareKeystoreStorage(unittest.TestCase):
    def test_baseline_persists_plaintext_session_and_allows_backup(self) -> None:
        vuln = load_mod("lab50_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.ApaychayVaultHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertTrue(health["allow_backup"])
            self.assertFalse(health["hardware_backed"])

            st_p, stored = api_req(
                port,
                "POST",
                "/api/v1/mobile/session",
                {"user_id": "analista.qa", "session_secret": "demo_session_value_01"},
            )
            self.assertEqual(st_p, 200)
            self.assertTrue(stored["allow_backup"])

            st_b, backup = api_req(port, "GET", "/api/v1/mobile/backup")
            self.assertEqual(st_b, 200)
            self.assertTrue(backup["allow_backup"])
            secrets = [item.get("session_secret") for item in backup["preferences"]]
            self.assertIn("demo_session_value_01", secrets)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_hardware_wrapping_and_denies_backup(self) -> None:
        patch = load_mod("lab50_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedApaychayVaultHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertFalse(health["allow_backup"])
            self.assertTrue(health["hardware_backed"])
            self.assertFalse(health["exportable"])

            st_b, backup_err = api_req(port, "GET", "/api/v1/mobile/backup")
            self.assertEqual(st_b, 403)
            self.assertEqual(backup_err["error"], "backup_excluded_hardware_keystore")
            self.assertFalse(backup_err["allow_backup"])

            st_bad, err_policy = api_req(
                port,
                "POST",
                "/api/v1/mobile/session",
                {
                    "user_id": "analista.qa",
                    "session_secret": "secret_value_123456",
                    "allow_backup": True,
                },
            )
            self.assertEqual(st_bad, 400)
            self.assertEqual(err_policy["error"], "insecure_storage_policy_forbidden")

            plaintext_secret = "tok_apaychay_enclave_test_987654"
            st_ok, res = api_req(
                port,
                "POST",
                "/api/v1/mobile/session",
                {
                    "user_id": "analista.qa",
                    "key_alias": "auth_refresh",
                    "session_secret": plaintext_secret,
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res["hardware_backed"])
            self.assertFalse(res["exportable"])
            self.assertFalse(res["allow_backup"])
            self.assertNotIn("session_secret", res)
            self.assertNotIn(plaintext_secret, json.dumps(res))

            # Verifica que el almacén en memoria jamás guarda texto plano
            store = patch._get_store(srv)
            serialized_store = json.dumps(store.records)
            self.assertNotIn(plaintext_secret, serialized_store)

            # Verifica integridad HMAC/AAD del wrapped_key_blob en el enclave
            blob = res["wrapped_key_blob"]
            unwrapped = patch.unwrap_key_blob(blob, "auth_refresh", "analista.qa")
            self.assertEqual(unwrapped, plaintext_secret.encode("utf-8"))
            self.assertIsNone(patch.unwrap_key_blob(blob, "other_alias", "analista.qa"))
            self.assertIsNone(patch.unwrap_key_blob(blob, "auth_refresh", "other.user"))

            tampered = blob[:-4] + ("AAAA" if not blob.endswith("AAAA") else "BBBB")
            self.assertIsNone(patch.unwrap_key_blob(tampered, "auth_refresh", "analista.qa"))

            st_list, meta = api_req(port, "GET", "/api/v1/mobile/session")
            self.assertEqual(st_list, 200)
            self.assertNotIn(plaintext_secret, json.dumps(meta))
            for item in meta["sessions"]:
                self.assertNotIn("session_secret", item)
                self.assertTrue(item["hardware_backed"])
                self.assertFalse(item["exportable"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
