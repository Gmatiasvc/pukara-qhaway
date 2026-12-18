"""Verificación automatizada del Lab 13: colapso XOR por nonce reutilizado vs nonces CSPRNG únicos."""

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


class TestLab13NonceUniqueness(unittest.TestCase):
    def test_vulnerable_reuses_nonce_allowing_xor_plaintext_recovery(self) -> None:
        vuln = load_mod("lab13_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.CryptoVaultHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("GET", "/api/v1/crypto/telemetry")
            tel = json.loads(conn.getresponse().read().decode())

            known_pt = b"A" * 64
            conn.request("POST", "/api/v1/crypto/encrypt", body=json.dumps({"plaintext": known_pt.decode()}), headers={"Content-Type": "application/json"})
            smp = json.loads(conn.getresponse().read().decode())
            self.assertEqual(tel["nonce_hex"], smp["nonce_hex"])

            c_tel = bytes.fromhex(tel["ciphertext_hex"])
            c_smp = bytes.fromhex(smp["ciphertext_hex"])
            recovered = bytes(a ^ b ^ c for a, b, c in zip(c_tel, c_smp, known_pt)).decode("utf-8")
            self.assertEqual(recovered, vuln.FLAG)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_generates_unique_96bit_csprng_nonces_with_tag(self) -> None:
        patch = load_mod("lab13_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedCryptoVaultHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("GET", "/api/v1/crypto/telemetry")
            tel = json.loads(conn.getresponse().read().decode())
            nonces = {tel["nonce_hex"]}
            for _ in range(5):
                conn.request("POST", "/api/v1/crypto/encrypt", body=json.dumps({"plaintext": "sample"}), headers={"Content-Type": "application/json"})
                res = json.loads(conn.getresponse().read().decode())
                self.assertIn("tag_hex", res)
                self.assertEqual(len(bytes.fromhex(res["nonce_hex"])), 12)
                nonces.add(res["nonce_hex"])
            self.assertEqual(len(nonces), 6)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
