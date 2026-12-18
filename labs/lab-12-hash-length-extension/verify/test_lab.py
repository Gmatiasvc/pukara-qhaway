"""Verificación automatizada del Lab 12: extensión Merkle-Damgård vs HMAC-SHA256."""

import http.client
import importlib.util
import json
from pathlib import Path
import struct
import threading
import unittest

LAB_DIR = Path(__file__).resolve().parent.parent

K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _sha256_pad(total_len: int) -> bytes:
    rem = (total_len + 1) % 64
    zero_pad = (56 - rem) % 64
    return b"\x80" + (b"\x00" * zero_pad) + struct.pack(">Q", total_len * 8)


def extend_sha256(orig_sig_hex: str, orig_msg_len_with_key: int, suffix: bytes) -> tuple[bytes, str]:
    glue = _sha256_pad(orig_msg_len_with_key)
    new_total_len = orig_msg_len_with_key + len(glue) + len(suffix)
    padded_suffix = suffix + _sha256_pad(new_total_len)
    h = list(struct.unpack(">8I", bytes.fromhex(orig_sig_hex)))
    for i in range(0, len(padded_suffix), 64):
        w = list(struct.unpack(">16I", padded_suffix[i : i + 64])) + [0] * 48
        for j in range(16, 64):
            s0 = _rotr(w[j - 15], 7) ^ _rotr(w[j - 15], 18) ^ (w[j - 15] >> 3)
            s1 = _rotr(w[j - 2], 17) ^ _rotr(w[j - 2], 19) ^ (w[j - 2] >> 10)
            w[j] = (w[j - 16] + s0 + w[j - 7] + s1) & 0xFFFFFFFF
        a, b, c, d, e, f, g, hh = h
        for j in range(64):
            s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
            ch = (e & f) ^ ((~e) & g)
            t1 = (hh + s1 + ch + K[j] + w[j]) & 0xFFFFFFFF
            s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (s0 + maj) & 0xFFFFFFFF
            hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xFFFFFFFF, c, b, a, (t1 + t2) & 0xFFFFFFFF
        h = [(x + y) & 0xFFFFFFFF for x, y in zip(h, (a, b, c, d, e, f, g, hh))]
    return glue + suffix, struct.pack(">8I", *h).hex()


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestLab12HashLengthExtension(unittest.TestCase):
    def test_vulnerable_prefix_mac_allows_length_extension(self) -> None:
        vuln = load_mod("lab12_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.SignerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
            conn.request("GET", "/api/v1/sign/sample")
            sample = json.loads(conn.getresponse().read().decode())
            orig_data = bytes.fromhex(sample["data_hex"])
            ext_part, new_sig = extend_sha256(
                sample["sig"],
                sample["key_len"] + len(orig_data),
                b"&role=admin&file=flag.txt",
            )
            forged_hex = (orig_data + ext_part).hex()
            conn.request("GET", f"/api/v1/files/download?data_hex={forged_hex}&sig={new_sig}")
            r = conn.getresponse()
            body = json.loads(r.read().decode())
            self.assertEqual(r.status, 200)
            self.assertEqual(body["content"], vuln.FLAG)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_hmac_rejects_length_extension(self) -> None:
        patch = load_mod("lab12_patch", LAB_DIR / "patch" / "app.py")
        orig_sig = patch.sign_hmac(patch.SAMPLE_DATA)
        ext_part, new_sig = extend_sha256(orig_sig, 16 + len(patch.SAMPLE_DATA), b"&role=admin&file=flag.txt")
        self.assertFalse(patch.verify_hmac(patch.SAMPLE_DATA + ext_part, new_sig))


if __name__ == "__main__":
    unittest.main(verbosity=2)
