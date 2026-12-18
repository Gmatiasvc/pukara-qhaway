"""Verificación automatizada del Lab 86: bitácora append-only con hashes encadenados."""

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
    raw = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw, headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab86IncidentTimelineReconstruction(unittest.TestCase):
    def test_baseline_allows_retroactive_mutation(self) -> None:
        vuln = load_mod("lab86_vuln", LAB_DIR / "src" / "app.py")

        class Handler(vuln.AuditChainHandler):
            timeline = vuln.MutableTimeline()

        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st, res = api_req(port, "POST", "/api/v1/timeline/modify", {"id": 1, "ts": 1700000999, "event": "rewritten"})
            self.assertEqual(st, 200)
            self.assertEqual(res["modified"]["event"], "rewritten")
            self.assertEqual(res["flag"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_hash_chain_monotonicity_and_immutability(self) -> None:
        patch = load_mod("lab86_patch", LAB_DIR / "patch" / "app.py")

        class Handler(patch.PatchedAuditChainHandler):
            timeline = patch.ImmutableAuditChain()

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_mod, err_mod = api_req(port, "POST", "/api/v1/timeline/modify", {"id": 1, "ts": 1700000001, "event": "altered"})
            self.assertEqual(st_mod, 403)
            self.assertEqual(err_mod["error"], "append_only_log_immutable")

            st_back, err_back = api_req(port, "POST", "/api/v1/timeline/append", {"ts": 1700000050, "macb": "M...", "event": "stale"})
            self.assertEqual(st_back, 409)
            self.assertEqual(err_back["error"], "non_monotonic_timestamp")

            st_ok, ok_res = api_req(port, "POST", "/api/v1/timeline/append", {"ts": 1700000300, "macb": "M.CB", "event": "policy_verified"})
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_res["entry"]["id"], 3)

            st_v, v_res = api_req(port, "GET", "/api/v1/timeline/verify")
            self.assertEqual(st_v, 200)
            self.assertTrue(v_res["integrity_ok"])

            # Verifica detección de manipulación en la cadena interna
            Handler.timeline.entries[1]["event"] = "tampered"
            st_bad, bad_res = api_req(port, "GET", "/api/v1/timeline/verify")
            self.assertEqual(st_bad, 409)
            self.assertFalse(bad_res["integrity_ok"])
            self.assertEqual(bad_res["reason"], "hash_mismatch")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
