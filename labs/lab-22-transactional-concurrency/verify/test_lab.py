"""Verificación automatizada del Lab 22: TOCTOU concurrente vs transacción BEGIN IMMEDIATE."""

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


def api_req(port: int, method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


def fire_concurrent_redeems(port: int, token: str, workers: int = 6) -> list[tuple[int, dict]]:
    barrier = threading.Barrier(workers)
    results: list[tuple[int, dict]] = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        res = api_req(port, "POST", "/api/v1/coupons/redeem", {"code": "PROMO-QOLLQA-100"}, token=token)
        with lock:
            results.append(res)

    threads = [threading.Thread(target=worker) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


class TestLab22TransactionalConcurrency(unittest.TestCase):
    def test_vulnerable_allows_concurrent_double_redeem(self) -> None:
        vuln = load_mod("lab22_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.WalletHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            _, login = api_req(port, "POST", "/api/v1/auth/login", {"username": "qollqa_user", "password": "pq_demo_22_qollqa"})
            token = login["token"]

            results = fire_concurrent_redeems(port, token, workers=6)
            successes = [status for status, _ in results if status == 200]
            self.assertGreaterEqual(len(successes), 2)

            st_vip, vip_data = api_req(port, "GET", "/api/v1/rewards/vip", token=token)
            self.assertEqual(st_vip, 200)
            self.assertGreaterEqual(vip_data["balance"], 200)
            self.assertEqual(vip_data["flag"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()
            vuln.DB.close()

    def test_patched_allows_exactly_one_redemption_under_concurrency(self) -> None:
        patch = load_mod("lab22_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedWalletHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            _, login = api_req(port, "POST", "/api/v1/auth/login", {"username": "qollqa_user", "password": "pq_demo_22_qollqa"})
            token = login["token"]

            results = fire_concurrent_redeems(port, token, workers=6)
            statuses = [status for status, _ in results]
            self.assertEqual(statuses.count(200), 1)
            self.assertEqual(statuses.count(409), 5)

            st_w, wallet = api_req(port, "GET", "/api/v1/wallet", token=token)
            self.assertEqual(st_w, 200)
            self.assertEqual(wallet["balance"], 100)

            st_vip, vip_err = api_req(port, "GET", "/api/v1/rewards/vip", token=token)
            self.assertEqual(st_vip, 403)
            self.assertEqual(vip_err["error"], "insufficient_balance")
        finally:
            srv.shutdown()
            srv.server_close()
            patch.DB.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
