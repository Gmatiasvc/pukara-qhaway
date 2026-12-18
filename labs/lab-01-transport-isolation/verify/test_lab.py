"""Verificación automatizada del Lab 01: modo vulnerable vs configuración parcheada."""

import http.client
import importlib.util
from pathlib import Path
import re
import socket
import threading
import unittest

LAB_DIR = Path(__file__).resolve().parent.parent


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestLab01TransportIsolation(unittest.TestCase):
    def test_vulnerable_api_leaks_headers(self) -> None:
        api_mod = load_module("lab01_api", LAB_DIR / "src" / "api" / "app.py")
        srv = api_mod.ThreadingHTTPServer(("127.0.0.1", 0), api_mod.IntiPayHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/api/v1/status")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 200)
            self.assertIn("Python/3.12", resp.getheader("X-Powered-By", ""))
            self.assertIn("9101", resp.getheader("X-Telemetry-Node", ""))
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_vulnerable_telemetry_socket_exposes_banner_and_flag(self) -> None:
        tel_mod = load_module(
            "lab01_tel_vuln",
            LAB_DIR / "src" / "telemetry" / "internal_metrics_socket.py",
        )
        srv = tel_mod.start_telemetry_daemon("127.0.0.1", 0)
        port = srv.getsockname()[1]

        def serve_once():
            c, _ = srv.accept()
            tel_mod.handle_client(c)

        t = threading.Thread(target=serve_once, daemon=True)
        t.start()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=3) as cli:
                banner = cli.recv(512).decode("utf-8")
                self.assertIn("Pukara-Telemetry/2.4.1", banner)
                cli.sendall(b"DUMP\n")
                out = cli.recv(512).decode("utf-8")
                self.assertIn("PQ{pq_demo_01_wildcard_socket_exposed}", out)
        finally:
            srv.close()

    def test_patched_nginx_hides_versions_and_headers(self) -> None:
        cfg = (LAB_DIR / "patch" / "nginx.conf").read_text(encoding="utf-8")
        self.assertIn("server_tokens off;", cfg)
        self.assertNotIn("server_tokens on;", cfg)
        self.assertIn("proxy_hide_header X-Powered-By;", cfg)
        self.assertIn("proxy_hide_header Server;", cfg)
        self.assertIn("proxy_hide_header X-Telemetry-Node;", cfg)

    def test_patched_telemetry_enforces_loopback_and_silent_banner(self) -> None:
        patch_mod = load_module(
            "lab01_tel_patch",
            LAB_DIR / "patch" / "internal_metrics_socket.py",
        )
        self.assertEqual(patch_mod.BIND_HOST, "127.0.0.1")
        with self.assertRaises(ValueError):
            patch_mod.start_telemetry_daemon("0.0.0.0", 0)

        srv = patch_mod.start_telemetry_daemon("127.0.0.1", 0)
        port = srv.getsockname()[1]
        t = threading.Thread(target=lambda: patch_mod.handle_client(srv.accept()[0]), daemon=True)
        t.start()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=3) as cli:
                banner = cli.recv(256).decode("utf-8")
                self.assertEqual(banner, "OK\r\n")
                self.assertNotRegex(banner, re.compile(r"Python|PostgreSQL|PQ\{"))
        finally:
            srv.close()

    def test_patched_compose_publishes_no_telemetry_port(self) -> None:
        patched_compose = (LAB_DIR / "docker-compose.patched.yml").read_text(encoding="utf-8")
        self.assertNotIn(":9100", patched_compose)


if __name__ == "__main__":
    unittest.main(verbosity=2)
