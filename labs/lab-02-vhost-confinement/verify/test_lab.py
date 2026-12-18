"""Verificación automatizada del Lab 02: artefactos, vhosts y desacople Flask."""

import importlib.util
from pathlib import Path
import unittest

LAB_DIR = Path(__file__).resolve().parent.parent


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestLab02VHostConfinement(unittest.TestCase):
    def test_vulnerable_webroot_contains_residual_artifacts(self) -> None:
        env_bak = (LAB_DIR / "src" / "webroot" / ".env.bak").read_text(encoding="utf-8")
        self.assertIn("ADMIN_DIAGNOSTICS_TOKEN=pq_demo_diag_token_9f3a", env_bak)
        self.assertTrue((LAB_DIR / "src" / "webroot" / "git_leak" / "HEAD").exists())

    def test_patched_nginx_enforces_default_server_and_blocks_dotfiles(self) -> None:
        cfg = (LAB_DIR / "patch" / "pukara.conf").read_text(encoding="utf-8")
        self.assertIn("default_server", cfg)
        self.assertIn("return 444;", cfg)
        self.assertIn(r"location ~ /\.", cfg)
        self.assertIn(r"\.(bak|env|old|swp|sql)$", cfg)
        self.assertIn("root /var/www/pukara/dist;", cfg)
        self.assertNotIn("staging.pukara.local", cfg)

    def test_patched_compose_mounts_dist_only(self) -> None:
        patched_compose = (LAB_DIR / "docker-compose.patched.yml").read_text(encoding="utf-8")
        self.assertIn("./src/webroot/dist:/var/www/pukara/dist:ro", patched_compose)
        self.assertIn("APP_ROLE=public", patched_compose)

    def test_flask_vulnerable_vs_patched_routes(self) -> None:
        try:
            import flask  # noqa: F401
        except ImportError:
            self.skipTest("Flask no instalado en el intérprete actual (usar: uv run --with flask ...)")

        vuln_mod = load_module("lab02_app_vuln", LAB_DIR / "src" / "app" / "app.py")
        vuln_client = vuln_mod.app.test_client()
        self.assertEqual(vuln_client.get("/admin/diagnostics").status_code, 401)
        ok_resp = vuln_client.get(
            "/admin/diagnostics",
            headers={"X-Diagnostics-Token": "pq_demo_diag_token_9f3a"},
        )
        self.assertEqual(ok_resp.status_code, 200)
        self.assertIn("PQ{pq_demo_02_leaked_env_and_admin_plane}", ok_resp.get_json()["flag"])

        patch_mod = load_module("lab02_app_patch", LAB_DIR / "patch" / "app.py")
        public_app = patch_mod.create_app(role="public")
        public_rules = [r.rule for r in public_app.url_map.iter_rules()]
        self.assertFalse(any(r.startswith("/admin") for r in public_rules))
        self.assertEqual(public_app.test_client().get("/admin/diagnostics").status_code, 404)


if __name__ == "__main__":
    unittest.main(verbosity=2)
