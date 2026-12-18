"""Verificación automatizada del Lab 84: lockfile exacto, SHA-256 y procedencia SBOM SLSA-HMAC."""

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


class TestLab84SupplyChainIntegrity(unittest.TestCase):
    def test_baseline_installs_nominal_locked_artifact_without_verification(self) -> None:
        vuln = load_mod("lab84_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.SuyayArtifactRegistryHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["registry_mode"], "floating-unverified-install")

            locked = vuln.LOCKFILE_DIGESTS["phuyu-telemetry-sdk"]
            st_ok, res_ok = api_req(
                port,
                "POST",
                "/api/v1/registry/install",
                {
                    "package": "phuyu-telemetry-sdk",
                    "version": locked["version"],
                    "sha256_digest": locked["sha256_digest"],
                    "provenance_sig": "demo-sig",
                    "sbom_verified": True,
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["installed"])
            self.assertFalse(res_ok["digest_checked"])
            self.assertNotIn("supply_chain_diagnostic", res_ok)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_lockfile_pinning_sha256_sbom_and_slsa_hmac(self) -> None:
        patch = load_mod("lab84_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedSuyayArtifactRegistryHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["registry_mode"], "locked-digest-slsa-hmac")

            st_lf, lf_data = api_req(port, "GET", "/api/v1/registry/lockfile")
            self.assertEqual(st_lf, 200)
            self.assertIn("phuyu-telemetry-sdk", lf_data["lockfile"])

            pkg = "phuyu-telemetry-sdk"
            entry = patch.LOCKFILE_DIGESTS[pkg]
            valid_sig = patch.sign_slsa_provenance(
                package=pkg,
                version=entry["version"],
                sha256_digest=entry["sha256_digest"],
                sbom_verified=True,
            )
            valid_payload = {
                "package": pkg,
                "version": entry["version"],
                "sha256_digest": entry["sha256_digest"],
                "provenance_sig": valid_sig,
                "sbom_verified": True,
            }

            # 1. Artefacto nominal fijado y verificado -> 200
            st_ok, res_ok = api_req(port, "POST", "/api/v1/registry/install", valid_payload)
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["installed"])
            self.assertTrue(res_ok["sbom_verified"])
            self.assertTrue(res_ok["slsa_provenance_verified"])
            self.assertEqual(res_ok["version"], entry["version"])

            # 2. Discrepancias de lockfile, versión flotante, SHA-256, SBOM y firma SLSA -> 422
            bad_digest = ("0" if entry["sha256_digest"][0] != "0" else "1") + entry["sha256_digest"][1:]
            other_pkg_sig = patch.sign_slsa_provenance(
                package="kuntur-crypto-utils",
                version=patch.LOCKFILE_DIGESTS["kuntur-crypto-utils"]["version"],
                sha256_digest=patch.LOCKFILE_DIGESTS["kuntur-crypto-utils"]["sha256_digest"],
                sbom_verified=True,
            )
            discrepancies = [
                ({**valid_payload, "package": "unlisted-pkg"}, "package_not_in_lockfile"),
                ({**valid_payload, "version": "^1.4.2"}, "floating_version_forbidden"),
                ({**valid_payload, "version": "~1.4.2"}, "floating_version_forbidden"),
                ({**valid_payload, "version": "latest"}, "floating_version_forbidden"),
                ({**valid_payload, "version": "*"}, "floating_version_forbidden"),
                ({**valid_payload, "version": "1.4.1"}, "lockfile_version_mismatch"),
                ({**valid_payload, "sha256_digest": ""}, "invalid_or_missing_sha256_digest"),
                ({**valid_payload, "sha256_digest": entry["sha256_digest"].upper()}, "invalid_or_missing_sha256_digest"),
                ({**valid_payload, "sha256_digest": bad_digest}, "sha256_digest_mismatch"),
                ({**valid_payload, "sbom_verified": False}, "sbom_verification_required"),
                ({**valid_payload, "provenance_sig": ""}, "invalid_provenance_signature"),
                ({**valid_payload, "provenance_sig": "a" * 64}, "invalid_provenance_signature"),
                ({**valid_payload, "provenance_sig": other_pkg_sig}, "invalid_provenance_signature"),
            ]
            for payload, expected_err in discrepancies:
                st_err, err_data = api_req(port, "POST", "/api/v1/registry/install", payload)
                self.assertEqual(st_err, 422, f"Se esperaba 422 para {expected_err}")
                self.assertFalse(err_data["installed"])
                self.assertEqual(err_data["error"], expected_err)

            # 3. Tipos estructurales inválidos -> 400
            for bad_body in (
                {"package": "", "version": "1.4.2", "sha256_digest": entry["sha256_digest"], "provenance_sig": valid_sig, "sbom_verified": True},
                {"package": pkg, "version": "1.4.2", "sha256_digest": entry["sha256_digest"], "provenance_sig": valid_sig, "sbom_verified": "true"},
            ):
                st_bad, _ = api_req(port, "POST", "/api/v1/registry/install", bad_body)
                self.assertEqual(st_bad, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
