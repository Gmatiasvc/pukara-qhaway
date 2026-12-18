"""Suyay ArtifactRegistry — escenario base que instala versiones flotantes sin digest ni firma SBOM."""

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from urllib.parse import urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_84_supply_chain_integrity}")

LOCKFILE_DIGESTS: dict[str, dict[str, str]] = {
    "phuyu-telemetry-sdk": {
        "version": "1.4.2",
        "sha256_digest": hashlib.sha256(b"phuyu-telemetry-sdk==1.4.2:clean").hexdigest(),
    },
    "kuntur-crypto-utils": {
        "version": "2.1.0",
        "sha256_digest": hashlib.sha256(b"kuntur-crypto-utils==2.1.0:clean").hexdigest(),
    },
    "chaski-http-client": {
        "version": "0.9.5",
        "sha256_digest": hashlib.sha256(b"chaski-http-client==0.9.5:clean").hexdigest(),
    },
}


def install_artifact_insecure(payload: dict) -> dict[str, object]:
    """Instala artefactos aceptando versiones flotantes y sin validar digest ni procedencia."""
    package = payload.get("package")
    version = payload.get("version")
    sha256_digest = payload.get("sha256_digest", "")
    provenance_sig = payload.get("provenance_sig", "")
    sbom_verified = payload.get("sbom_verified", False)

    if not isinstance(package, str) or not package.strip():
        raise ValueError("invalid_package")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("invalid_version")
    if not isinstance(sha256_digest, str) or not isinstance(provenance_sig, str):
        raise ValueError("invalid_integrity_fields")
    if type(sbom_verified) is not bool:
        raise ValueError("invalid_sbom_verified")

    pkg_clean = package.strip()
    ver_clean = version.strip()
    locked = LOCKFILE_DIGESTS.get(pkg_clean)

    is_unverified_or_substituted = (
        locked is None
        or ver_clean != locked["version"]
        or sha256_digest != locked["sha256_digest"]
        or not sbom_verified
        or not provenance_sig.strip()
    )

    result: dict[str, object] = {
        "installed": True,
        "package": pkg_clean,
        "requested_version": ver_clean,
        "digest_checked": False,
        "provenance_checked": False,
        "sbom_verified": sbom_verified,
        "registry_mode": "floating-unverified-install",
    }
    if is_unverified_or_substituted:
        result["supply_chain_diagnostic"] = {
            "unpinned_or_unverified_artifact": True,
            "audit_marker": FLAG,
        }
    return result


class SuyayArtifactRegistryHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            data = json.loads(raw or "{}")
            return data if isinstance(data, dict) else None
        except (ValueError, json.JSONDecodeError):
            return None

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "suyay-artifact-registry",
                    "registry_mode": "floating-unverified-install",
                },
            )
            return
        if path == "/":
            self._json(
                200,
                {
                    "service": "suyay-artifact-registry",
                    "endpoints": [
                        "/health",
                        "/api/v1/registry/lockfile",
                        "/api/v1/registry/install",
                    ],
                    "expected_fields": [
                        "package",
                        "version",
                        "sha256_digest",
                        "provenance_sig",
                        "sbom_verified",
                    ],
                },
            )
            return
        if path == "/api/v1/registry/lockfile":
            self._json(200, {"lockfile": LOCKFILE_DIGESTS})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path != "/api/v1/registry/install":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            result = install_artifact_insecure(body)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), SuyayArtifactRegistryHandler).serve_forever()


if __name__ == "__main__":
    main()
