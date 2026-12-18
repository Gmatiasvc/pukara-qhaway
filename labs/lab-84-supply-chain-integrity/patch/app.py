"""Suyay ArtifactRegistry endurecido — lockfile exacto, SHA-256 y procedencia SBOM SLSA-HMAC."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
from urllib.parse import urlsplit

PROVENANCE_HMAC_KEY = os.environ.get("SUYAY_PROVENANCE_KEY", "pq_suyay_slsa_hmac_key_2026").encode("utf-8")
PINNED_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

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


class SupplyChainIntegrityError(ValueError):
    """Discrepancia de versión fijada, digest SHA-256, SBOM o procedencia SLSA (HTTP 422)."""


def sign_slsa_provenance(
    package: str,
    version: str,
    sha256_digest: str,
    sbom_verified: bool = True,
) -> str:
    """Genera la firma HMAC-SHA256 sobre una declaración canónica de procedencia SLSA/SBOM."""
    statement = {
        "predicateType": "https://slsa.dev/provenance/v1",
        "sbom_verified": sbom_verified,
        "subject": {
            "name": package,
            "version": version,
            "digest": {"sha256": sha256_digest},
        },
    }
    canonical = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(PROVENANCE_HMAC_KEY, canonical, hashlib.sha256).hexdigest()


def verify_and_install_artifact(payload: dict) -> dict[str, object]:
    """Verifica versión fijada en lockfile, digest SHA-256 exacto, SBOM y firma SLSA HMAC."""
    package = payload.get("package")
    version = payload.get("version")
    sha256_digest = payload.get("sha256_digest")
    provenance_sig = payload.get("provenance_sig")
    sbom_verified = payload.get("sbom_verified")

    if not isinstance(package, str) or not package.strip():
        raise ValueError("invalid_package")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("invalid_version")
    if sha256_digest is not None and not isinstance(sha256_digest, str):
        raise ValueError("invalid_sha256_digest_type")
    if provenance_sig is not None and not isinstance(provenance_sig, str):
        raise ValueError("invalid_provenance_sig_type")
    if type(sbom_verified) is not bool:
        raise ValueError("invalid_sbom_verified")

    pkg_clean = package.strip()
    ver_clean = version.strip()

    locked = LOCKFILE_DIGESTS.get(pkg_clean)
    if locked is None:
        raise SupplyChainIntegrityError("package_not_in_lockfile")

    if not PINNED_SEMVER_RE.fullmatch(ver_clean):
        raise SupplyChainIntegrityError("floating_version_forbidden")
    if ver_clean != locked["version"]:
        raise SupplyChainIntegrityError("lockfile_version_mismatch")

    if not isinstance(sha256_digest, str) or not SHA256_HEX_RE.fullmatch(sha256_digest):
        raise SupplyChainIntegrityError("invalid_or_missing_sha256_digest")
    if not hmac.compare_digest(sha256_digest, locked["sha256_digest"]):
        raise SupplyChainIntegrityError("sha256_digest_mismatch")

    if sbom_verified is not True:
        raise SupplyChainIntegrityError("sbom_verification_required")

    if not isinstance(provenance_sig, str) or not SHA256_HEX_RE.fullmatch(provenance_sig):
        raise SupplyChainIntegrityError("invalid_provenance_signature")

    expected_sig = sign_slsa_provenance(
        package=pkg_clean,
        version=ver_clean,
        sha256_digest=sha256_digest,
        sbom_verified=True,
    )
    if not hmac.compare_digest(expected_sig, provenance_sig):
        raise SupplyChainIntegrityError("invalid_provenance_signature")

    return {
        "installed": True,
        "package": pkg_clean,
        "version": ver_clean,
        "sha256_digest": sha256_digest,
        "sbom_verified": True,
        "slsa_provenance_verified": True,
        "registry_mode": "locked-digest-slsa-hmac",
    }


class PatchedSuyayArtifactRegistryHandler(BaseHTTPRequestHandler):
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
                    "registry_mode": "locked-digest-slsa-hmac",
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
                    "policy": {
                        "require_exact_lockfile_version": True,
                        "disallow_floating_versions": True,
                        "require_exact_sha256_digest": True,
                        "require_sbom_verified": True,
                        "require_slsa_hmac_provenance": True,
                    },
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
            result = verify_and_install_artifact(body)
        except SupplyChainIntegrityError as exc:
            self._json(422, {"installed": False, "error": str(exc)})
            return
        except ValueError as exc:
            self._json(400, {"installed": False, "error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedSuyayArtifactRegistryHandler).serve_forever()


if __name__ == "__main__":
    main()
