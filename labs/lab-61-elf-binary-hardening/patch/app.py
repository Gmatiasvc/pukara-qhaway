"""Qhawariy ReleaseGate endurecido — exige x86_64, nx=True, pie=True, relro='full' y canary=True."""

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re

ALLOWED_ARCHES = frozenset({"x86_64"})
REQUIRED_RELRO = "full"
ARTIFACT_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}$")


def evaluate_elf_descriptor(body: dict) -> tuple[int, dict]:
    """Valida estrictamente arquitectura y banderas de endurecimiento ELF del descriptor."""
    artifact_name = body.get("artifact_name")
    if not isinstance(artifact_name, str) or not ARTIFACT_NAME_RE.match(artifact_name.strip()):
        return 400, {"approved": False, "error": "invalid_artifact_name"}
    clean_name = artifact_name.strip()

    violations: list[str] = []
    arch = body.get("arch")
    if not isinstance(arch, str) or arch not in ALLOWED_ARCHES:
        violations.append("disallowed_arch")

    nx = body.get("nx")
    if not isinstance(nx, bool) or nx is not True:
        violations.append("nx_required")

    pie = body.get("pie")
    if not isinstance(pie, bool) or pie is not True:
        violations.append("pie_required")

    relro = body.get("relro")
    if not isinstance(relro, str) or relro != REQUIRED_RELRO:
        violations.append("full_relro_required")

    canary = body.get("canary")
    if not isinstance(canary, bool) or canary is not True:
        violations.append("stack_canary_required")

    if violations:
        return 422, {
            "approved": False,
            "artifact_name": clean_name,
            "error": "elf_hardening_policy_failed",
            "violations": violations,
            "gate_mode": "strict-elf-hardening-gate",
        }

    canonical = json.dumps(
        {
            "artifact_name": clean_name,
            "arch": arch,
            "nx": True,
            "pie": True,
            "relro": REQUIRED_RELRO,
            "canary": True,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")

    return 200, {
        "approved": True,
        "artifact_name": clean_name,
        "arch": arch,
        "hardening": {"nx": True, "pie": True, "relro": REQUIRED_RELRO, "canary": True},
        "descriptor_sha256": hashlib.sha256(canonical).hexdigest(),
        "gate_mode": "strict-elf-hardening-gate",
    }


class PatchedReleaseGateHandler(BaseHTTPRequestHandler):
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
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "qhawariy-releasegate", "gate_mode": "strict-elf-hardening-gate"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "qhawariy-releasegate",
                    "gate_mode": "strict-elf-hardening-gate",
                    "endpoints": ["/health", "/api/v1/artifacts/policy", "/api/v1/artifacts/verify"],
                },
            )
            return
        if self.path == "/api/v1/artifacts/policy":
            self._json(
                200,
                {
                    "service": "qhawariy-releasegate",
                    "verification_enforced": True,
                    "allowed_arches": sorted(ALLOWED_ARCHES),
                    "required_hardening": {
                        "nx": True,
                        "pie": True,
                        "relro": REQUIRED_RELRO,
                        "canary": True,
                    },
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/artifacts/verify":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        status, result = evaluate_elf_descriptor(body)
        self._json(status, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedReleaseGateHandler).serve_forever()


if __name__ == "__main__":
    main()
