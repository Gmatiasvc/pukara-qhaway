"""Qhawariy SymbolAudit endurecido — exige strip, escaneo .rodata y referencia KMS externa."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re

KMS_REF_RE = re.compile(
    r"^(?:kms://[a-z0-9.-]+/keys/[a-zA-Z0-9._-]+"
    r"|vault://[a-z0-9.-]+/transit/keys/[a-zA-Z0-9._-]+"
    r"|arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[a-f0-9-]+)$"
)

SENSITIVE_RODATA_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "embedded_credential_assignment",
        re.compile(
            r"(?:api[_-]?key|secret|token|password|passwd|signing[_-]?key|private[_-]?key|credential)\s*[:=]\s*\S+",
            re.IGNORECASE,
        ),
    ),
    (
        "embedded_pem_private_key",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ),
    (
        "embedded_known_token_prefix",
        re.compile(
            r"\b(?:PQ\{[^}]+\}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,}|Bearer\s+[A-Za-z0-9._-]{16,})\b"
        ),
    ),
)

CATALOG: dict[str, dict] = {
    "chaski-worker-v2.1-release": {
        "artifact_id": "chaski-worker-v2.1-release",
        "format": "ELF64",
        "arch": "x86_64",
        "stripped": True,
        "symtab_entries": 0,
        "symtab": [],
        "rodata": [
            "chaski-worker/2.1.0",
            "status:ready",
            "kms://vault.pukara.internal/keys/chaski-worker-prod",
        ],
        "kms_ref": "kms://vault.pukara.internal/keys/chaski-worker-prod",
    },
    "kuntur-agent-v2.1-debug": {
        "artifact_id": "kuntur-agent-v2.1-debug",
        "format": "ELF64",
        "arch": "x86_64",
        "stripped": False,
        "symtab_entries": 5,
        "symtab": [
            "main",
            "init_signing_context",
            "derive_master_hmac",
            "verify_manifest_blob",
            "emit_audit_trace",
        ],
        "rodata": [
            "kuntur-agent/2.1.0-debug",
            "build_profile=internal-qa",
            "SIGNING_SECRET=pq_synthetic_unhardened_literal",
        ],
        "kms_ref": None,
    },
}


def inspect_binary_policy(artifact: dict) -> tuple[bool, list[dict]]:
    """Valida strip de símbolos, ausencia de secretos en .rodata y referencia a KMS externo."""
    violations: list[dict] = []

    stripped = artifact.get("stripped")
    symtab_entries = artifact.get("symtab_entries")
    symtab = artifact.get("symtab", [])
    rodata = artifact.get("rodata")
    kms_ref = artifact.get("kms_ref")

    if not isinstance(stripped, bool) or stripped is not True:
        violations.append({"code": "unstripped_binary", "detail": "stripped must be true"})

    if (
        isinstance(symtab_entries, bool)
        or not isinstance(symtab_entries, int)
        or symtab_entries != 0
        or not isinstance(symtab, list)
        or len(symtab) != 0
    ):
        violations.append(
            {"code": "non_zero_symtab", "detail": "symtab_entries must equal 0 and .symtab must be empty"}
        )

    if not isinstance(rodata, list) or not all(isinstance(item, str) for item in rodata):
        violations.append({"code": "invalid_rodata_section", "detail": ".rodata must be a list of strings"})
    else:
        for idx, literal in enumerate(rodata):
            for rule_name, pattern in SENSITIVE_RODATA_RULES:
                if pattern.search(literal):
                    violations.append(
                        {
                            "code": "embedded_rodata_secret",
                            "section": ".rodata",
                            "index": idx,
                            "rule": rule_name,
                        }
                    )
                    break

    if not isinstance(kms_ref, str) or not KMS_REF_RE.match(kms_ref.strip()):
        violations.append(
            {
                "code": "missing_or_invalid_kms_ref",
                "detail": "artifact must declare a valid external KMS URI reference",
            }
        )

    return (len(violations) == 0), violations


class PatchedSymbolAuditHandler(BaseHTTPRequestHandler):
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
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "qhawariy-symbolaudit",
                    "audit_mode": "stripped-rodata-kms-gate",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "qhawariy-symbolaudit",
                    "endpoints": [
                        "/health",
                        "/api/v1/binary/catalog",
                        "/api/v1/binary/inspect",
                    ],
                    "policy": {
                        "require_stripped": True,
                        "require_symtab_entries": 0,
                        "rodata_secret_scan": True,
                        "kms_ref_pattern": KMS_REF_RE.pattern,
                    },
                },
            )
            return
        if self.path == "/api/v1/binary/catalog":
            summary = [
                {
                    "artifact_id": art["artifact_id"],
                    "format": art["format"],
                    "arch": art["arch"],
                    "stripped": art["stripped"],
                    "symtab_entries": art["symtab_entries"],
                    "has_kms_ref": bool(art["kms_ref"]),
                }
                for art in CATALOG.values()
            ]
            self._json(200, {"artifacts": summary})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/binary/inspect":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        artifact_id = body.get("artifact_id")
        if not isinstance(artifact_id, str) or not artifact_id.strip():
            self._json(400, {"error": "missing_artifact_id"})
            return

        if set(body.keys()) == {"artifact_id"}:
            artifact = CATALOG.get(artifact_id)
            if artifact is None:
                self._json(404, {"error": "artifact_not_found"})
                return
        else:
            artifact = body

        approved, violations = inspect_binary_policy(artifact)
        if not approved:
            self._json(
                422,
                {
                    "approved": False,
                    "artifact_id": artifact_id,
                    "error": "binary_policy_violation",
                    "violations": violations,
                },
            )
            return

        self._json(
            200,
            {
                "approved": True,
                "artifact_id": artifact_id,
                "stripped": True,
                "symtab_entries": 0,
                "rodata_findings": 0,
                "kms_ref": artifact["kms_ref"],
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedSymbolAuditHandler).serve_forever()


if __name__ == "__main__":
    main()
