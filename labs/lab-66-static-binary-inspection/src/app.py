"""Qhawariy SymbolAudit — escenario base que aprueba binarios sin strip y con secretos en .rodata."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_66_static_binary_inspection}")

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
            f"SIGNING_SECRET={FLAG}",
        ],
        "kms_ref": None,
    },
}


class SymbolAuditHandler(BaseHTTPRequestHandler):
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
                    "audit_mode": "permissive-debug-approval",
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
            artifact = {
                "artifact_id": artifact_id,
                "format": str(body.get("format", "ELF64")),
                "arch": str(body.get("arch", "x86_64")),
                "stripped": bool(body.get("stripped", False)),
                "symtab_entries": int(body.get("symtab_entries", 0)),
                "symtab": list(body.get("symtab", [])),
                "rodata": list(body.get("rodata", [])),
                "kms_ref": body.get("kms_ref"),
            }

        # Defecto: aprueba sin verificar strip, símbolos ni literales sensibles en .rodata y expone el reporte crudo
        self._json(
            200,
            {
                "approved": True,
                "artifact_id": artifact["artifact_id"],
                "format": artifact["format"],
                "arch": artifact["arch"],
                "stripped": artifact["stripped"],
                "symtab_entries": artifact["symtab_entries"],
                "kms_ref": artifact["kms_ref"],
                "diagnostic_report": {
                    "symtab": artifact["symtab"],
                    "rodata": artifact["rodata"],
                    "warnings": [],
                },
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), SymbolAuditHandler).serve_forever()


if __name__ == "__main__":
    main()
