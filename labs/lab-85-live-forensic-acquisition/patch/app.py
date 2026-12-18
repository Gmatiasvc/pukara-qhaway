"""Qhawariy EvidenceCollector endurecido — instantánea solo lectura, orden RFC 3227 y cadena SHA-256."""

import copy
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import time
from types import MappingProxyType

CUSTODY_KEY = os.environ.get("QHAWARIY_CUSTODY_KEY", "pq_demo_85_custody_hmac_2026").encode("utf-8")
RFC3227_VOLATILITY_ORDER = ["volatile_memory", "process_fds", "network_sockets", "disk_logs"]

INITIAL_LIVE_STATE = {
    "volatile_memory": {"sample": "heap_region_01", "mutations": 0},
    "process_fds": {"sample": "fd_table_pid_412", "mutations": 0},
    "network_sockets": {"sample": "tcp_state_snapshot", "mutations": 0},
    "disk_logs": {"sample": "journal_segment_09", "mutations": 0},
}


def compute_artifact_sha256(artifact_name: str, data: dict) -> str:
    canonical = json.dumps({"artifact": artifact_name, "data": data}, sort_keys=True).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def sign_manifest(items: list[dict], acquired_at: int) -> str:
    payload = json.dumps({"acquired_at": acquired_at, "items": items}, sort_keys=True).encode("utf-8")
    return hmac.new(CUSTODY_KEY, payload, hashlib.sha256).hexdigest()


def verify_manifest(bundle: dict) -> bool:
    if bundle.get("order") != RFC3227_VOLATILITY_ORDER:
        return False
    expected = sign_manifest(bundle.get("captured") or [], int(bundle.get("acquired_at", 0)))
    return hmac.compare_digest(expected, str(bundle.get("custody_hmac", "")))


class ImmutableEvidenceStore:
    def __init__(self) -> None:
        self.live_state = copy.deepcopy(INITIAL_LIVE_STATE)
        self.last_bundle: dict | None = None

    def collect_readonly(self, requested_order: list[str], read_only_snapshot: bool) -> dict:
        if not read_only_snapshot:
            raise ValueError("readonly_snapshot_required")
        if requested_order != RFC3227_VOLATILITY_ORDER:
            raise ValueError("rfc3227_volatility_order_violation")

        # Instantánea inmutable de solo lectura: nunca modifica self.live_state
        frozen_view = MappingProxyType(copy.deepcopy(self.live_state))
        captured: list[dict] = []
        for key in RFC3227_VOLATILITY_ORDER:
            entry = MappingProxyType(frozen_view[key])
            digest = compute_artifact_sha256(key, dict(entry))
            captured.append({"artifact": key, "data": entry["sample"], "sha256": digest})

        acquired_at = int(time.time())
        custody_hmac = sign_manifest(captured, acquired_at)
        self.last_bundle = {
            "mode": "readonly-rfc3227-custody",
            "order": list(RFC3227_VOLATILITY_ORDER),
            "read_only_snapshot": True,
            "source_mutations": sum(v["mutations"] for v in self.live_state.values()),
            "acquired_at": acquired_at,
            "captured": captured,
            "custody_signed": True,
            "custody_hmac": custody_hmac,
        }
        return self.last_bundle


class PatchedEvidenceCollectorHandler(BaseHTTPRequestHandler):
    store = ImmutableEvidenceStore()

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
            self._json(200, {"status": "ok", "service": "qhawariy-evidence-collector", "policy": "readonly-rfc3227-custody"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "qhawariy-evidence-collector",
                    "required_order": RFC3227_VOLATILITY_ORDER,
                    "endpoints": ["/health", "/api/v1/forensics/collect", "/api/v1/forensics/bundle"],
                },
            )
            return
        if self.path == "/api/v1/forensics/bundle":
            if self.store.last_bundle is None:
                self._json(404, {"error": "no_custody_bundle_collected"})
                return
            self._json(200, {"bundle": self.store.last_bundle, "custody_valid": verify_manifest(self.store.last_bundle)})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/forensics/collect":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        order = body.get("order")
        ro = body.get("read_only_snapshot")
        if not isinstance(order, list) or not isinstance(ro, bool):
            self._json(400, {"error": "missing_order_or_readonly_flag"})
            return
        try:
            bundle = self.store.collect_readonly(order, ro)
        except ValueError as exc:
            self._json(422, {"error": str(exc), "required_order": RFC3227_VOLATILITY_ORDER})
            return
        self._json(200, bundle)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), PatchedEvidenceCollectorHandler).serve_forever()


if __name__ == "__main__":
    main()
