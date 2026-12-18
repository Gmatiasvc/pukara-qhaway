"""Quipu AuditChain endurecido — bitácora append-only con hashes SHA-256 encadenados y MACB monotónico."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import threading

GENESIS_HASH = "0" * 64
MACB_RE = re.compile(r"^[M.][A.][C.][B.]$")


def compute_entry_hash(prev_hash: str, entry_id: int, ts: int, macb: str, event: str) -> str:
    canonical = json.dumps(
        {"prev_hash": prev_hash, "id": entry_id, "ts": ts, "macb": macb, "event": event},
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class ImmutableAuditChain:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.entries: list[dict] = []
        self.append(1700000100, "M.C.", "service_boot")
        self.append(1700000200, "..C.", "config_loaded")

    def append(self, ts: int, macb: str, event: str) -> dict:
        if not isinstance(ts, int) or isinstance(ts, bool) or ts <= 0:
            raise ValueError("invalid_timestamp")
        if not isinstance(macb, str) or not MACB_RE.fullmatch(macb):
            raise ValueError("invalid_macb_flags")
        if not isinstance(event, str) or not event.strip():
            raise ValueError("invalid_event")

        with self._lock:
            prev_hash = self.entries[-1]["entry_hash"] if self.entries else GENESIS_HASH
            if self.entries and ts < self.entries[-1]["ts"]:
                raise ValueError("non_monotonic_timestamp")
            entry_id = len(self.entries) + 1
            entry_hash = compute_entry_hash(prev_hash, entry_id, ts, macb, event)
            entry = {
                "id": entry_id,
                "ts": ts,
                "macb": macb,
                "event": event,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            }
            self.entries.append(entry)
            return dict(entry)

    def verify_chain(self) -> tuple[bool, str]:
        with self._lock:
            expected_prev = GENESIS_HASH
            last_ts = 0
            for idx, item in enumerate(self.entries, start=1):
                if item.get("id") != idx:
                    return False, "sequence_gap"
                if item.get("ts", 0) < last_ts:
                    return False, "timestamp_regression"
                if not hmac.compare_digest(str(item.get("prev_hash", "")), expected_prev):
                    return False, "broken_prev_hash"
                recomputed = compute_entry_hash(
                    expected_prev,
                    item["id"],
                    item["ts"],
                    item["macb"],
                    item["event"],
                )
                if not hmac.compare_digest(recomputed, str(item.get("entry_hash", ""))):
                    return False, "hash_mismatch"
                expected_prev = recomputed
                last_ts = item["ts"]
            return True, "ok"


class PatchedAuditChainHandler(BaseHTTPRequestHandler):
    timeline = ImmutableAuditChain()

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
            self._json(200, {"status": "ok", "service": "quipu-auditchain", "mode": "append-only-hash-chain"})
            return
        if self.path == "/":
            self._json(200, {"service": "quipu-auditchain", "entries": len(self.timeline.entries)})
            return
        if self.path == "/api/v1/timeline/verify":
            ok, reason = self.timeline.verify_chain()
            self._json(200 if ok else 409, {"integrity_ok": ok, "reason": reason, "length": len(self.timeline.entries)})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/api/v1/timeline/modify":
            self._json(403, {"error": "append_only_log_immutable"})
            return
        if self.path != "/api/v1/timeline/append":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            entry = self.timeline.append(body.get("ts"), body.get("macb"), body.get("event"))
        except ValueError as exc:
            self._json(409 if str(exc) == "non_monotonic_timestamp" else 400, {"error": str(exc)})
            return
        self._json(200, {"entry": entry})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), PatchedAuditChainHandler).serve_forever()


if __name__ == "__main__":
    main()
