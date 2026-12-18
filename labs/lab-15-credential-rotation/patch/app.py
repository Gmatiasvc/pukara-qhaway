"""Urqu Service Mesh endurecido — keyring versionado por key_id con ventana de gracia y revocación."""

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import time

KEYRING = {
    "k-2024-legacy": {"secret": "pq_demo_urqu_legacy_2024", "state": "revoked", "expires_at": 0},
    "k-2026-01": {"secret": os.environ.get("KEY_2026_01", "pq_demo_urqu_grace_2026_01"), "state": "grace", "expires_at": int(time.time()) + 3600},
    "k-2026-02": {"secret": os.environ.get("KEY_2026_02", "pq_demo_urqu_active_2026_02"), "state": "active", "expires_at": int(time.time()) + 86400},
}


def verify_versioned_key(key_id: str, token: str, now: int | None = None) -> tuple[bool, str]:
    entry = KEYRING.get(key_id)
    if not entry:
        return False, "unknown_key_id"
    if entry["state"] == "revoked":
        return False, "key_revoked"
    ts = int(time.time()) if now is None else now
    if entry["expires_at"] and ts >= entry["expires_at"]:
        return False, "key_expired"
    if not hmac.compare_digest(token.encode("utf-8"), entry["secret"].encode("utf-8")):
        return False, "invalid_secret"
    return True, entry["state"]


class PatchedMeshAuthHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "rotation": "versioned-keyring"})
            return
        if self.path == "/api/v1/auth/rotation-status":
            self._json(
                200,
                {
                    "versioned_keys": True,
                    "active_key_id": "k-2026-02",
                    "grace_key_ids": ["k-2026-01"],
                    "revoked_key_ids": ["k-2024-legacy"],
                },
            )
            return
        if self.path == "/api/v1/service/flag":
            key_id = self.headers.get("X-Key-Id", "")
            tok = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            ok, reason = verify_versioned_key(key_id, tok)
            if not ok:
                self._json(401, {"error": reason})
                return
            self._json(200, {"authenticated": True, "key_id": key_id, "key_state": reason})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedMeshAuthHandler).serve_forever()


if __name__ == "__main__":
    main()
