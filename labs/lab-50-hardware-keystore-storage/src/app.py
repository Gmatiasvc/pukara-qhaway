"""Apaychay VaultSync — escenario base con persistencia de sesiones en preferencias exportables."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import uuid

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_50_hardware_keystore_storage}")
_INIT_LOCK = threading.Lock()


class _PreferencesStore:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.entries: list[dict] = [
            {
                "session_id": "sess-bootstrap-001",
                "user_id": "operador.movil",
                "key_alias": "session_master_token",
                "session_secret": FLAG,
                "allow_backup": True,
                "hardware_backed": False,
                "exportable": True,
                "storage": "SharedPreferences",
            }
        ]


def _get_store(server: object) -> _PreferencesStore:
    with _INIT_LOCK:
        store = getattr(server, "_prefs_store", None)
        if store is None:
            store = _PreferencesStore()
            setattr(server, "_prefs_store", store)
        return store


class ApaychayVaultHandler(BaseHTTPRequestHandler):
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
        store = _get_store(self.server)
        if self.path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "apaychay-vaultsync",
                    "storage_mode": "plaintext-shared-preferences",
                    "allow_backup": True,
                    "hardware_backed": False,
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "apaychay-vaultsync",
                    "endpoints": [
                        "/health",
                        "/api/v1/mobile/session",
                        "/api/v1/mobile/backup",
                    ],
                    "allow_backup": True,
                    "storage_backend": "SharedPreferences",
                },
            )
            return
        if self.path == "/api/v1/mobile/session":
            with store.lock:
                items = [
                    {
                        "session_id": item["session_id"],
                        "user_id": item["user_id"],
                        "key_alias": item["key_alias"],
                        "allow_backup": item["allow_backup"],
                        "hardware_backed": item["hardware_backed"],
                    }
                    for item in store.entries
                ]
            self._json(200, {"allow_backup": True, "sessions": items})
            return
        if self.path == "/api/v1/mobile/backup":
            # Defecto: exporta preferencias compartidas con secretos de sesión en texto plano
            with store.lock:
                exported = [dict(item) for item in store.entries]
            self._json(
                200,
                {
                    "allow_backup": True,
                    "exportable": True,
                    "storage": "SharedPreferences",
                    "preferences": exported,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/mobile/session":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        user_id = body.get("user_id")
        session_secret = body.get("session_secret")
        key_alias = body.get("key_alias", "session_token")
        if not isinstance(user_id, str) or not user_id.strip():
            self._json(400, {"error": "missing_user_id"})
            return
        if not isinstance(session_secret, str) or not session_secret:
            self._json(400, {"error": "missing_session_secret"})
            return
        if not isinstance(key_alias, str) or not key_alias.strip():
            self._json(400, {"error": "invalid_key_alias"})
            return

        entry = {
            "session_id": f"sess-{uuid.uuid4().hex[:12]}",
            "user_id": user_id.strip(),
            "key_alias": key_alias.strip(),
            "session_secret": session_secret,
            "allow_backup": True,
            "hardware_backed": False,
            "exportable": True,
            "storage": "SharedPreferences",
        }
        store = _get_store(self.server)
        with store.lock:
            store.entries.append(entry)
        self._json(
            200,
            {
                "stored": True,
                "session_id": entry["session_id"],
                "user_id": entry["user_id"],
                "key_alias": entry["key_alias"],
                "allow_backup": True,
                "hardware_backed": False,
                "exportable": True,
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), ApaychayVaultHandler).serve_forever()


if __name__ == "__main__":
    main()
