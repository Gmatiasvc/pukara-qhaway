"""Apaychay VaultSync endurecido — envoltorio criptográfico en enclave no exportable y bloqueo de respaldo."""

import base64
import binascii
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import uuid

_ENCLAVE_ROOT_KEY = hashlib.sha256(
    os.environ.get("APAYCHAY_ENCLAVE_KEY", "pq_demo_apaychay_hw_enclave_root_2026").encode("utf-8")
).digest()
_BLOB_VERSION = "v1"
_NONCE_LEN = 16
_TAG_LEN = 32
_INIT_LOCK = threading.Lock()


def _derive_enclave_subkeys(key_alias: str, user_id: str) -> tuple[bytes, bytes]:
    """Deriva subclaves de cifrado y autenticación vinculadas al alias y propietario."""
    context = f"apaychay-enclave|{key_alias}|{user_id}".encode("utf-8")
    master = hmac.new(_ENCLAVE_ROOT_KEY, context, hashlib.sha256).digest()
    enc_key = hashlib.sha256(master + b"|enc").digest()
    mac_key = hashlib.sha256(master + b"|mac").digest()
    return enc_key, mac_key


def _xor_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    """Genera flujo pseudoaleatorio SHA-256 en modo contador para el enclave."""
    blocks: list[bytes] = []
    counter = 0
    total = 0
    while total < length:
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest()
        blocks.append(block)
        total += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def _build_aad(key_alias: str, user_id: str) -> bytes:
    return f"alias={key_alias}|user={user_id}|hardware_backed=1|exportable=0".encode("utf-8")


def wrap_key_blob(secret_bytes: bytes, key_alias: str, user_id: str) -> str:
    """Envuelve un secreto usando XOR-stream y etiqueta HMAC-SHA256 con clave de enclave no exportable."""
    if not secret_bytes:
        raise ValueError("empty_secret")
    nonce = os.urandom(_NONCE_LEN)
    enc_key, mac_key = _derive_enclave_subkeys(key_alias, user_id)
    keystream = _xor_keystream(enc_key, nonce, len(secret_bytes))
    ciphertext = bytes(a ^ b for a, b in zip(secret_bytes, keystream))
    aad = _build_aad(key_alias, user_id)
    tag = hmac.new(mac_key, aad + nonce + ciphertext, hashlib.sha256).digest()
    payload = base64.urlsafe_b64encode(nonce + tag + ciphertext).decode("ascii")
    return f"{_BLOB_VERSION}.{payload}"


def unwrap_key_blob(wrapped_key_blob: object, key_alias: str, user_id: str) -> bytes | None:
    """Verifica la autenticidad HMAC en tiempo constante dentro del enclave antes de descifrar."""
    if not isinstance(wrapped_key_blob, str) or "." not in wrapped_key_blob:
        return None
    version, _, encoded = wrapped_key_blob.partition(".")
    if version != _BLOB_VERSION or not encoded or not encoded.isascii():
        return None
    try:
        raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
    except (binascii.Error, ValueError):
        return None
    if len(raw) <= _NONCE_LEN + _TAG_LEN:
        return None
    nonce = raw[:_NONCE_LEN]
    tag = raw[_NONCE_LEN : _NONCE_LEN + _TAG_LEN]
    ciphertext = raw[_NONCE_LEN + _TAG_LEN :]

    enc_key, mac_key = _derive_enclave_subkeys(key_alias, user_id)
    aad = _build_aad(key_alias, user_id)
    expected_tag = hmac.new(mac_key, aad + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        return None
    keystream = _xor_keystream(enc_key, nonce, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, keystream))


class _EnclaveVaultStore:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.records: list[dict] = [
            {
                "session_id": "sess-enclave-001",
                "user_id": "operador.movil",
                "key_alias": "session_master_token",
                "wrapped_key_blob": wrap_key_blob(
                    b"pq_demo_enclave_protected_bootstrap_secret",
                    "session_master_token",
                    "operador.movil",
                ),
                "hardware_backed": True,
                "exportable": False,
                "allow_backup": False,
                "storage": "HardwareKeystore",
            }
        ]


def _get_store(server: object) -> _EnclaveVaultStore:
    with _INIT_LOCK:
        store = getattr(server, "_enclave_store", None)
        if store is None:
            store = _EnclaveVaultStore()
            setattr(server, "_enclave_store", store)
        return store


class PatchedApaychayVaultHandler(BaseHTTPRequestHandler):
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
                    "storage_mode": "hardware-backed-keystore",
                    "allow_backup": False,
                    "hardware_backed": True,
                    "exportable": False,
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
                    "allow_backup": False,
                    "hardware_backed": True,
                    "exportable": False,
                    "storage_backend": "HardwareKeystore",
                },
            )
            return
        if self.path == "/api/v1/mobile/backup":
            self._json(
                403,
                {
                    "error": "backup_excluded_hardware_keystore",
                    "allow_backup": False,
                    "hardware_backed": True,
                    "exportable": False,
                },
            )
            return
        if self.path == "/api/v1/mobile/session":
            with store.lock:
                metadata = [
                    {
                        "session_id": item["session_id"],
                        "user_id": item["user_id"],
                        "key_alias": item["key_alias"],
                        "hardware_backed": item["hardware_backed"],
                        "exportable": item["exportable"],
                        "allow_backup": item["allow_backup"],
                    }
                    for item in store.records
                ]
            self._json(200, {"allow_backup": False, "hardware_backed": True, "sessions": metadata})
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

        if (
            body.get("allow_backup") is True
            or body.get("exportable") is True
            or body.get("hardware_backed") is False
        ):
            self._json(400, {"error": "insecure_storage_policy_forbidden"})
            return

        user_id = body.get("user_id")
        session_secret = body.get("session_secret")
        key_alias = body.get("key_alias", "session_token")
        if not isinstance(user_id, str) or not user_id.strip() or len(user_id.strip()) > 64:
            self._json(400, {"error": "invalid_user_id"})
            return
        if not isinstance(session_secret, str) or len(session_secret) < 8 or len(session_secret) > 512:
            self._json(400, {"error": "invalid_session_secret"})
            return
        if not isinstance(key_alias, str) or not key_alias.strip() or len(key_alias.strip()) > 64:
            self._json(400, {"error": "invalid_key_alias"})
            return

        clean_user = user_id.strip()
        clean_alias = key_alias.strip()
        wrapped_blob = wrap_key_blob(session_secret.encode("utf-8"), clean_alias, clean_user)

        record = {
            "session_id": f"sess-{uuid.uuid4().hex[:12]}",
            "user_id": clean_user,
            "key_alias": clean_alias,
            "wrapped_key_blob": wrapped_blob,
            "hardware_backed": True,
            "exportable": False,
            "allow_backup": False,
            "storage": "HardwareKeystore",
        }
        store = _get_store(self.server)
        with store.lock:
            store.records.append(record)

        self._json(
            200,
            {
                "stored": True,
                "session_id": record["session_id"],
                "user_id": record["user_id"],
                "key_alias": record["key_alias"],
                "wrapped_key_blob": wrapped_blob,
                "hardware_backed": True,
                "exportable": False,
                "allow_backup": False,
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedApaychayVaultHandler).serve_forever()


if __name__ == "__main__":
    main()
