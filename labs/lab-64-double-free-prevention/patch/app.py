"""Wari ChunkPool endurecido — máquina de estados ALLOCATED/QUARANTINED/FREED con threading.Lock."""

from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from urllib.parse import parse_qs, urlparse

STATE_ALLOCATED = "ALLOCATED"
STATE_QUARANTINED = "QUARANTINED"
STATE_FREED = "FREED"
VALID_STATES = {STATE_ALLOCATED, STATE_QUARANTINED, STATE_FREED}

POOL_SIZE = 6
QUARANTINE_DEPTH = 1
MAX_FIELD_LEN = 64

POOL_LOCK = threading.Lock()
CHUNKS: dict[str, dict] = {
    f"chunk-{idx}": {
        "chunk_id": f"chunk-{idx}",
        "state": STATE_FREED,
        "alloc_id": None,
        "owner": None,
        "purpose": None,
    }
    for idx in range(POOL_SIZE)
}
FREELIST: deque[str] = deque(f"chunk-{idx}" for idx in range(POOL_SIZE))
QUARANTINE: deque[str] = deque()
ALLOC_SEQ = 0


def _drain_quarantine_one() -> None:
    """Transiciona el bloque más antiguo en cuarentena hacia FREED e ingresa a FREELIST sin duplicados."""
    chunk_id = QUARANTINE.popleft()
    chunk = CHUNKS[chunk_id]
    if chunk["state"] != STATE_QUARANTINED:
        raise RuntimeError("quarantine_state_invariant_violation")
    if chunk_id in FREELIST:
        raise RuntimeError("freelist_alias_invariant_violation")
    chunk["state"] = STATE_FREED
    FREELIST.append(chunk_id)


def _inspect_chunk_safe(chunk_id: str) -> dict:
    chunk = CHUNKS[chunk_id]
    return {
        "chunk_id": chunk_id,
        "state": chunk["state"],
        "alloc_id": chunk["alloc_id"],
        "owner": chunk["owner"],
        "aliased": False,
        "in_freelist": chunk_id in FREELIST,
    }


def _pool_invariants_summary() -> dict:
    freelist_items = list(FREELIST)
    quarantine_items = list(QUARANTINE)
    return {
        "freelist_depth": len(freelist_items),
        "freelist_unique": len(freelist_items) == len(set(freelist_items)),
        "quarantine_depth": len(quarantine_items),
        "aliased": False,
        "chunks": [_inspect_chunk_safe(cid) for cid in sorted(CHUNKS)],
    }


class PatchedChunkPoolHandler(BaseHTTPRequestHandler):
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
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "wari-chunkpool",
                    "pool_mode": "state-machine-quarantine-guard",
                },
            )
            return
        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "wari-chunkpool",
                    "endpoints": [
                        "/health",
                        "/api/v1/pool/alloc",
                        "/api/v1/pool/free",
                        "/api/v1/pool/inspect",
                    ],
                    "pool_size": POOL_SIZE,
                    "states": sorted(VALID_STATES),
                },
            )
            return
        if parsed.path == "/api/v1/pool/inspect":
            qs = parse_qs(parsed.query)
            chunk_id = qs.get("chunk_id", [None])[0]
            with POOL_LOCK:
                if chunk_id is not None:
                    if chunk_id not in CHUNKS:
                        self._json(404, {"error": "unknown_chunk"})
                        return
                    self._json(200, _inspect_chunk_safe(chunk_id))
                    return
                self._json(200, _pool_invariants_summary())
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        global ALLOC_SEQ
        parsed = urlparse(self.path)
        if parsed.path == "/api/v1/pool/alloc":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            owner = body.get("owner", "worker")
            purpose = body.get("purpose", "buffer")
            if not isinstance(owner, str) or not owner.strip() or len(owner.strip()) > MAX_FIELD_LEN:
                self._json(400, {"error": "invalid_owner"})
                return
            if not isinstance(purpose, str) or not purpose.strip() or len(purpose.strip()) > MAX_FIELD_LEN:
                self._json(400, {"error": "invalid_purpose"})
                return
            clean_owner = owner.strip()
            clean_purpose = purpose.strip()

            with POOL_LOCK:
                if not FREELIST and QUARANTINE:
                    _drain_quarantine_one()
                if not FREELIST:
                    self._json(503, {"error": "pool_exhausted"})
                    return
                chunk_id = FREELIST.popleft()
                chunk = CHUNKS[chunk_id]
                if chunk["state"] != STATE_FREED or chunk_id in FREELIST or chunk_id in QUARANTINE:
                    self._json(409, {"error": "pool_state_conflict"})
                    return
                ALLOC_SEQ += 1
                alloc_id = f"alloc-{ALLOC_SEQ}"
                chunk["state"] = STATE_ALLOCATED
                chunk["alloc_id"] = alloc_id
                chunk["owner"] = clean_owner
                chunk["purpose"] = clean_purpose
            self._json(
                201,
                {
                    "alloc_id": alloc_id,
                    "chunk_id": chunk_id,
                    "state": STATE_ALLOCATED,
                    "owner": clean_owner,
                    "purpose": clean_purpose,
                },
            )
            return

        if parsed.path == "/api/v1/pool/free":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            chunk_id = body.get("chunk_id")
            alloc_id = body.get("alloc_id")
            if not isinstance(chunk_id, str) or chunk_id not in CHUNKS:
                self._json(404, {"error": "unknown_chunk"})
                return
            if alloc_id is not None and not isinstance(alloc_id, str):
                self._json(400, {"error": "invalid_alloc_id"})
                return

            with POOL_LOCK:
                chunk = CHUNKS[chunk_id]
                if chunk["state"] != STATE_ALLOCATED:
                    self._json(
                        409,
                        {
                            "error": "double_free_or_unallocated_chunk",
                            "chunk_id": chunk_id,
                            "state": chunk["state"],
                        },
                    )
                    return
                if alloc_id is not None and alloc_id != chunk["alloc_id"]:
                    self._json(409, {"error": "alloc_id_mismatch", "chunk_id": chunk_id})
                    return
                if chunk_id in FREELIST or chunk_id in QUARANTINE:
                    self._json(409, {"error": "pool_state_conflict"})
                    return

                chunk["alloc_id"] = None
                chunk["owner"] = None
                chunk["purpose"] = None
                chunk["state"] = STATE_QUARANTINED
                QUARANTINE.append(chunk_id)
                while len(QUARANTINE) > QUARANTINE_DEPTH:
                    _drain_quarantine_one()
                current_state = chunk["state"]
            self._json(200, {"freed": True, "chunk_id": chunk_id, "state": current_state})
            return

        if parsed.path == "/api/v1/pool/inspect":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            chunk_id = body.get("chunk_id")
            with POOL_LOCK:
                if chunk_id is not None:
                    if not isinstance(chunk_id, str) or chunk_id not in CHUNKS:
                        self._json(404, {"error": "unknown_chunk"})
                        return
                    self._json(200, _inspect_chunk_safe(chunk_id))
                    return
                self._json(200, _pool_invariants_summary())
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedChunkPoolHandler).serve_forever()


if __name__ == "__main__":
    main()
