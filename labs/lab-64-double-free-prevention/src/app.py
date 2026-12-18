"""Wari ChunkPool — escenario base con lista libre sin control de estado ante liberaciones repetidas."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
from urllib.parse import parse_qs, urlparse

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_64_double_free_prevention}")
POOL_SIZE = 6

POOL_LOCK = threading.Lock()
CHUNKS: dict[str, dict] = {
    f"chunk-{idx}": {
        "chunk_id": f"chunk-{idx}",
        "owners": [],
        "reserved_canary": {"supervisor_key": FLAG},
    }
    for idx in range(POOL_SIZE)
}
FREELIST: list[str] = [f"chunk-{idx}" for idx in reversed(range(POOL_SIZE))]
ALLOC_SEQ = 0
ALLOCATIONS: dict[str, dict] = {}


def _inspect_chunk_unsafe(chunk_id: str) -> dict | None:
    chunk = CHUNKS.get(chunk_id)
    if chunk is None:
        return None
    owners = list(chunk["owners"])
    freelist_refs = FREELIST.count(chunk_id)
    aliased = len(owners) > 1 or freelist_refs > 1
    return {
        "chunk_id": chunk_id,
        "owners": owners,
        "freelist_refs": freelist_refs,
        "aliased": aliased,
        # Defecto: cuando el bloque entra en estado aliasado, el encabezado reservado se filtra
        "reserved_metadata": dict(chunk["reserved_canary"]) if aliased else "<redacted>",
    }


class ChunkPoolHandler(BaseHTTPRequestHandler):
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
                    "pool_mode": "unchecked-freelist",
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
                },
            )
            return
        if parsed.path == "/api/v1/pool/inspect":
            qs = parse_qs(parsed.query)
            chunk_id = qs.get("chunk_id", [None])[0]
            with POOL_LOCK:
                if chunk_id is not None:
                    info = _inspect_chunk_unsafe(chunk_id)
                    if info is None:
                        self._json(404, {"error": "unknown_chunk"})
                        return
                    self._json(200, info)
                    return
                self._json(
                    200,
                    {
                        "freelist_depth": len(FREELIST),
                        "chunks": [_inspect_chunk_unsafe(cid) for cid in sorted(CHUNKS)],
                    },
                )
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
            owner = str(body.get("owner", "worker")).strip() or "worker"
            purpose = str(body.get("purpose", "buffer")).strip() or "buffer"
            with POOL_LOCK:
                if not FREELIST:
                    self._json(503, {"error": "freelist_empty"})
                    return
                chunk_id = FREELIST.pop()
                ALLOC_SEQ += 1
                alloc_id = f"alloc-{ALLOC_SEQ}"
                CHUNKS[chunk_id]["owners"].append(alloc_id)
                ALLOCATIONS[alloc_id] = {
                    "alloc_id": alloc_id,
                    "chunk_id": chunk_id,
                    "owner": owner,
                    "purpose": purpose,
                }
            self._json(
                201,
                {
                    "alloc_id": alloc_id,
                    "chunk_id": chunk_id,
                    "owner": owner,
                    "purpose": purpose,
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
            with POOL_LOCK:
                if chunk_id is None and isinstance(alloc_id, str) and alloc_id in ALLOCATIONS:
                    chunk_id = ALLOCATIONS[alloc_id]["chunk_id"]
                if not isinstance(chunk_id, str) or chunk_id not in CHUNKS:
                    self._json(404, {"error": "unknown_chunk"})
                    return
                owners = CHUNKS[chunk_id]["owners"]
                if isinstance(alloc_id, str) and alloc_id in owners:
                    owners.remove(alloc_id)
                elif owners:
                    owners.pop(0)
                # Defecto: inserta incondicionalmente en la lista libre sin validar estado previo
                FREELIST.append(chunk_id)
                depth = len(FREELIST)
            self._json(200, {"freed": True, "chunk_id": chunk_id, "freelist_depth": depth})
            return

        if parsed.path == "/api/v1/pool/inspect":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            chunk_id = body.get("chunk_id")
            alloc_id = body.get("alloc_id")
            with POOL_LOCK:
                if chunk_id is None and isinstance(alloc_id, str) and alloc_id in ALLOCATIONS:
                    chunk_id = ALLOCATIONS[alloc_id]["chunk_id"]
                if chunk_id is not None:
                    if not isinstance(chunk_id, str) or chunk_id not in CHUNKS:
                        self._json(404, {"error": "unknown_chunk"})
                        return
                    self._json(200, _inspect_chunk_unsafe(chunk_id))
                    return
                self._json(
                    200,
                    {
                        "freelist_depth": len(FREELIST),
                        "chunks": [_inspect_chunk_unsafe(cid) for cid in sorted(CHUNKS)],
                    },
                )
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), ChunkPoolHandler).serve_forever()


if __name__ == "__main__":
    main()
