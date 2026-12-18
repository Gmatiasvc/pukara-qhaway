"""Ukhupi ArenaTracker — escenario base con reutilización de ranuras sin validación generacional."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
from urllib.parse import parse_qs, urlparse

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_63_allocator_lifecycle}")
NUM_SLOTS = 8

ARENA_LOCK = threading.Lock()
SLOTS: list[dict] = [
    {"slot_id": idx, "allocated": False, "owner": None, "data": None}
    for idx in range(NUM_SLOTS)
]
FREE_STACK: list[int] = list(reversed(range(NUM_SLOTS)))
CHECKPOINT_SEQ = 0


def _parse_slot_id(raw_handle: object, raw_slot_id: object) -> int | None:
    if isinstance(raw_slot_id, int) and not isinstance(raw_slot_id, bool):
        return raw_slot_id if 0 <= raw_slot_id < NUM_SLOTS else None
    if isinstance(raw_slot_id, str) and raw_slot_id.isdigit():
        idx = int(raw_slot_id)
        return idx if 0 <= idx < NUM_SLOTS else None
    if isinstance(raw_handle, str):
        text = raw_handle.strip()
        if text.startswith("slot-") and text[5:].isdigit():
            idx = int(text[5:])
            return idx if 0 <= idx < NUM_SLOTS else None
        if text.isdigit():
            idx = int(text)
            return idx if 0 <= idx < NUM_SLOTS else None
    return None


class ArenaTrackerHandler(BaseHTTPRequestHandler):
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
                    "service": "ukhupi-arenatracker",
                    "lifecycle_mode": "unversioned-slot-reuse",
                },
            )
            return
        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "ukhupi-arenatracker",
                    "endpoints": [
                        "/health",
                        "/api/v1/arena/alloc",
                        "/api/v1/arena/free",
                        "/api/v1/arena/checkpoint",
                        "/api/v1/arena/read",
                    ],
                    "num_slots": NUM_SLOTS,
                    "handle_format": "slot-<slot_id>",
                },
            )
            return
        if parsed.path == "/api/v1/arena/read":
            qs = parse_qs(parsed.query)
            raw_handle = qs.get("handle", [None])[0]
            raw_slot_id = qs.get("slot_id", [None])[0]
            slot_id = _parse_slot_id(raw_handle, raw_slot_id)
            if slot_id is None:
                self._json(400, {"error": "invalid_slot_reference"})
                return
            # Defecto: lee directamente por índice de ranura sin verificar generación ni estado activo
            with ARENA_LOCK:
                slot = dict(SLOTS[slot_id])
            self._json(
                200,
                {
                    "handle": f"slot-{slot_id}",
                    "slot_id": slot["slot_id"],
                    "allocated": slot["allocated"],
                    "owner": slot["owner"],
                    "data": slot["data"],
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        global CHECKPOINT_SEQ
        parsed = urlparse(self.path)
        if parsed.path == "/api/v1/arena/alloc":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            owner = str(body.get("owner", "tenant")).strip() or "tenant"
            data = str(body.get("data", ""))
            with ARENA_LOCK:
                if not FREE_STACK:
                    self._json(503, {"error": "arena_exhausted"})
                    return
                slot_id = FREE_STACK.pop()
                SLOTS[slot_id]["allocated"] = True
                SLOTS[slot_id]["owner"] = owner
                SLOTS[slot_id]["data"] = data
            self._json(
                201,
                {
                    "handle": f"slot-{slot_id}",
                    "slot_id": slot_id,
                    "owner": owner,
                },
            )
            return

        if parsed.path == "/api/v1/arena/free":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            slot_id = _parse_slot_id(body.get("handle"), body.get("slot_id"))
            if slot_id is None:
                self._json(400, {"error": "invalid_slot_reference"})
                return
            with ARENA_LOCK:
                slot = SLOTS[slot_id]
                if not slot["allocated"]:
                    self._json(409, {"error": "slot_not_allocated"})
                    return
                # Defecto: marca como libre y reencola sin limpiar memoria ni invalidar referencias previas
                slot["allocated"] = False
                FREE_STACK.append(slot_id)
            self._json(200, {"freed": True, "slot_id": slot_id, "wiped": False})
            return

        if parsed.path == "/api/v1/arena/checkpoint":
            with ARENA_LOCK:
                if not FREE_STACK:
                    self._json(503, {"error": "arena_exhausted"})
                    return
                slot_id = FREE_STACK.pop()
                CHECKPOINT_SEQ += 1
                chk_id = f"chk-{CHECKPOINT_SEQ:04d}"
                SLOTS[slot_id]["allocated"] = True
                SLOTS[slot_id]["owner"] = "ukhupi-kernel"
                SLOTS[slot_id]["data"] = f"audit_seal:{FLAG}"
            self._json(201, {"checkpoint_id": chk_id, "stored": True})
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), ArenaTrackerHandler).serve_forever()


if __name__ == "__main__":
    main()
