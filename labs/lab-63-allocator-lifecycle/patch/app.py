"""Ukhupi ArenaTracker endurecido — manejadores generacionales, borrado determinista y HTTP 410."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from urllib.parse import parse_qs, urlparse

NUM_SLOTS = 8
MAX_OWNER_LEN = 64
MAX_DATA_LEN = 512

ARENA_LOCK = threading.Lock()
SLOTS: list[dict] = [
    {
        "slot_id": idx,
        "generation": 1,
        "allocated": False,
        "internal_only": False,
        "owner": None,
        "data": None,
    }
    for idx in range(NUM_SLOTS)
]
FREE_STACK: list[int] = list(reversed(range(NUM_SLOTS)))
CHECKPOINT_SEQ = 0


def parse_generational_handle(
    raw_handle: object, raw_slot_id: object, raw_generation: object
) -> tuple[int, int]:
    """Parsea y valida un manejador generacional (slot_id, generation)."""
    slot_id: int | None = None
    generation: int | None = None

    if raw_handle is not None:
        if not isinstance(raw_handle, str):
            raise ValueError("invalid_handle_format")
        parts = raw_handle.strip().split(":")
        if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
            raise ValueError("invalid_handle_format")
        slot_id = int(parts[0])
        generation = int(parts[1])
    else:
        if isinstance(raw_slot_id, bool) or isinstance(raw_generation, bool):
            raise ValueError("invalid_handle_format")
        if isinstance(raw_slot_id, int) and isinstance(raw_generation, int):
            slot_id, generation = raw_slot_id, raw_generation
        elif (
            isinstance(raw_slot_id, str)
            and raw_slot_id.isdigit()
            and isinstance(raw_generation, str)
            and raw_generation.isdigit()
        ):
            slot_id, generation = int(raw_slot_id), int(raw_generation)
        else:
            raise ValueError("invalid_handle_format")

    if slot_id is None or generation is None or not (0 <= slot_id < NUM_SLOTS) or generation < 1:
        raise ValueError("handle_out_of_range")
    return slot_id, generation


def deterministic_wipe_slot(slot: dict) -> None:
    """Sobrescribe determinísticamente el contenido de la ranura antes de liberarla."""
    if isinstance(slot["data"], str):
        # Borrado determinista del búfer lógico previo antes de desvincular la referencia
        slot["data"] = "\x00" * len(slot["data"])
    slot["data"] = None
    slot["owner"] = None
    slot["internal_only"] = False
    slot["allocated"] = False


class PatchedArenaTrackerHandler(BaseHTTPRequestHandler):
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
                    "lifecycle_mode": "generational-wipe-guard",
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
                    "handle_format": "<slot_id>:<generation>",
                },
            )
            return
        if parsed.path == "/api/v1/arena/read":
            qs = parse_qs(parsed.query)
            try:
                slot_id, generation = parse_generational_handle(
                    qs.get("handle", [None])[0],
                    qs.get("slot_id", [None])[0],
                    qs.get("generation", [None])[0],
                )
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
                return

            with ARENA_LOCK:
                slot = SLOTS[slot_id]
                if generation != slot["generation"]:
                    self._json(
                        410,
                        {
                            "error": "stale_generation_handle",
                            "slot_id": slot_id,
                            "requested_generation": generation,
                            "current_generation": slot["generation"],
                        },
                    )
                    return
                if not slot["allocated"]:
                    self._json(410, {"error": "slot_not_allocated", "slot_id": slot_id})
                    return
                if slot["internal_only"]:
                    self._json(403, {"error": "internal_slot_restricted"})
                    return
                payload = {
                    "handle": f"{slot_id}:{generation}",
                    "slot_id": slot_id,
                    "generation": generation,
                    "owner": slot["owner"],
                    "data": slot["data"],
                }
            self._json(200, payload)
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
            owner = body.get("owner")
            data = body.get("data", "")
            if not isinstance(owner, str) or not owner.strip() or len(owner.strip()) > MAX_OWNER_LEN:
                self._json(400, {"error": "invalid_owner"})
                return
            if not isinstance(data, str) or len(data) > MAX_DATA_LEN:
                self._json(400, {"error": "invalid_data"})
                return
            clean_owner = owner.strip()
            with ARENA_LOCK:
                if not FREE_STACK:
                    self._json(503, {"error": "arena_exhausted"})
                    return
                slot_id = FREE_STACK.pop()
                slot = SLOTS[slot_id]
                slot["allocated"] = True
                slot["internal_only"] = False
                slot["owner"] = clean_owner
                slot["data"] = data
                gen = slot["generation"]
            self._json(
                201,
                {
                    "handle": f"{slot_id}:{gen}",
                    "slot_id": slot_id,
                    "generation": gen,
                    "owner": clean_owner,
                },
            )
            return

        if parsed.path == "/api/v1/arena/free":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            try:
                slot_id, generation = parse_generational_handle(
                    body.get("handle"),
                    body.get("slot_id"),
                    body.get("generation"),
                )
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
                return

            with ARENA_LOCK:
                slot = SLOTS[slot_id]
                if generation != slot["generation"]:
                    self._json(
                        410,
                        {
                            "error": "stale_generation_handle",
                            "slot_id": slot_id,
                            "requested_generation": generation,
                            "current_generation": slot["generation"],
                        },
                    )
                    return
                if not slot["allocated"]:
                    self._json(409, {"error": "slot_not_allocated"})
                    return
                if slot["internal_only"]:
                    self._json(403, {"error": "internal_slot_restricted"})
                    return
                deterministic_wipe_slot(slot)
                slot["generation"] += 1
                next_gen = slot["generation"]
                FREE_STACK.append(slot_id)
            self._json(
                200,
                {
                    "freed": True,
                    "slot_id": slot_id,
                    "wiped": True,
                    "next_generation": next_gen,
                },
            )
            return

        if parsed.path == "/api/v1/arena/checkpoint":
            with ARENA_LOCK:
                if not FREE_STACK:
                    self._json(503, {"error": "arena_exhausted"})
                    return
                slot_id = FREE_STACK.pop()
                CHECKPOINT_SEQ += 1
                chk_id = f"chk-{CHECKPOINT_SEQ:04d}"
                slot = SLOTS[slot_id]
                slot["allocated"] = True
                slot["internal_only"] = True
                slot["owner"] = "ukhupi-kernel"
                slot["data"] = "audit_seal:sealed_ok"
            self._json(201, {"checkpoint_id": chk_id, "stored": True})
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedArenaTrackerHandler).serve_forever()


if __name__ == "__main__":
    main()
