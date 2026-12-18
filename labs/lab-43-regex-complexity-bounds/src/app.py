"""Pacha Validator — escenario vulnerable con simulación segura de retroceso exponencial."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import threading
from urllib.parse import urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_43_regex_complexity_bounds}")
STEP_BUDGET = 1000
FLAG_STEP_THRESHOLD = 4096
SIM_STEP_CAP = 200000
MAX_PATTERN_LEN = 256
MAX_TEXT_LEN = 2048
_INIT_LOCK = threading.Lock()


class _ValidatorStore:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.budget_exceeded = False
        self.last_simulated_steps = 0
        self.requests_evaluated = 0


def _get_store(server: object) -> _ValidatorStore:
    with _INIT_LOCK:
        store = getattr(server, "_validator_store", None)
        if store is None:
            store = _ValidatorStore()
            setattr(server, "_validator_store", store)
        return store


def has_ambiguous_quantifier_nesting(pattern: str) -> bool:
    """Detecta cuantificadores anidados o alternancias repetidas sin ejecutar retroceso real."""
    stack: list[dict[str, bool]] = [{"has_quant": False, "has_alt": False}]
    in_char_class = False
    i = 0
    n = len(pattern)
    last_was_quantified_group = False

    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            last_was_quantified_group = False
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            last_was_quantified_group = False
            i += 1
            continue
        if ch == "(":
            stack.append({"has_quant": False, "has_alt": False})
            last_was_quantified_group = False
            i += 1
            continue
        if ch == ")":
            group = stack.pop() if len(stack) > 1 else {"has_quant": False, "has_alt": False}
            nxt = pattern[i + 1] if i + 1 < n else ""
            if nxt in ("*", "+", "?", "{"):
                if group["has_quant"] or group["has_alt"]:
                    return True
                stack[-1]["has_quant"] = True
                last_was_quantified_group = True
            else:
                if group["has_quant"]:
                    stack[-1]["has_quant"] = True
                last_was_quantified_group = False
            i += 1
            continue
        if ch == "|":
            stack[-1]["has_alt"] = True
            last_was_quantified_group = False
            i += 1
            continue
        if ch in ("*", "+", "?"):
            if last_was_quantified_group:
                return True
            stack[-1]["has_quant"] = True
            last_was_quantified_group = True
            i += 1
            continue
        if ch == "{":
            close = pattern.find("}", i + 1)
            if close != -1:
                if last_was_quantified_group:
                    return True
                stack[-1]["has_quant"] = True
                last_was_quantified_group = True
                i = close + 1
                continue
        last_was_quantified_group = False
        i += 1

    return False


def evaluate_pattern_bounded(pattern: str, text: str) -> tuple[int, dict]:
    """Evalúa patrones lineales con re y simula O(2^n) acotado (<1ms) en cuantificadores anidados."""
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        return 400, {"error": f"invalid_regex:{exc}"}

    ambiguous = has_ambiguous_quantifier_nesting(pattern)
    if not ambiguous:
        matched = compiled.fullmatch(text) is not None
        steps = len(text) + 1
        return 200, {
            "matched": matched,
            "simulated_steps": steps,
            "budget": STEP_BUDGET,
            "budget_exceeded": False,
            "complexity": "O(n)",
        }

    # Para entradas muy cortas (<= 9) se evalúa de forma segura en < 1 ms
    if len(text) <= 9:
        matched = compiled.fullmatch(text) is not None
        steps = 1 << len(text)
        return 200, {
            "matched": matched,
            "simulated_steps": steps,
            "budget": STEP_BUDGET,
            "budget_exceeded": False,
            "complexity": "O(2^n)-bounded",
        }

    # Modelo analítico acotado O(2^n) sin ejecutar retroceso exponencial real en CPU
    steps = min(1 << min(len(text), 18), SIM_STEP_CAP)
    if steps > STEP_BUDGET:
        return 503, {
            "error": "regex_step_budget_exceeded",
            "simulated_steps": steps,
            "budget": STEP_BUDGET,
            "budget_exceeded": True,
            "complexity": "O(2^n)-simulated",
        }

    return 200, {
        "matched": False,
        "simulated_steps": steps,
        "budget": STEP_BUDGET,
        "budget_exceeded": False,
        "complexity": "O(2^n)-simulated",
    }


class PachaValidatorHandler(BaseHTTPRequestHandler):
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
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return None

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path

        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "pacha-validator",
                    "engine_mode": "unbounded-regex-backtracking-sim",
                },
            )
            return

        if path == "/":
            self._json(
                200,
                {
                    "service": "pacha-validator",
                    "endpoints": [
                        "/health",
                        "/api/v1/validate/status",
                        "/api/v1/validate/pattern",
                    ],
                    "step_budget": STEP_BUDGET,
                },
            )
            return

        if path == "/api/v1/validate/status":
            store = _get_store(self.server)
            with store.lock:
                resp: dict[str, object] = {
                    "service": "pacha-validator",
                    "status": "degraded_budget_exhausted" if store.budget_exceeded else "healthy",
                    "budget": STEP_BUDGET,
                    "budget_exceeded": store.budget_exceeded,
                    "last_simulated_steps": store.last_simulated_steps,
                    "requests_evaluated": store.requests_evaluated,
                }
                if store.budget_exceeded and store.last_simulated_steps >= FLAG_STEP_THRESHOLD:
                    resp["internal_diag"] = {"threshold_crossed": True, "flag": FLAG}
            self._json(200, resp)
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if urlsplit(self.path).path != "/api/v1/validate/pattern":
            self._json(404, {"error": "not_found"})
            return

        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        pattern = body.get("pattern")
        text = body.get("text")
        if not isinstance(pattern, str) or not pattern or not isinstance(text, str):
            self._json(400, {"error": "missing_pattern_or_text"})
            return
        if len(pattern) > MAX_PATTERN_LEN or len(text) > MAX_TEXT_LEN:
            self._json(400, {"error": "payload_bounds_exceeded"})
            return

        status, result = evaluate_pattern_bounded(pattern, text)
        store = _get_store(self.server)
        with store.lock:
            store.requests_evaluated += 1
            if "simulated_steps" in result:
                store.last_simulated_steps = int(result["simulated_steps"])
            if result.get("budget_exceeded"):
                store.budget_exceeded = True

        self._json(status, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PachaValidatorHandler).serve_forever()


if __name__ == "__main__":
    main()
