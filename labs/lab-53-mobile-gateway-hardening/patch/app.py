"""Tambo MobileBFF endurecido — atestación firmada sobre nonce y limitador de tasa deslizante."""

from collections import defaultdict, deque
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import threading
import time

RATE_LIMIT_PER_WINDOW = 5
RATE_LIMIT_WINDOW_SECONDS = 60
CHALLENGE_TTL_SECONDS = 60
ALLOWED_APP_ID = "pe.apaychay.mobile"
ALLOWED_VERDICTS = frozenset({"MEETS_DEVICE_INTEGRITY", "MEETS_STRONG_INTEGRITY"})

_ATTESTATION_KEY = hashlib.sha256(
    os.environ.get("TAMBO_ATTESTATION_KEY", "pq_demo_tambo_device_attestation_2026").encode("utf-8")
).digest()
_INIT_LOCK = threading.Lock()


class SlidingWindowLimiter:
    """Limitador de tasa por ventana deslizante seguro para concurrencia."""

    def __init__(self, limit: int = RATE_LIMIT_PER_WINDOW, window_seconds: int = RATE_LIMIT_WINDOW_SECONDS) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, *, now: float | None = None) -> tuple[bool, int]:
        ts = time.monotonic() if now is None else now
        cutoff = ts - self.window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.limit:
                retry_after = max(1, int((bucket[0] + self.window_seconds) - ts) + 1)
                return False, retry_after
            bucket.append(ts)
            return True, self.limit - len(bucket)


class _GatewayState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.challenges: dict[str, dict] = {}
        self.endpoint_limiter = SlidingWindowLimiter(RATE_LIMIT_PER_WINDOW, RATE_LIMIT_WINDOW_SECONDS)
        self.challenge_limiter = SlidingWindowLimiter(RATE_LIMIT_PER_WINDOW * 2, RATE_LIMIT_WINDOW_SECONDS)


def _get_state(server: object) -> _GatewayState:
    with _INIT_LOCK:
        state = getattr(server, "_gateway_state", None)
        if state is None:
            state = _GatewayState()
            setattr(server, "_gateway_state", state)
        return state


def sign_device_attestation(
    nonce: str,
    device_id: str,
    *,
    verdict: str = "MEETS_DEVICE_INTEGRITY",
    app_id: str = ALLOWED_APP_ID,
) -> dict:
    """Genera un veredicto de atestación firmado con HMAC-SHA256 sobre el nonce del servidor."""
    message = f"{nonce}|{device_id}|{app_id}|{verdict}".encode("utf-8")
    signature = hmac.new(_ATTESTATION_KEY, message, hashlib.sha256).hexdigest()
    return {
        "nonce": nonce,
        "device_id": device_id,
        "app_id": app_id,
        "verdict": verdict,
        "signature": signature,
    }


def verify_device_attestation(
    state: _GatewayState,
    attestation: object,
    *,
    now: float | None = None,
) -> tuple[bool, str]:
    """Valida nonce emitido por servidor, un solo uso, veredicto y firma HMAC constante."""
    if not isinstance(attestation, dict):
        return False, "signed_attestation_required"

    nonce = attestation.get("nonce")
    device_id = attestation.get("device_id")
    app_id = attestation.get("app_id")
    verdict = attestation.get("verdict")
    signature = attestation.get("signature")
    if not all(isinstance(v, str) and v for v in (nonce, device_id, app_id, verdict, signature)):
        return False, "malformed_attestation_fields"

    if app_id != ALLOWED_APP_ID:
        return False, "unexpected_app_id"
    if verdict not in ALLOWED_VERDICTS:
        return False, "insufficient_integrity_verdict"

    ts = time.time() if now is None else now
    message = f"{nonce}|{device_id}|{app_id}|{verdict}".encode("utf-8")
    expected_sig = hmac.new(_ATTESTATION_KEY, message, hashlib.sha256).hexdigest()

    with state.lock:
        challenge = state.challenges.get(nonce)
        if challenge is None:
            return False, "unknown_challenge_nonce"
        if challenge["used"]:
            return False, "nonce_already_consumed"
        if challenge["expires_at"] <= ts:
            return False, "challenge_nonce_expired"
        if challenge["device_id"] != device_id:
            return False, "device_id_mismatch"
        if not hmac.compare_digest(expected_sig, signature):
            return False, "invalid_attestation_signature"
        challenge["used"] = True

    return True, "ok"


class PatchedTamboMobileBffHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict, extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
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

    def _enforce_rate_limit(self, limiter: SlidingWindowLimiter, bucket_name: str) -> tuple[bool, int]:
        client_ip = self.client_address[0]
        allowed, value = limiter.allow(f"{client_ip}:{bucket_name}")
        if not allowed:
            self._json(
                429,
                {
                    "error": "rate_limit_exceeded",
                    "limit": limiter.limit,
                    "window_seconds": limiter.window_seconds,
                    "retry_after_seconds": value,
                },
                extra_headers={"Retry-After": str(value)},
            )
            return False, 0
        return True, value

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "tambo-mobile-bff",
                    "gateway_mode": "signed-attestation-sliding-ratelimit",
                    "rate_limit_per_window": RATE_LIMIT_PER_WINDOW,
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "tambo-mobile-bff",
                    "endpoints": [
                        "/health",
                        "/api/v1/bff/challenge",
                        "/api/v1/bff/telemetry",
                        "/api/v1/bff/payouts",
                    ],
                    "attestation_required": True,
                    "rate_limit_per_window": RATE_LIMIT_PER_WINDOW,
                    "rate_limit_window_seconds": RATE_LIMIT_WINDOW_SECONDS,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        state = _get_state(self.server)

        if self.path == "/api/v1/bff/challenge":
            ok_rl, _ = self._enforce_rate_limit(state.challenge_limiter, "challenge")
            if not ok_rl:
                return
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            device_id = body.get("device_id")
            if not isinstance(device_id, str) or not device_id.strip() or len(device_id.strip()) > 64:
                self._json(400, {"error": "invalid_device_id"})
                return
            clean_device = device_id.strip()
            nonce = secrets.token_urlsafe(24)
            with state.lock:
                state.challenges[nonce] = {
                    "device_id": clean_device,
                    "expires_at": time.time() + CHALLENGE_TTL_SECONDS,
                    "used": False,
                }
            self._json(
                200,
                {
                    "nonce": nonce,
                    "device_id": clean_device,
                    "expires_in": CHALLENGE_TTL_SECONDS,
                    "algorithm": "HMAC-SHA256",
                },
            )
            return

        if self.path == "/api/v1/bff/telemetry":
            ok_rl, remaining = self._enforce_rate_limit(state.endpoint_limiter, "telemetry")
            if not ok_rl:
                return
            if self.headers.get("X-Device-Integrity") is not None:
                self._json(403, {"error": "unsigned_integrity_header_rejected"})
                return
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            device_id = body.get("device_id")
            event = body.get("event")
            if not isinstance(device_id, str) or not device_id.strip():
                self._json(400, {"error": "invalid_device_id"})
                return
            if not isinstance(event, str) or not event.strip():
                self._json(400, {"error": "invalid_event"})
                return
            self._json(
                200,
                {
                    "accepted": True,
                    "device_id": device_id.strip(),
                    "event": event.strip(),
                    "remaining_quota": remaining,
                },
            )
            return

        if self.path == "/api/v1/bff/payouts":
            ok_rl, remaining = self._enforce_rate_limit(state.endpoint_limiter, "payouts")
            if not ok_rl:
                return
            if self.headers.get("X-Device-Integrity") is not None:
                self._json(403, {"error": "unsigned_integrity_header_rejected"})
                return
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return

            attestation = body.get("attestation")
            ok_att, reason = verify_device_attestation(state, attestation)
            if not ok_att:
                self._json(403, {"error": reason})
                return

            amount = body.get("amount")
            recipient = body.get("recipient")
            if isinstance(amount, bool) or not isinstance(amount, (int, float)) or amount <= 0 or amount > 10000:
                self._json(400, {"error": "invalid_payout_amount"})
                return
            if not isinstance(recipient, str) or not recipient.strip() or len(recipient.strip()) > 64:
                self._json(400, {"error": "invalid_recipient"})
                return

            self._json(
                200,
                {
                    "status": "approved",
                    "attested_device_id": attestation["device_id"],
                    "verdict": attestation["verdict"],
                    "amount": amount,
                    "recipient": recipient.strip(),
                    "remaining_quota": remaining,
                },
            )
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedTamboMobileBffHandler).serve_forever()


if __name__ == "__main__":
    main()
