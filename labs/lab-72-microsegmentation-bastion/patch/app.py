"""Puriy NetMatrix endurecido — matriz default-deny por zona/puerto y MFA en bastión."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import time

ZONES = {"DMZ", "APP", "BASTION", "CORE_DB"}
MFA_SECRET = os.environ.get(
    "PURIY_BASTION_MFA_KEY", "pq_demo_puriy_bastion_mfa_2026_v1"
).encode("utf-8")
OPERATOR_RE = re.compile(r"^[a-zA-Z0-9_-]{3,32}$")

ALLOWED_MATRIX: dict[tuple[str, str], dict] = {
    ("DMZ", "APP"): {"ports": frozenset({443, 8080}), "requires_mfa": False},
    ("APP", "CORE_DB"): {"ports": frozenset({5432}), "requires_mfa": False},
    ("BASTION", "APP"): {"ports": frozenset({22}), "requires_mfa": True},
    ("BASTION", "CORE_DB"): {"ports": frozenset({22, 5432}), "requires_mfa": True},
}


def issue_bastion_mfa_token(operator: str, ttl_seconds: int = 300, now: int | None = None) -> str:
    """Emite un token MFA firmado con HMAC-SHA256 y expiración acotada para sesiones bastión."""
    if not isinstance(operator, str) or not OPERATOR_RE.fullmatch(operator):
        raise ValueError("invalid_operator")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not (1 <= ttl_seconds <= 900):
        raise ValueError("invalid_ttl")
    ts = int(time.time()) if now is None else now
    exp = ts + ttl_seconds
    payload = f"{operator}:{exp}".encode("utf-8")
    sig = hmac.new(MFA_SECRET, payload, hashlib.sha256).hexdigest()
    return f"{operator}:{exp}:{sig}"


def verify_bastion_mfa_token(token: object, now: int | None = None) -> tuple[bool, str]:
    """Verifica firma HMAC-SHA256 y vigencia temporal del token MFA del bastión."""
    if not isinstance(token, str) or not token:
        return False, "mfa_token_required"
    parts = token.split(":")
    if len(parts) != 3:
        return False, "invalid_mfa_token_format"
    operator, exp_raw, sig = parts
    if not OPERATOR_RE.fullmatch(operator):
        return False, "invalid_mfa_operator"
    try:
        exp = int(exp_raw)
    except ValueError:
        return False, "invalid_mfa_expiration"

    expected_sig = hmac.new(MFA_SECRET, f"{operator}:{exp}".encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig.lower(), expected_sig):
        return False, "invalid_mfa_signature"

    ts = int(time.time()) if now is None else now
    if exp <= ts:
        return False, "expired_mfa_token"
    return True, operator


def evaluate_route(body: dict, now: int | None = None) -> dict:
    """Evalúa un flujo de red aplicando política default-deny sobre matriz, puerto y MFA."""
    src = body.get("source_zone")
    dst = body.get("target_zone")
    port = body.get("port")

    if not isinstance(src, str) or not isinstance(dst, str):
        raise ValueError("missing_zones")
    source_zone = src.strip().upper()
    target_zone = dst.strip().upper()
    if source_zone not in ZONES or target_zone not in ZONES:
        raise ValueError("unknown_zone")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError("invalid_port")

    rule = ALLOWED_MATRIX.get((source_zone, target_zone))
    if rule is None:
        raise PermissionError("route_denied_by_default_deny_matrix")
    if port not in rule["ports"]:
        raise PermissionError("port_denied_by_matrix")

    verified_operator: str | None = None
    if rule["requires_mfa"]:
        ok, detail = verify_bastion_mfa_token(body.get("mfa_token"), now=now)
        if not ok:
            raise PermissionError(detail)
        verified_operator = detail

    return {
        "allowed": True,
        "source_zone": source_zone,
        "target_zone": target_zone,
        "port": port,
        "mfa_verified": rule["requires_mfa"],
        "bastion_operator": verified_operator,
        "route_policy": "default-deny-bastion-mfa",
    }


def serialized_matrix() -> list[dict]:
    """Devuelve una representación legible de la matriz permitida para introspección."""
    return [
        {
            "source_zone": src,
            "target_zone": dst,
            "ports": sorted(rule["ports"]),
            "requires_mfa": rule["requires_mfa"],
        }
        for (src, dst), rule in sorted(ALLOWED_MATRIX.items())
    ]


class PatchedPuriyNetMatrixHandler(BaseHTTPRequestHandler):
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
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "puriy-netmatrix",
                    "segmentation_mode": "default-deny-bastion-mfa",
                },
            )
            return
        if self.path in ("/", "/api/v1/network/zones"):
            self._json(
                200,
                {
                    "service": "puriy-netmatrix",
                    "endpoints": ["/health", "/api/v1/network/zones", "/api/v1/network/route"],
                    "zones": sorted(ZONES),
                    "default_policy": "deny",
                    "allowed_matrix": serialized_matrix(),
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/network/route":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            decision = evaluate_route(body)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        except PermissionError as exc:
            self._json(403, {"allowed": False, "error": str(exc)})
            return
        self._json(200, decision)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedPuriyNetMatrixHandler).serve_forever()


if __name__ == "__main__":
    main()
