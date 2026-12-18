"""Tinkiy DNSValidator endurecido — validación HMAC-SHA256 de RRSIG y vigencia temporal."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import time

TRUST_ANCHOR_ZONE = "tinkiy.local"
TRUST_ANCHOR_KEY_TAG = 4242
DEFAULT_TTL = 300
MAX_TTL = 86400
TRUST_ANCHOR_KEY = os.environ.get(
    "TINKIY_DNSSEC_TRUST_ANCHOR_KEY", "pq_demo_tinkiy_dnssec_trust_anchor_2026_v1"
).encode("utf-8")
TRUST_ANCHOR = {
    "zone": TRUST_ANCHOR_ZONE,
    "key_tag": TRUST_ANCHOR_KEY_TAG,
    "algorithm": "HMAC-SHA256-RRSET",
}
QNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")


def sign_rrset(
    qname: str,
    rdata: str,
    key_tag: int = TRUST_ANCHOR_KEY_TAG,
    ttl: int = DEFAULT_TTL,
    now: int | None = None,
) -> str:
    """Firma un RRset canónico (qname, rdata, key_tag, ttl) con ventana temporal explícita."""
    if not isinstance(qname, str) or not qname.strip():
        raise ValueError("invalid_qname")
    if not isinstance(rdata, str) or not rdata.strip():
        raise ValueError("invalid_rdata")
    if isinstance(key_tag, bool) or not isinstance(key_tag, int) or key_tag <= 0:
        raise ValueError("invalid_key_tag")
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not (1 <= ttl <= MAX_TTL):
        raise ValueError("invalid_ttl")

    norm_qname = qname.strip().lower().rstrip(".")
    norm_rdata = rdata.strip()
    inception = int(time.time()) if now is None else now
    expiration = inception + ttl
    payload = f"{norm_qname}|{norm_rdata}|{key_tag}|{ttl}|{inception}|{expiration}".encode("utf-8")
    mac = hmac.new(TRUST_ANCHOR_KEY, payload, hashlib.sha256).hexdigest()
    return f"{inception}:{expiration}:{mac}"


def verify_rrset_response(body: dict, now: int | None = None) -> dict:
    """Exige firma HMAC-SHA256 válida sobre (qname, rdata, key_tag, ttl) y vigencia temporal."""
    raw_qname = body.get("qname")
    raw_rdata = body.get("rdata")
    if not isinstance(raw_qname, str) or not isinstance(raw_rdata, str):
        raise ValueError("missing_rrset_fields")
    if any(ch in raw_qname or ch in raw_rdata for ch in ("\x00", "\r", "\n")):
        raise ValueError("disallowed_control_characters")

    qname = raw_qname.strip().lower().rstrip(".")
    rdata = raw_rdata.strip()
    if not qname or len(qname) > 253 or not QNAME_RE.fullmatch(qname):
        raise ValueError("invalid_qname")
    if not rdata or len(rdata) > 512:
        raise ValueError("invalid_rdata")

    ttl = body.get("ttl", DEFAULT_TTL)
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not (1 <= ttl <= MAX_TTL):
        raise ValueError("invalid_ttl")

    if qname != TRUST_ANCHOR_ZONE and not qname.endswith(f".{TRUST_ANCHOR_ZONE}"):
        raise PermissionError("untrusted_zone_no_anchor")

    key_tag = body.get("key_tag")
    if key_tag is None:
        raise PermissionError("missing_key_tag")
    if isinstance(key_tag, bool) or not isinstance(key_tag, int) or key_tag <= 0:
        raise ValueError("invalid_key_tag")
    if key_tag != TRUST_ANCHOR_KEY_TAG:
        raise PermissionError("unknown_trust_anchor_key_tag")

    rrsig = body.get("rrsig")
    if not isinstance(rrsig, str) or not rrsig.strip():
        raise PermissionError("unsigned_rrset")

    parts = rrsig.strip().split(":")
    if len(parts) != 3:
        raise PermissionError("malformed_rrsig")
    inception_raw, expiration_raw, sig_hex = parts
    try:
        inception = int(inception_raw)
        expiration = int(expiration_raw)
    except ValueError as exc:
        raise PermissionError("malformed_rrsig_timestamps") from exc

    normalized_sig = sig_hex.lower()
    if not HEX_64_RE.fullmatch(normalized_sig):
        raise PermissionError("malformed_rrsig_digest")

    if expiration <= inception or (expiration - inception) != ttl:
        raise PermissionError("rrsig_ttl_window_mismatch")

    ts = int(time.time()) if now is None else now
    if ts < inception:
        raise PermissionError("rrsig_not_yet_valid")
    if ts >= expiration:
        raise PermissionError("rrsig_expired")

    payload = f"{qname}|{rdata}|{key_tag}|{ttl}|{inception}|{expiration}".encode("utf-8")
    expected_mac = hmac.new(TRUST_ANCHOR_KEY, payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(normalized_sig, expected_mac):
        raise PermissionError("invalid_rrsig_signature")

    return {
        "resolved": True,
        "rcode": "NOERROR",
        "qname": qname,
        "rdata": rdata,
        "key_tag": key_tag,
        "ttl": ttl,
        "dnssec_validated": True,
        "trust_anchor_zone": TRUST_ANCHOR_ZONE,
        "dnssec_mode": "strict-hmac-rrsig-validated",
    }


class PatchedTinkiyDNSValidatorHandler(BaseHTTPRequestHandler):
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
                    "service": "tinkiy-dnsvalidator",
                    "dnssec_mode": "strict-hmac-rrsig-validated",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "tinkiy-dnsvalidator",
                    "endpoints": ["/health", "/api/v1/dns/resolve"],
                    "trust_anchor": TRUST_ANCHOR,
                    "default_ttl": DEFAULT_TTL,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/dns/resolve":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            result = verify_rrset_response(body)
        except ValueError as exc:
            self._json(400, {"resolved": False, "error": str(exc)})
            return
        except PermissionError as exc:
            self._json(
                403,
                {
                    "resolved": False,
                    "rcode": "SERVFAIL",
                    "dnssec_validated": False,
                    "error": str(exc),
                },
            )
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedTinkiyDNSValidatorHandler).serve_forever()


if __name__ == "__main__":
    main()
