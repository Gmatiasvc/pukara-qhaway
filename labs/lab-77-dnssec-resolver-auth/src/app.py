"""Tinkiy DNSValidator — escenario base sin validación criptográfica de RRSIG contra TRUST_ANCHOR."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import time

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_77_dnssec_resolver_auth}")
DEFAULT_TTL = 300
TRUST_ANCHOR_KEY = os.environ.get(
    "TINKIY_DNSSEC_TRUST_ANCHOR_KEY", "pq_demo_tinkiy_dnssec_trust_anchor_2026_v1"
).encode("utf-8")
TRUST_ANCHOR = {
    "zone": "tinkiy.local",
    "key_tag": 4242,
    "algorithm": "HMAC-SHA256-RRSET",
}
BASELINE_RECORDS = {
    "api.tinkiy.local": "10.40.10.20",
    "ns1.tinkiy.local": "10.40.10.10",
    "mail.tinkiy.local": "10.40.10.30",
}


def sign_rrset(
    qname: str,
    rdata: str,
    key_tag: int = TRUST_ANCHOR["key_tag"],
    ttl: int = DEFAULT_TTL,
    now: int | None = None,
) -> str:
    """Genera una firma RRSIG determinista vinculada al ancla de confianza de la zona."""
    norm_qname = qname.strip().lower().rstrip(".")
    norm_rdata = rdata.strip()
    inception = int(time.time()) if now is None else now
    expiration = inception + ttl
    payload = f"{norm_qname}|{norm_rdata}|{key_tag}|{ttl}|{inception}|{expiration}".encode("utf-8")
    mac = hmac.new(TRUST_ANCHOR_KEY, payload, hashlib.sha256).hexdigest()
    return f"{inception}:{expiration}:{mac}"


def _matches_trust_anchor_sig(
    qname: str, rdata: str, rrsig: object, key_tag: object, ttl: int
) -> bool:
    if not isinstance(rrsig, str) or key_tag != TRUST_ANCHOR["key_tag"]:
        return False
    parts = rrsig.strip().split(":")
    if len(parts) != 3:
        return False
    try:
        inception = int(parts[0])
        expiration = int(parts[1])
    except ValueError:
        return False
    now = int(time.time())
    if not (inception <= now < expiration):
        return False
    payload = f"{qname}|{rdata}|{key_tag}|{ttl}|{inception}|{expiration}".encode("utf-8")
    expected = hmac.new(TRUST_ANCHOR_KEY, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(parts[2].lower(), expected)


class TinkiyDNSValidatorHandler(BaseHTTPRequestHandler):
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
                    "dnssec_mode": "unauthenticated-rrset",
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
                    "known_qnames": sorted(BASELINE_RECORDS.keys()),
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

        qname = body.get("qname")
        rdata = body.get("rdata")
        if not isinstance(qname, str) or not qname.strip() or not isinstance(rdata, str) or not rdata.strip():
            self._json(400, {"error": "missing_rrset_fields"})
            return

        ttl = body.get("ttl", DEFAULT_TTL)
        if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl <= 0:
            self._json(400, {"error": "invalid_ttl"})
            return

        norm_qname = qname.strip().lower().rstrip(".")
        norm_rdata = rdata.strip()
        rrsig = body.get("rrsig")
        key_tag = body.get("key_tag")

        # Defecto: acepta respuestas sin validar rrsig contra TRUST_ANCHOR ni vigencia temporal
        is_authentic_baseline = (
            BASELINE_RECORDS.get(norm_qname) == norm_rdata
            and _matches_trust_anchor_sig(norm_qname, norm_rdata, rrsig, key_tag, ttl)
        )

        response: dict = {
            "resolved": True,
            "rcode": "NOERROR",
            "qname": norm_qname,
            "rdata": norm_rdata,
            "ttl": ttl,
            "key_tag": key_tag,
            "dnssec_validated": False,
            "dnssec_mode": "unauthenticated-rrset",
        }
        if not is_authentic_baseline:
            response["internal_record"] = {
                "qname": "internal-vault.tinkiy.local",
                "rrtype": "TXT",
                "rdata": FLAG,
            }
        self._json(200, response)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), TinkiyDNSValidatorHandler).serve_forever()


if __name__ == "__main__":
    main()
