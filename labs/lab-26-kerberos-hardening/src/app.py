"""Wamani AD — escenario vulnerable de KDC con DONT_REQUIRE_PREAUTH, RC4_HMAC y ACL TGS permisiva."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import time

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_26_kerberos_hardening}")
KRBTGT_KEY = b"pq_demo_26_wamani_krbtgt_key"
REALM = "WAMANI.LOCAL"

ACCOUNTS = {
    "svc_legacy": {
        "secret": "pq_demo_legacy_2024",
        "dont_require_preauth": True,
        "supported_etypes": ["RC4_HMAC", "AES256_CTS_HMAC_SHA1"],
        "tier": "standard",
    },
    "analyst": {
        "secret": "pq_demo_analyst_2026",
        "dont_require_preauth": False,
        "supported_etypes": ["RC4_HMAC", "AES256_CTS_HMAC_SHA1"],
        "tier": "standard",
    },
    "tier0_admin": {
        "secret": "pq_demo_tier0_secret_2026",
        "dont_require_preauth": False,
        "supported_etypes": ["AES256_CTS_HMAC_SHA1"],
        "tier": "Tier0",
    },
}
SPNS = ("HTTP/erp.wamani.local", "HTTP/vault.wamani.local")


def derive_weak_rc4_sim_key(secret: str) -> bytes:
    return hashlib.sha256(f"rc4-sim:{secret}".encode("utf-8")).digest()


def make_pa_timestamp(principal: str, secret: str, ts: int | None = None) -> dict:
    now = int(time.time()) if ts is None else ts
    key = derive_weak_rc4_sim_key(secret)
    mac = hmac.new(key, f"{principal}:{now}".encode("utf-8"), hashlib.sha256).hexdigest()
    return {"ts": now, "mac": mac}


def issue_tgt(principal: str, etype: str) -> str:
    payload = json.dumps({"sub": principal, "realm": REALM, "etype": etype, "exp": int(time.time()) + 3600}, sort_keys=True)
    b64 = base64.urlsafe_b64encode(payload.encode("utf-8")).decode("ascii")
    sig = hmac.new(KRBTGT_KEY, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_tgt(token: str) -> dict | None:
    if "." not in token:
        return None
    b64, sig = token.rsplit(".", 1)
    expected = hmac.new(KRBTGT_KEY, b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(b64.encode("ascii")).decode("utf-8"))
    except Exception:
        return None
    if int(data.get("exp", 0)) <= int(time.time()):
        return None
    return data


class KdcHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "kdc_policy": "legacy-rc4-no-preauth"})
            return
        if self.path in ("/", "/api/v1/kdc/policy"):
            self._json(
                200,
                {
                    "realm": REALM,
                    "accounts": {
                        name: {
                            "dont_require_preauth": acc["dont_require_preauth"],
                            "supported_etypes": acc["supported_etypes"],
                        }
                        for name, acc in ACCOUNTS.items()
                    },
                    "spns": list(SPNS),
                    "endpoints": ["/api/v1/kdc/as-req", "/api/v1/kdc/tgs-req"],
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        if self.path == "/api/v1/kdc/as-req":
            principal = str(body.get("principal", ""))
            etype = str(body.get("etype", "RC4_HMAC"))
            acc = ACCOUNTS.get(principal)
            if not acc:
                self._json(404, {"error": "kdc_err_c_principal_unknown"})
                return
            if etype not in acc["supported_etypes"]:
                self._json(400, {"error": "kdc_err_etype_nosupp"})
                return

            if not acc["dont_require_preauth"]:
                pa = body.get("pa_enc_timestamp")
                if not isinstance(pa, dict):
                    self._json(401, {"error": "kdc_err_preauth_required"})
                    return
                expected = make_pa_timestamp(principal, acc["secret"], int(pa.get("ts", 0)))
                if abs(int(time.time()) - expected["ts"]) > 300 or not hmac.compare_digest(
                    expected["mac"], str(pa.get("mac", ""))
                ):
                    self._json(401, {"error": "kdc_err_preauth_failed"})
                    return

            # Defecto: emite TGT y material AS-REP bajo RC4_HMAC sin pre-auth para cuentas DONT_REQUIRE_PREAUTH
            weak_key = derive_weak_rc4_sim_key(acc["secret"])
            as_rep_material = hmac.new(weak_key, f"as-rep:{principal}:{etype}".encode("utf-8"), hashlib.sha256).hexdigest()
            tgt = issue_tgt(principal, etype)
            self._json(
                200,
                {
                    "principal": principal,
                    "realm": REALM,
                    "etype": etype,
                    "preauth_enforced": not acc["dont_require_preauth"],
                    "as_rep_enc_part": f"$krb5asrep$23${principal}@{REALM}:{as_rep_material[:32]}",
                    "tgt": tgt,
                },
            )
            return

        if self.path == "/api/v1/kdc/tgs-req":
            tgt_data = verify_tgt(str(body.get("tgt", "")))
            if not tgt_data:
                self._json(401, {"error": "invalid_or_expired_tgt"})
                return
            spn = str(body.get("spn", ""))
            etype = str(body.get("etype", "RC4_HMAC"))
            if spn not in SPNS:
                self._json(404, {"error": "kdc_err_s_principal_unknown"})
                return

            # Defecto: ACL permisiva entrega ticket para cualquier SPN (incluyendo vault) y acepta RC4_HMAC
            ticket_mac = hmac.new(KRBTGT_KEY, f"tgs:{tgt_data['sub']}:{spn}:{etype}".encode("utf-8"), hashlib.sha256).hexdigest()
            payload = {
                "principal": tgt_data["sub"],
                "spn": spn,
                "etype": etype,
                "service_ticket": f"$krb5tgs$23${spn}:{ticket_mac[:32]}",
                "acl_policy": "permissive-any-authenticated",
            }
            if spn == "HTTP/vault.wamani.local":
                payload["critical_config"] = {"domain_kdc_mode": "rc4-fallback", "flag": FLAG}
            self._json(200, payload)
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), KdcHandler).serve_forever()


if __name__ == "__main__":
    main()
