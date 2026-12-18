"""Wamani AD endurecido — pre-autenticación obligatoria, AES-256 exclusivo y ACL estricta por SPN."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import time

KRBTGT_KEY = os.environ.get("WAMANI_KRBTGT_KEY", "pq_demo_26_wamani_krbtgt_hardened_2026").encode("utf-8")
REALM = "WAMANI.LOCAL"
REQUIRED_ETYPE = "AES256_CTS_HMAC_SHA1"
PREAUTH_SKEW_SECONDS = 300

ACCOUNTS = {
    "svc_legacy": {
        "key": os.environ.get("WAMANI_SVC_KEY", "pq_demo_26_high_entropy_svc_" + secrets.token_hex(16)),
        "dont_require_preauth": False,
        "supported_etypes": [REQUIRED_ETYPE],
        "tier": "standard",
    },
    "analyst": {
        "key": os.environ.get("WAMANI_ANALYST_KEY", "pq_demo_26_analyst_aes256_key_2026"),
        "dont_require_preauth": False,
        "supported_etypes": [REQUIRED_ETYPE],
        "tier": "standard",
    },
    "tier0_admin": {
        "key": os.environ.get("WAMANI_TIER0_KEY", "pq_demo_26_tier0_aes256_key_2026"),
        "dont_require_preauth": False,
        "supported_etypes": [REQUIRED_ETYPE],
        "tier": "Tier0",
    },
}

SPN_ACL: dict[str, frozenset[str]] = {
    "HTTP/erp.wamani.local": frozenset({"analyst", "tier0_admin"}),
    "HTTP/vault.wamani.local": frozenset({"tier0_admin"}),
}


def derive_aes256_key(secret: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), b"WAMANI.LOCAL:aes256", 10000, dklen=32)


def make_pa_timestamp(principal: str, key_material: str, ts: int | None = None) -> dict:
    now = int(time.time()) if ts is None else ts
    aes_key = derive_aes256_key(key_material)
    mac = hmac.new(aes_key, f"{principal}:{REQUIRED_ETYPE}:{now}".encode("utf-8"), hashlib.sha256).hexdigest()
    return {"ts": now, "mac": mac}


def issue_tgt(principal: str) -> str:
    payload = json.dumps(
        {"sub": principal, "realm": REALM, "etype": REQUIRED_ETYPE, "exp": int(time.time()) + 3600},
        sort_keys=True,
    )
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
    if data.get("etype") != REQUIRED_ETYPE or int(data.get("exp", 0)) <= int(time.time()):
        return None
    return data


def process_as_req(body: dict, accounts: dict = ACCOUNTS, now: int | None = None) -> tuple[int, dict]:
    principal = str(body.get("principal", ""))
    etype = str(body.get("etype", REQUIRED_ETYPE))
    acc = accounts.get(principal)
    if not acc:
        return 404, {"error": "kdc_err_c_principal_unknown"}
    if acc.get("dont_require_preauth"):
        return 403, {"error": "account_insecure_dont_require_preauth"}
    if etype != REQUIRED_ETYPE or acc.get("supported_etypes") != [REQUIRED_ETYPE]:
        return 400, {"error": "unsupported_weak_etype"}

    pa = body.get("pa_enc_timestamp")
    if not isinstance(pa, dict) or "ts" not in pa or "mac" not in pa:
        return 401, {"error": "kdc_err_preauth_required"}
    try:
        client_ts = int(pa["ts"])
    except (TypeError, ValueError):
        return 401, {"error": "kdc_err_preauth_failed"}

    ts_now = int(time.time()) if now is None else now
    if abs(ts_now - client_ts) > PREAUTH_SKEW_SECONDS:
        return 401, {"error": "kdc_err_skew"}

    expected = make_pa_timestamp(principal, acc["key"], client_ts)
    if not hmac.compare_digest(expected["mac"], str(pa["mac"])):
        return 401, {"error": "kdc_err_preauth_failed"}

    return 200, {
        "principal": principal,
        "realm": REALM,
        "etype": REQUIRED_ETYPE,
        "preauth_enforced": True,
        "tgt": issue_tgt(principal),
    }


def process_tgs_req(body: dict) -> tuple[int, dict]:
    tgt_data = verify_tgt(str(body.get("tgt", "")))
    if not tgt_data:
        return 401, {"error": "invalid_or_expired_tgt"}
    spn = str(body.get("spn", ""))
    etype = str(body.get("etype", REQUIRED_ETYPE))
    if etype != REQUIRED_ETYPE:
        return 400, {"error": "unsupported_weak_etype"}
    if spn not in SPN_ACL:
        return 404, {"error": "kdc_err_s_principal_unknown"}
    principal = tgt_data["sub"]
    if principal not in SPN_ACL[spn]:
        return 403, {"error": "kdc_err_policy_acl_denied", "principal": principal, "spn": spn}

    ticket_mac = hmac.new(KRBTGT_KEY, f"tgs:{principal}:{spn}:{REQUIRED_ETYPE}".encode("utf-8"), hashlib.sha256).hexdigest()
    return 200, {
        "principal": principal,
        "spn": spn,
        "etype": REQUIRED_ETYPE,
        "service_ticket": f"$krb5tgs$18${spn}:{ticket_mac[:32]}",
        "acl_policy": "strict-per-spn-acl",
    }


class PatchedKdcHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "kdc_policy": "strict-preauth-aes256-spn-acl"})
            return
        if self.path in ("/", "/api/v1/kdc/policy"):
            self._json(
                200,
                {
                    "realm": REALM,
                    "required_etype": REQUIRED_ETYPE,
                    "preauth_mandatory": True,
                    "accounts": {
                        name: {
                            "dont_require_preauth": acc["dont_require_preauth"],
                            "supported_etypes": acc["supported_etypes"],
                        }
                        for name, acc in ACCOUNTS.items()
                    },
                    "spn_acl": {spn: sorted(principals) for spn, principals in SPN_ACL.items()},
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
            status, data = process_as_req(body)
            self._json(status, data)
            return
        if self.path == "/api/v1/kdc/tgs-req":
            status, data = process_tgs_req(body)
            self._json(status, data)
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedKdcHandler).serve_forever()


if __name__ == "__main__":
    main()
