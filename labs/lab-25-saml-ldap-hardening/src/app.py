"""Pachamama IAM — escenario vulnerable a XSW en SAML e inyección de filtros LDAP sin escape."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import time
import urllib.parse
import xml.etree.ElementTree as ET

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_25_saml_ldap_hardening}")
IDP_HMAC_KEY = b"pq_demo_25_pachamama_idp_hmac_key_2026"
SP_AUDIENCE = "sp.pachamama.local"
PRIVILEGED_SAML_SUBJECTS = {"admin_secops", "svc_pachamama_vault"}

DIRECTORY = [
    {"uid": "alice", "cn": "Alice Huaman", "ou": "users", "role": "user", "note": "Cuenta estándar"},
    {"uid": "bob", "cn": "Bob Quispe", "ou": "users", "role": "user", "note": "Analista de soporte"},
    {"uid": "svc_pachamama_vault", "cn": "Vault SecOps", "ou": "privileged", "role": "privileged", "note": FLAG},
]


def sign_assertion(assertion_xml: str) -> str:
    canonical = ET.canonicalize(assertion_xml)
    return hmac.new(IDP_HMAC_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def build_sample_saml(name_id: str = "alice", assertion_id: str = "assert-001", ttl_seconds: int = 600) -> str:
    now = int(time.time())
    assertion_xml = (
        f'<Assertion ID="{assertion_id}">'
        f'<Conditions NotBefore="{now - 60}" NotOnOrAfter="{now + ttl_seconds}">'
        f"<AudienceRestriction><Audience>{SP_AUDIENCE}</Audience></AudienceRestriction>"
        "</Conditions>"
        f"<Subject><NameID>{name_id}</NameID></Subject>"
        "</Assertion>"
    )
    sig_hex = sign_assertion(assertion_xml)
    return (
        '<Response ID="resp-001">'
        "<Issuer>idp.pachamama.local</Issuer>"
        f"{assertion_xml}"
        f'<Signature ref="{assertion_id}" hmac="{sig_hex}"/>'
        "</Response>"
    )


def _decode_rfc4515_pattern(raw_val: str) -> re.Pattern[str]:
    parts: list[str] = []
    i = 0
    while i < len(raw_val):
        ch = raw_val[i]
        if ch == "*":
            parts.append(".*")
            i += 1
        elif ch == "\\" and i + 2 < len(raw_val):
            hex_pair = raw_val[i + 1 : i + 3]
            if re.fullmatch(r"[0-9a-fA-F]{2}", hex_pair):
                parts.append(re.escape(chr(int(hex_pair, 16))))
                i += 3
                continue
            parts.append(re.escape(ch))
            i += 1
        else:
            parts.append(re.escape(ch))
            i += 1
    return re.compile("^" + "".join(parts) + "$", re.IGNORECASE)


def _split_top_filters(inner: str) -> list[str]:
    items: list[str] = []
    depth = 0
    start = -1
    for idx, ch in enumerate(inner):
        if ch == "(":
            if depth == 0:
                start = idx
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and start != -1:
                items.append(inner[start : idx + 1])
                start = -1
    if depth != 0 or not items:
        raise ValueError("invalid_ldap_filter_group")
    return items


def eval_ldap_filter(expr: str, entry: dict[str, str]) -> bool:
    expr = expr.strip()
    if not (expr.startswith("(") and expr.endswith(")")):
        raise ValueError("invalid_ldap_filter")
    body = expr[1:-1]
    if body.startswith("&"):
        return all(eval_ldap_filter(sub, entry) for sub in _split_top_filters(body[1:]))
    if body.startswith("|"):
        return any(eval_ldap_filter(sub, entry) for sub in _split_top_filters(body[1:]))
    if body.startswith("!"):
        subs = _split_top_filters(body[1:])
        if len(subs) != 1:
            raise ValueError("invalid_not_filter")
        return not eval_ldap_filter(subs[0], entry)
    if "=" not in body:
        raise ValueError("invalid_ldap_comparison")
    attr, raw_val = body.split("=", 1)
    if attr not in entry:
        return False
    return bool(_decode_rfc4515_pattern(raw_val).match(entry[attr]))


class SamlLdapHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/health":
            self._json(200, {"status": "ok", "iam_mode": "xsw-and-unescaped-ldap"})
            return

        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "pachamama-iam",
                    "sp_audience": SP_AUDIENCE,
                    "endpoints": ["/api/v1/saml/sample", "/api/v1/saml/acs", "/api/v1/directory/search"],
                },
            )
            return

        if parsed.path == "/api/v1/saml/sample":
            self._json(200, {"saml_xml": build_sample_saml()})
            return

        if parsed.path == "/api/v1/directory/search":
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            q = qs.get("q", [""])[0]
            # Defecto LDAP Injection: interpolación directa sin escape RFC 4515
            ldap_filter = f"(|(uid={q})(cn={q}))"
            try:
                matches = [dict(item) for item in DIRECTORY if eval_ldap_filter(ldap_filter, item)]
            except ValueError as exc:
                self._json(400, {"error": str(exc), "filter": ldap_filter})
                return
            self._json(200, {"filter": ldap_filter, "count": len(matches), "entries": matches})
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/saml/acs":
            self._json(404, {"error": "not_found"})
            return

        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length).decode("utf-8") if length > 0 else ""
        if "json" in self.headers.get("Content-Type", ""):
            try:
                saml_xml = str(json.loads(raw or "{}").get("saml_xml", ""))
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid_json"})
                return
        else:
            saml_xml = raw

        if "<!DOCTYPE" in saml_xml.upper() or "<!ENTITY" in saml_xml.upper():
            self._json(400, {"error": "dtd_not_allowed"})
            return

        try:
            root = ET.fromstring(saml_xml)
        except ET.ParseError:
            self._json(400, {"error": "invalid_xml"})
            return

        sig = root.find(".//Signature")
        if sig is None:
            self._json(403, {"error": "missing_signature"})
            return
        ref_id = sig.attrib.get("ref", "")
        sig_hmac = sig.attrib.get("hmac", "")

        signed_assertion = next((a for a in root.iter("Assertion") if a.attrib.get("ID") == ref_id), None)
        if signed_assertion is None:
            self._json(403, {"error": "referenced_assertion_not_found"})
            return

        expected = sign_assertion(ET.tostring(signed_assertion, encoding="unicode"))
        if not hmac.compare_digest(expected, sig_hmac):
            self._json(403, {"error": "invalid_signature"})
            return

        # Defecto XSW: busca NameID globalmente en el documento en vez de usar signed_assertion
        name_id = (root.findtext(".//NameID") or "").strip()
        if not name_id:
            self._json(400, {"error": "missing_name_id"})
            return

        resp = {"authenticated_as": name_id, "signed_ref": ref_id}
        if name_id in PRIVILEGED_SAML_SUBJECTS:
            resp["role"] = "privileged"
            resp["flag"] = FLAG
        else:
            resp["role"] = "user"
        self._json(200, resp)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), SamlLdapHandler).serve_forever()


if __name__ == "__main__":
    main()
