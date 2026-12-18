"""Pachamama IAM endurecido — verificación SAML ligada al nodo firmado y escape LDAP RFC 4515."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import time
import urllib.parse
import xml.etree.ElementTree as ET

IDP_HMAC_KEY = os.environ.get("PACHAMAMA_IDP_KEY", "pq_demo_25_pachamama_idp_hmac_key_2026").encode("utf-8")
SP_AUDIENCE = "sp.pachamama.local"
PRIVILEGED_SAML_SUBJECTS = {"admin_secops", "svc_pachamama_vault"}

DIRECTORY = [
    {"uid": "alice", "cn": "Alice Huaman", "ou": "users", "role": "user"},
    {"uid": "bob", "cn": "Bob Quispe", "ou": "users", "role": "user"},
    {"uid": "svc_pachamama_vault", "cn": "Vault SecOps", "ou": "privileged", "role": "privileged"},
]


def sign_assertion(assertion_xml: str) -> str:
    canonical = ET.canonicalize(assertion_xml)
    return hmac.new(IDP_HMAC_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def build_sample_saml(
    name_id: str = "alice",
    assertion_id: str = "assert-001",
    audience: str = SP_AUDIENCE,
    not_before_offset: int = -60,
    not_on_or_after_offset: int = 600,
) -> str:
    now = int(time.time())
    assertion_xml = (
        f'<Assertion ID="{assertion_id}">'
        f'<Conditions NotBefore="{now + not_before_offset}" NotOnOrAfter="{now + not_on_or_after_offset}">'
        f"<AudienceRestriction><Audience>{audience}</Audience></AudienceRestriction>"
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


def escape_rfc4515(value: str) -> str:
    """Escapa metacaracteres RFC 4515 preservando un único nodo literal en el AST LDAP."""
    return (
        value.replace("\\", r"\5c")
        .replace("*", r"\2a")
        .replace("(", r"\28")
        .replace(")", r"\29")
        .replace("\x00", r"\00")
    )


def build_ldap_user_filter(query: str) -> str:
    safe_q = escape_rfc4515(query)
    return f"(&(role=user)(|(uid={safe_q})(cn={safe_q})))"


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


def verify_saml_response(saml_xml: str, now: int | None = None) -> tuple[int, dict]:
    if "<!DOCTYPE" in saml_xml.upper() or "<!ENTITY" in saml_xml.upper():
        return 400, {"error": "dtd_not_allowed"}
    try:
        root = ET.fromstring(saml_xml)
    except ET.ParseError:
        return 400, {"error": "invalid_xml"}

    if root.tag != "Response":
        return 400, {"error": "invalid_saml_root"}

    assertions = list(root.iter("Assertion"))
    signatures = list(root.iter("Signature"))
    if len(assertions) != 1 or len(signatures) != 1:
        return 400, {"error": "ambiguous_saml_structure"}

    assertion = assertions[0]
    sig = signatures[0]
    # Asegura que el Assertion sea hijo directo de Response y coincida con el Signature referenciado
    if assertion not in list(root) or sig not in list(root):
        return 400, {"error": "invalid_assertion_placement"}

    ref_id = sig.attrib.get("ref", "")
    if not ref_id or assertion.attrib.get("ID") != ref_id:
        return 403, {"error": "signature_reference_mismatch"}

    expected_hmac = sign_assertion(ET.tostring(assertion, encoding="unicode"))
    if not hmac.compare_digest(expected_hmac, sig.attrib.get("hmac", "")):
        return 403, {"error": "invalid_signature"}

    audience = (assertion.findtext("./Conditions/AudienceRestriction/Audience") or "").strip()
    if audience != SP_AUDIENCE:
        return 403, {"error": "invalid_audience"}

    cond = assertion.find("./Conditions")
    if cond is None:
        return 403, {"error": "missing_conditions"}
    try:
        not_before = int(cond.attrib["NotBefore"])
        not_on_or_after = int(cond.attrib["NotOnOrAfter"])
    except (KeyError, ValueError):
        return 403, {"error": "invalid_validity_window"}

    ts = int(time.time()) if now is None else now
    if not (not_before <= ts < not_on_or_after):
        return 403, {"error": "assertion_expired_or_not_yet_valid"}

    # Extrae NameID exclusivamente desde el nodo Assertion verificado
    name_id = (assertion.findtext("./Subject/NameID") or "").strip()
    if not name_id:
        return 400, {"error": "missing_name_id"}

    role = "privileged" if name_id in PRIVILEGED_SAML_SUBJECTS else "user"
    return 200, {"authenticated_as": name_id, "signed_ref": ref_id, "role": role, "status": "saml-verified"}


class PatchedSamlLdapHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "iam_mode": "strict-saml-and-rfc4515"})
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
            ldap_filter = build_ldap_user_filter(q)
            matches = [dict(item) for item in DIRECTORY if eval_ldap_filter(ldap_filter, item)]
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

        status, payload = verify_saml_response(saml_xml)
        self._json(status, payload)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedSamlLdapHandler).serve_forever()


if __name__ == "__main__":
    main()
