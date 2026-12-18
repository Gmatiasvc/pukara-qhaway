"""Andes TunnelGate endurecido — allowlist de claves WireGuard, subredes específicas no solapadas y source_ip validado."""

import base64
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json

BRANCH_01_PUBKEY = base64.b64encode(b"andes-wg-branch-01-pubkey-32byte").decode("ascii")
OPS_ADMIN_PUBKEY = base64.b64encode(b"andes-wg-opsadm-02-pubkey-32byte").decode("ascii")
BRANCH_02_PUBKEY = base64.b64encode(b"andes-wg-branch-03-pubkey-32byte").decode("ascii")

MIN_IPV4_PREFIXLEN = 24
MIN_IPV6_PREFIXLEN = 64
MAX_ALLOWED_IPS_PER_PEER = 8

PEER_ALLOWLIST: dict[str, tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]] = {
    BRANCH_01_PUBKEY: (ipaddress.ip_network("10.66.10.0/24", strict=True),),
    OPS_ADMIN_PUBKEY: (ipaddress.ip_network("10.66.20.10/32", strict=True),),
    BRANCH_02_PUBKEY: (ipaddress.ip_network("10.66.30.0/24", strict=True),),
}


def _find_pinned_peer(candidate_pubkey: str) -> str | None:
    matched: str | None = None
    for allowed_pub in PEER_ALLOWLIST:
        if hmac.compare_digest(candidate_pubkey, allowed_pub):
            matched = allowed_pub
    return matched


def verify_wireguard_admission(body: dict) -> dict:
    """Valida peer_pubkey en PEER_ALLOWLIST, subredes específicas no solapadas y pertenencia de source_ip."""
    raw_pubkey = body.get("peer_pubkey")
    raw_allowed_ips = body.get("allowed_ips")
    raw_source_ip = body.get("source_ip")

    if not isinstance(raw_pubkey, str) or not raw_pubkey.strip():
        raise ValueError("invalid_peer_pubkey")
    if any(ch in raw_pubkey for ch in ("\x00", "\r", "\n")):
        raise ValueError("invalid_peer_pubkey")

    if (
        not isinstance(raw_allowed_ips, list)
        or not (1 <= len(raw_allowed_ips) <= MAX_ALLOWED_IPS_PER_PEER)
        or any(not isinstance(item, str) or not item.strip() for item in raw_allowed_ips)
    ):
        raise ValueError("invalid_allowed_ips_list")

    if not isinstance(raw_source_ip, str) or not raw_source_ip.strip():
        raise ValueError("invalid_source_ip")

    try:
        parsed_nets = [ipaddress.ip_network(cidr.strip(), strict=True) for cidr in raw_allowed_ips]
    except ValueError as exc:
        raise ValueError("invalid_allowed_ips_cidr") from exc

    try:
        src_ip = ipaddress.ip_address(raw_source_ip.strip())
    except ValueError as exc:
        raise ValueError("invalid_source_ip") from exc

    matched_pub = _find_pinned_peer(raw_pubkey.strip())
    if matched_pub is None:
        raise PermissionError("untrusted_peer_pubkey")

    pinned_nets = PEER_ALLOWLIST[matched_pub]

    for net in parsed_nets:
        if net.prefixlen == 0:
            raise PermissionError("default_route_allowed_ips_forbidden")
        min_prefix = MIN_IPV4_PREFIXLEN if net.version == 4 else MIN_IPV6_PREFIXLEN
        if net.prefixlen < min_prefix:
            raise PermissionError("overly_broad_allowed_ips_prefix")

    for idx, net_a in enumerate(parsed_nets):
        for net_b in parsed_nets[idx + 1 :]:
            if net_a.overlaps(net_b):
                raise PermissionError("overlapping_allowed_ips_routes")

    for net in parsed_nets:
        for other_pub, other_nets in PEER_ALLOWLIST.items():
            if other_pub == matched_pub:
                continue
            if any(net.overlaps(other_net) for other_net in other_nets):
                raise PermissionError("overlapping_peer_route_conflict")

        if not any(net.version == pinned.version and net.subnet_of(pinned) for pinned in pinned_nets):
            raise PermissionError("allowed_ips_not_pinned_to_peer")

    if not any(src_ip in net for net in parsed_nets):
        raise PermissionError("source_ip_outside_allowed_ips")

    return {
        "admitted": True,
        "peer_pubkey": matched_pub,
        "allowed_ips": [str(net) for net in parsed_nets],
        "source_ip": str(src_ip),
        "routed_to_internal": True,
        "tunnel_mode": "strict-cryptokey-allowlist",
    }


class PatchedAndesTunnelGateHandler(BaseHTTPRequestHandler):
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
                    "service": "andes-tunnelgate",
                    "tunnel_mode": "strict-cryptokey-allowlist",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "andes-tunnelgate",
                    "endpoints": ["/health", "/api/v1/wg/admit"],
                    "pinned_peers": [
                        {"peer_pubkey": pub, "allowed_ips": [str(n) for n in nets]}
                        for pub, nets in sorted(PEER_ALLOWLIST.items())
                    ],
                    "min_ipv4_prefixlen": MIN_IPV4_PREFIXLEN,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/wg/admit":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            decision = verify_wireguard_admission(body)
        except ValueError as exc:
            self._json(400, {"admitted": False, "error": str(exc)})
            return
        except PermissionError as exc:
            self._json(403, {"admitted": False, "error": str(exc)})
            return
        self._json(200, decision)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedAndesTunnelGateHandler).serve_forever()


if __name__ == "__main__":
    main()
