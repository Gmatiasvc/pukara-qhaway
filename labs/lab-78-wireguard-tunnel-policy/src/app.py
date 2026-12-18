"""Andes TunnelGate — escenario base con admisión permisiva de pares y prefijos amplios WireGuard."""

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_78_wireguard_tunnel_policy}")
BRANCH_01_PUBKEY = base64.b64encode(b"andes-wg-branch-01-pubkey-32byte").decode("ascii")
OPS_ADMIN_PUBKEY = base64.b64encode(b"andes-wg-opsadm-02-pubkey-32byte").decode("ascii")

REGISTERED_PEERS = {
    BRANCH_01_PUBKEY: ["10.66.10.0/24"],
    OPS_ADMIN_PUBKEY: ["10.66.20.10/32"],
}


class AndesTunnelGateHandler(BaseHTTPRequestHandler):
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
                    "tunnel_mode": "permissive-cryptokey-routing",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "andes-tunnelgate",
                    "endpoints": ["/health", "/api/v1/wg/admit"],
                    "registered_peers": [
                        {"peer_pubkey": pub, "allowed_ips": cidrs}
                        for pub, cidrs in sorted(REGISTERED_PEERS.items())
                    ],
                    "policy": "open-peer-and-wildcard-route",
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

        peer_pubkey = body.get("peer_pubkey")
        allowed_ips = body.get("allowed_ips")
        source_ip = body.get("source_ip")
        if (
            not isinstance(peer_pubkey, str)
            or not peer_pubkey.strip()
            or not isinstance(allowed_ips, list)
            or not allowed_ips
            or not isinstance(source_ip, str)
            or not source_ip.strip()
        ):
            self._json(400, {"error": "missing_peer_descriptor_fields"})
            return

        try:
            parsed_nets = [ipaddress.ip_network(str(cidr).strip(), strict=False) for cidr in allowed_ips]
            parsed_src = ipaddress.ip_address(source_ip.strip())
        except ValueError:
            self._json(400, {"error": "invalid_network_or_ip"})
            return

        # Defecto: admite pares no registrados, acepta 0.0.0.0/0 y no vincula source_ip con allowed_ips fijadas
        clean_pub = peer_pubkey.strip()
        pinned_cidrs = REGISTERED_PEERS.get(clean_pub)
        is_nominal = False
        if pinned_cidrs is not None:
            pinned_nets = [ipaddress.ip_network(c, strict=True) for c in pinned_cidrs]
            all_specific_and_pinned = all(
                net.prefixlen >= (24 if net.version == 4 else 64)
                and any(net.version == p.version and net.subnet_of(p) for p in pinned_nets)
                for net in parsed_nets
            )
            src_in_pinned = any(parsed_src in p for p in pinned_nets)
            is_nominal = all_specific_and_pinned and src_in_pinned

        response: dict = {
            "admitted": True,
            "peer_pubkey": clean_pub,
            "allowed_ips": [str(net) for net in parsed_nets],
            "source_ip": str(parsed_src),
            "routed_to_internal": True,
            "tunnel_mode": "permissive-cryptokey-routing",
        }
        if not is_nominal:
            response["internal_route_exposure"] = {
                "internal_core_cidr": "10.66.0.0/16",
                "tunnel_secret": FLAG,
            }
        self._json(200, response)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), AndesTunnelGateHandler).serve_forever()


if __name__ == "__main__":
    main()
