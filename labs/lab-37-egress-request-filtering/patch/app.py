"""Tawa LinkPreview endurecido — esquema https, lista blanca de hosts y bloqueo IP no pública."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from urllib.parse import urlsplit

ALLOWED_SCHEMES = {"https"}
ALLOWED_HOSTS = {"docs.kuntur.local", "status.kuntur.local"}

# Catálogo estático en memoria (simulación offline determinista, sin sockets ni red real)
# Se emplean direcciones públicas IANA (is_global=True, is_private=False en Python 3.12+/3.13).
SIMULATED_DIRECTORY: dict[tuple[str, str], dict] = {
    ("https", "docs.kuntur.local"): {
        "ip": "93.184.216.34",
        "title": "Documentación Pública Kuntur",
        "summary": "Manual público de integración para clientes externos.",
    },
    ("https", "status.kuntur.local"): {
        "ip": "93.184.216.35",
        "title": "Estado Operativo Kuntur",
        "summary": "Todos los servicios públicos se encuentran operativos.",
    },
    ("http", "docs.kuntur.local"): {
        "ip": "93.184.216.34",
        "title": "Documentación Kuntur (HTTP)",
        "summary": "Esquema inseguro rechazado por política saliente.",
    },
}


def validate_public_ip(ip_text: str) -> str:
    """Valida que la IP simulada sea pública global y no loopback, privada, link-local, reservada o multicast."""
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError as exc:
        raise PermissionError("invalid_resolved_ip") from exc

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if ip.is_loopback:
        raise PermissionError("blocked_loopback_ip")
    if ip.is_link_local:
        raise PermissionError("blocked_link_local_ip")
    if ip.is_multicast:
        raise PermissionError("blocked_multicast_ip")
    if ip.is_reserved:
        raise PermissionError("blocked_reserved_ip")
    if ip.is_unspecified:
        raise PermissionError("blocked_unspecified_ip")
    if ip.is_private or not ip.is_global:
        raise PermissionError("blocked_private_ip")
    return str(ip)


def preview_target(url: str, directory: dict[tuple[str, str], dict] | None = None) -> dict:
    """Evalúa estrictamente esquema https, hostname en lista blanca y dirección IP pública."""
    cleaned = url.strip()
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")

    if not scheme:
        raise ValueError("invalid_url")
    if parsed.username is not None or parsed.password is not None:
        raise PermissionError("userinfo_not_allowed")
    if scheme not in ALLOWED_SCHEMES:
        raise PermissionError("scheme_not_allowed")
    if not parsed.netloc or not host:
        raise ValueError("invalid_url")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("invalid_url") from exc

    # Rechaza explícitamente IPs literales no públicas antes de validar lista blanca
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        validate_public_ip(host)

    if host not in ALLOWED_HOSTS:
        raise PermissionError("host_not_allowlisted")

    catalog = SIMULATED_DIRECTORY if directory is None else directory
    entry = catalog.get((scheme, host))
    if entry is None:
        raise LookupError("destination_not_in_directory")

    resolved_ip = validate_public_ip(str(entry.get("ip", "")))
    return {
        "url": cleaned,
        "scheme": scheme,
        "host": host,
        "resolved_ip": resolved_ip,
        "title": entry["title"],
        "summary": entry["summary"],
        "egress_policy": "strict-https-allowlist-public-ip",
    }


class PatchedTawaLinkPreviewHandler(BaseHTTPRequestHandler):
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
                    "service": "tawa-linkpreview",
                    "egress_policy": "strict-https-allowlist-public-ip",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "tawa-linkpreview",
                    "endpoints": ["/health", "/api/v1/preview"],
                    "allowed_schemes": sorted(ALLOWED_SCHEMES),
                    "allowed_hosts": sorted(ALLOWED_HOSTS),
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/preview":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        url = body.get("url")
        if not isinstance(url, str) or not url.strip():
            self._json(400, {"error": "missing_url"})
            return

        try:
            result = preview_target(url)
        except PermissionError as exc:
            self._json(403, {"error": str(exc)})
            return
        except LookupError as exc:
            self._json(404, {"error": str(exc)})
            return
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return

        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedTawaLinkPreviewHandler).serve_forever()


if __name__ == "__main__":
    main()
