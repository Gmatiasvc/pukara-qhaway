"""Demonio TCP interno endurecido (Lab 01 parcheado)."""

import os
import socket
import threading

BIND_HOST = "127.0.0.1"
BIND_PORT = int(os.environ.get("TELEMETRY_PORT", "9100"))
BANNER = b"OK\r\n"


def start_telemetry_daemon(host: str = BIND_HOST, port: int = BIND_PORT) -> socket.socket:
    """Enlaza únicamente al socket local loopback sin divulgar versiones."""
    if host != "127.0.0.1":
        raise ValueError(f"Interfaz no autorizada para servicio interno: {host}")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    return srv


def handle_client(conn: socket.socket) -> None:
    try:
        conn.settimeout(10.0)
        conn.sendall(BANNER)
    except OSError:
        pass
    finally:
        conn.close()


def main() -> None:
    srv = start_telemetry_daemon()
    while True:
        conn, _ = srv.accept()
        t = threading.Thread(target=handle_client, args=(conn,), daemon=True)
        t.start()


if __name__ == "__main__":
    main()
