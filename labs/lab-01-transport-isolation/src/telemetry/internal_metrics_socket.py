"""Demonio TCP interno de telemetría (antipatrón vulnerable Lab 01)."""

import os
import socket
import threading

BIND_HOST = os.environ.get("TELEMETRY_BIND", "0.0.0.0")
BIND_PORT = int(os.environ.get("TELEMETRY_PORT", "9100"))
FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_01_wildcard_socket_exposed}")

BANNER = (
    b"Pukara-Telemetry/2.4.1 Python/3.12.2 PostgreSQL/16.1\r\n"
    b"Commands: STATUS | DUMP | HELP | QUIT\r\n"
)


def start_telemetry_daemon(host: str = BIND_HOST, port: int = BIND_PORT) -> socket.socket:
    """Inicia el socket TCP escuchando en la interfaz configurada."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(16)
    return srv


def handle_client(conn: socket.socket) -> None:
    try:
        conn.settimeout(15.0)
        conn.sendall(BANNER)
        while True:
            raw = conn.recv(512)
            if not raw:
                break
            cmd = raw.decode("utf-8", errors="ignore").strip().upper()
            if cmd == "HELP":
                conn.sendall(b"AVAILABLE: STATUS, DUMP, QUIT\r\n")
            elif cmd == "STATUS":
                conn.sendall(b"NODE=intipay-qa-01 DB_POOL=16/32 AUTH=DISABLED\r\n")
            elif cmd == "DUMP":
                msg = (
                    f"RUNTIME=Python/3.12.2-IntiPay\r\n"
                    f"TELEMETRY_AUDIT_TOKEN={FLAG}\r\n"
                ).encode("utf-8")
                conn.sendall(msg)
            elif cmd == "QUIT":
                conn.sendall(b"BYE\r\n")
                break
            else:
                conn.sendall(b"ERR unknown command (try HELP or DUMP)\r\n")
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
