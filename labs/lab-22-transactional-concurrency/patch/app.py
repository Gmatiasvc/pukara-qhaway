"""Qollqa Credits endurecido — Lock + transacción SQLite BEGIN IMMEDIATE y UPDATE atómico."""

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import sqlite3
import threading
import time

VIP_THRESHOLD = 150
TX_LOCK = threading.Lock()
DB = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
DB.row_factory = sqlite3.Row

USERS = {"qollqa_user": "pq_demo_22_qollqa"}
SESSIONS: dict[str, str] = {}


def init_db(conn: sqlite3.Connection) -> None:
    with TX_LOCK:
        conn.execute("CREATE TABLE IF NOT EXISTS wallets (username TEXT PRIMARY KEY, balance INTEGER NOT NULL)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS coupons (code TEXT PRIMARY KEY, amount INTEGER NOT NULL, redeemed INTEGER NOT NULL)"
        )
        conn.execute("DELETE FROM wallets")
        conn.execute("DELETE FROM coupons")
        conn.execute("INSERT INTO wallets VALUES (?, ?)", ("qollqa_user", 0))
        conn.execute("INSERT INTO coupons VALUES (?, ?, ?)", ("PROMO-QOLLQA-100", 100, 0))


init_db(DB)


def redeem_coupon_atomic(username: str, code: str, conn: sqlite3.Connection = DB) -> tuple[int, dict]:
    """Ejecuta canje idempotente serializado con BEGIN IMMEDIATE y verificación rowcount == 1."""
    with TX_LOCK:
        conn.execute("BEGIN IMMEDIATE")
        try:
            coupon = conn.execute("SELECT amount FROM coupons WHERE code = ?", (code,)).fetchone()
            if not coupon:
                conn.execute("ROLLBACK")
                return 404, {"error": "coupon_not_found"}

            cursor = conn.execute(
                "UPDATE coupons SET redeemed = 1 WHERE code = ? AND redeemed = 0",
                (code,),
            )
            if cursor.rowcount != 1:
                conn.execute("ROLLBACK")
                return 409, {"error": "coupon_already_redeemed"}

            time.sleep(0.03)
            conn.execute(
                "UPDATE wallets SET balance = balance + ? WHERE username = ?",
                (coupon["amount"], username),
            )
            balance = conn.execute(
                "SELECT balance FROM wallets WHERE username = ?",
                (username,),
            ).fetchone()["balance"]
            conn.execute("COMMIT")
            return 200, {"redeemed": True, "code": code, "credited": coupon["amount"], "balance": balance}
        except Exception:
            conn.execute("ROLLBACK")
            raise


class PatchedWalletHandler(BaseHTTPRequestHandler):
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

    def _username(self) -> str | None:
        token = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        return SESSIONS.get(token)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "tx_mode": "serializable-begin-immediate"})
            return

        if self.path == "/":
            self._json(
                200,
                {
                    "service": "qollqa-credits",
                    "vip_threshold": VIP_THRESHOLD,
                    "endpoints": ["/api/v1/auth/login", "/api/v1/wallet", "/api/v1/coupons/redeem", "/api/v1/rewards/vip"],
                },
            )
            return

        username = self._username()
        if not username:
            self._json(401, {"error": "authentication_required"})
            return

        if self.path == "/api/v1/wallet":
            with TX_LOCK:
                row = DB.execute("SELECT balance FROM wallets WHERE username = ?", (username,)).fetchone()
            self._json(200, {"username": username, "balance": row["balance"]})
            return

        if self.path == "/api/v1/rewards/vip":
            with TX_LOCK:
                row = DB.execute("SELECT balance FROM wallets WHERE username = ?", (username,)).fetchone()
            balance = row["balance"]
            if balance < VIP_THRESHOLD:
                self._json(403, {"error": "insufficient_balance", "balance": balance, "required": VIP_THRESHOLD})
                return
            self._json(200, {"tier": "VIP", "balance": balance, "status": "verified"})
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/api/v1/auth/login":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            username = str(body.get("username", ""))
            password = str(body.get("password", ""))
            expected = USERS.get(username)
            if not expected or not hmac.compare_digest(password.encode("utf-8"), expected.encode("utf-8")):
                self._json(401, {"error": "invalid_credentials"})
                return
            token = secrets.token_urlsafe(32)
            SESSIONS[token] = username
            self._json(200, {"token": token, "username": username})
            return

        if self.path == "/api/v1/coupons/redeem":
            username = self._username()
            if not username:
                self._json(401, {"error": "authentication_required"})
                return
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            code = str(body.get("code", "")).strip()
            status, payload = redeem_coupon_atomic(username, code)
            self._json(status, payload)
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedWalletHandler).serve_forever()


if __name__ == "__main__":
    main()
