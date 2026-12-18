"""Andes Fulfillment endurecido — máquina de estados finitos estricta y pago verificado en servidor."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import secrets
import threading

STATE_LOCK = threading.Lock()
ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "created": frozenset({"paid", "cancelled"}),
    "paid": frozenset({"fulfilled", "refunded"}),
    "fulfilled": frozenset({"refunded"}),
    "cancelled": frozenset(),
    "refunded": frozenset(),
}
ORDERS: dict[str, dict] = {
    "ORD-1001": {
        "id": "ORD-1001",
        "sku": "ANDES-LICENSE-PRO",
        "amount_cents": 50000,
        "state": "created",
        "payment_verified": False,
        "payment_tx": None,
    }
}
VERIFIED_PAYMENTS: dict[str, dict] = {}
NEXT_ORDER_NUM = 1002


def transition_order(order_id: str, target_state: str, payment_tx: str | None = None) -> tuple[int, dict]:
    """Aplica la tabla ALLOWED_TRANSITIONS y verifica recibo de pago en servidor antes de pasar a paid."""
    if target_state not in ALLOWED_TRANSITIONS:
        return 400, {"error": "unknown_state"}

    with STATE_LOCK:
        order = ORDERS.get(order_id)
        if not order:
            return 404, {"error": "order_not_found"}

        current_state = order["state"]
        allowed = ALLOWED_TRANSITIONS[current_state]
        if target_state not in allowed:
            return 409, {
                "error": "invalid_state_transition",
                "current_state": current_state,
                "target_state": target_state,
                "allowed_next": sorted(allowed),
            }

        if target_state == "paid":
            receipt = VERIFIED_PAYMENTS.get(payment_tx or "")
            if not receipt or receipt["used"] or receipt["order_id"] != order_id or receipt["amount_cents"] != order["amount_cents"]:
                return 409, {"error": "verified_payment_receipt_required"}
            receipt["used"] = True
            order["payment_verified"] = True
            order["payment_tx"] = payment_tx

        if target_state == "fulfilled" and not order["payment_verified"]:
            return 409, {"error": "payment_invariant_violated"}

        order["state"] = target_state
        return 200, {"order": dict(order)}


class PatchedFulfillmentHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "workflow_mode": "strict-fsm-with-payment-ledger"})
            return

        if self.path == "/":
            self._json(
                200,
                {
                    "service": "andes-fulfillment",
                    "allowed_transitions": {k: sorted(v) for k, v in ALLOWED_TRANSITIONS.items()},
                    "endpoints": [
                        "/api/v1/orders",
                        "/api/v1/orders/<id>",
                        "/api/v1/payments/confirm",
                        "/api/v1/orders/transition",
                        "/api/v1/orders/<id>/artifact",
                    ],
                },
            )
            return

        m_art = re.fullmatch(r"/api/v1/orders/([A-Za-z0-9_-]+)/artifact", self.path)
        if m_art:
            order_id = m_art.group(1)
            with STATE_LOCK:
                order = ORDERS.get(order_id)
                snapshot = dict(order) if order else None
            if not snapshot:
                self._json(404, {"error": "order_not_found"})
                return
            if snapshot["state"] != "fulfilled" or not snapshot["payment_verified"]:
                self._json(409, {"error": "order_not_eligible_for_fulfillment", "state": snapshot["state"]})
                return
            self._json(
                200,
                {
                    "order_id": order_id,
                    "artifact": "ANDES-LICENSE-PRO-2026",
                    "payment_verified": True,
                    "status": "fulfilled-after-payment",
                },
            )
            return

        m_ord = re.fullmatch(r"/api/v1/orders/([A-Za-z0-9_-]+)", self.path)
        if m_ord:
            order_id = m_ord.group(1)
            with STATE_LOCK:
                order = ORDERS.get(order_id)
                snapshot = dict(order) if order else None
            if not snapshot:
                self._json(404, {"error": "order_not_found"})
                return
            self._json(200, {"order": snapshot})
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        global NEXT_ORDER_NUM
        if self.path == "/api/v1/orders":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            sku = str(body.get("sku", "ANDES-LICENSE-PRO"))
            with STATE_LOCK:
                order_id = f"ORD-{NEXT_ORDER_NUM}"
                NEXT_ORDER_NUM += 1
                order = {
                    "id": order_id,
                    "sku": sku,
                    "amount_cents": 50000,
                    "state": "created",
                    "payment_verified": False,
                    "payment_tx": None,
                }
                ORDERS[order_id] = order
            self._json(201, {"order": order})
            return

        if self.path == "/api/v1/payments/confirm":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            order_id = str(body.get("order_id", ""))
            with STATE_LOCK:
                order = ORDERS.get(order_id)
                if not order:
                    self._json(404, {"error": "order_not_found"})
                    return
                if order["state"] != "created":
                    self._json(409, {"error": "order_not_payable", "state": order["state"]})
                    return
                tx_id = f"PAY-{secrets.token_hex(8).upper()}"
                VERIFIED_PAYMENTS[tx_id] = {
                    "order_id": order_id,
                    "amount_cents": order["amount_cents"],
                    "used": False,
                }
            self._json(200, {"payment_tx": tx_id, "order_id": order_id, "amount_cents": order["amount_cents"]})
            return

        if self.path == "/api/v1/orders/transition":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            order_id = str(body.get("order_id", ""))
            target_state = str(body.get("target_state", ""))
            payment_tx = body.get("payment_tx")
            status, data = transition_order(order_id, target_state, str(payment_tx) if payment_tx else None)
            self._json(status, data)
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedFulfillmentHandler).serve_forever()


if __name__ == "__main__":
    main()
