"""Andes Fulfillment — escenario vulnerable de salto de flujo de negocio (created -> fulfilled)."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import threading

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_24_business_workflow_integrity}")
STATE_LOCK = threading.Lock()
VALID_STATES = {"created", "paid", "fulfilled", "cancelled", "refunded"}
ORDERS: dict[str, dict] = {
    "ORD-1001": {
        "id": "ORD-1001",
        "sku": "ANDES-LICENSE-PRO",
        "amount_cents": 50000,
        "state": "created",
        "paid": False,
    }
}
NEXT_ORDER_NUM = 1002


class FulfillmentHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "workflow_mode": "unconstrained-transitions"})
            return

        if self.path == "/":
            self._json(
                200,
                {
                    "service": "andes-fulfillment",
                    "sample_order": "ORD-1001",
                    "endpoints": [
                        "/api/v1/orders",
                        "/api/v1/orders/<id>",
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
            if snapshot["state"] != "fulfilled":
                self._json(409, {"error": "order_not_fulfilled", "state": snapshot["state"]})
                return
            self._json(
                200,
                {
                    "order_id": order_id,
                    "artifact": "ANDES-LICENSE-PRO-2026",
                    "paid": snapshot["paid"],
                    "flag": FLAG,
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
                order = {"id": order_id, "sku": sku, "amount_cents": 50000, "state": "created", "paid": False}
                ORDERS[order_id] = order
            self._json(201, {"order": order})
            return

        if self.path == "/api/v1/orders/transition":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            order_id = str(body.get("order_id", ""))
            target_state = str(body.get("target_state", ""))
            if target_state not in VALID_STATES:
                self._json(400, {"error": "unknown_state"})
                return
            with STATE_LOCK:
                order = ORDERS.get(order_id)
                if not order:
                    self._json(404, {"error": "order_not_found"})
                    return
                # Defecto: acepta cualquier transición de estado sin validar FSM ni pago previo
                order["state"] = target_state
                if target_state == "paid":
                    order["paid"] = True
                snapshot = dict(order)
            self._json(200, {"order": snapshot})
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), FulfillmentHandler).serve_forever()


if __name__ == "__main__":
    main()
