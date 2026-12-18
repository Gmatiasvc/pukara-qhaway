"""Aplicación Flask endurecida mediante factoría por rol de despliegue (Lab 02)."""

import os
from flask import Flask, jsonify

SHIPMENTS = {
    "KL-2026-001": {"origin": "Lima", "destination": "Cusco", "state": "en_transito"},
    "KL-2026-002": {"origin": "Callao", "destination": "Arequipa", "state": "entregado"},
}


def create_app(role: str | None = None) -> Flask:
    """Construye la aplicación aislando completamente el plano administrativo del público."""
    resolved_role = role or os.environ.get("APP_ROLE", "public")
    application = Flask(__name__)

    @application.get("/health")
    def health():
        return jsonify({"status": "ok", "service": "kuntur-tracking"})

    @application.get("/api/tracking/<shipment_id>")
    def tracking(shipment_id: str):
        item = SHIPMENTS.get(shipment_id)
        if not item:
            return jsonify({"error": "shipment_not_found"}), 404
        return jsonify({"shipment_id": shipment_id, **item})

    if resolved_role == "admin":
        @application.get("/admin/diagnostics")
        def admin_diagnostics():
            return jsonify({"status": "isolated-admin-plane"})

    return application


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
