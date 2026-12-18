"""Aplicación Flask de Kuntur Logistics Corp. — escenario vulnerable Lab 02."""

import os
from flask import Flask, jsonify, request

app = Flask(__name__)

DIAGNOSTICS_TOKEN = os.environ.get("ADMIN_DIAGNOSTICS_TOKEN", "pq_demo_diag_token_9f3a")
FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_02_leaked_env_and_admin_plane}")

SHIPMENTS = {
    "KL-2026-001": {"origin": "Lima", "destination": "Cusco", "state": "en_transito"},
    "KL-2026-002": {"origin": "Callao", "destination": "Arequipa", "state": "entregado"},
}


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "kuntur-tracking"})


@app.get("/api/tracking/<shipment_id>")
def tracking(shipment_id: str):
    item = SHIPMENTS.get(shipment_id)
    if not item:
        return jsonify({"error": "shipment_not_found"}), 404
    return jsonify({"shipment_id": shipment_id, **item})


# Defecto estructural: plano administrativo montado en la misma instancia pública
@app.get("/admin/diagnostics")
def admin_diagnostics():
    token = request.headers.get("X-Diagnostics-Token") or request.args.get("token", "")
    if token != DIAGNOSTICS_TOKEN:
        return (
            jsonify(
                {
                    "error": "unauthorized",
                    "detail": "Falta cabecera X-Diagnostics-Token válida.",
                }
            ),
            401,
        )
    return jsonify(
        {
            "env": "staging",
            "db_pool": "active",
            "debug_flags": True,
            "flag": FLAG,
        }
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
