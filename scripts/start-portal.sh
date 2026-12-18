#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${ROOT_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
export PORTAL_BIND_IP="${PORTAL_BIND_IP:-127.0.0.1}"
export PORTAL_PORT="${PORTAL_PORT:-8090}"

echo "Iniciando Pukara Qhaway Lab Control en http://${PORTAL_BIND_IP}:${PORTAL_PORT}"
exec python3 -m portal.server
