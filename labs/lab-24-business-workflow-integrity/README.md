# Lab 24 — Integridad de Flujos de Negocio

**Capítulo:** V (*Control de Acceso (Kichay)*)  
**Cliente ficticio:** Andes Fulfillment · **Puerto:** `8024/tcp`

El motor de órdenes expone `POST /api/v1/orders/transition` para avanzar el ciclo de vida de un pedido, pero acepta cualquier estado objetivo válido en el catálogo (`created -> fulfilled`) sin exigir la tabla de transiciones ni comprobación de pago previo (`paid`).

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Definir una máquina de estados finitos explícita (`ALLOWED_TRANSITIONS`), rechazar saltos ilegales con `409 Conflict`, vincular la transición a `paid` con confirmación criptográfica del ledger de pagos en servidor y validar los invariantes antes de entregar artefactos.
