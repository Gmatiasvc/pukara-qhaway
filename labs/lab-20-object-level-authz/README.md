# Lab 20 — Autorización a Nivel de Objeto

**Capítulo:** V (*Control de Acceso (Kichay)*)  
**Cliente ficticio:** Kuntur Billing · **Puerto:** `8020/tcp`

El portal asigna identificadores numéricos secuenciales a las facturas y consulta SQLite únicamente por `id` en `/api/v1/invoices/<id>` sin comprobar si la factura pertenece al `tenant_id` de la sesión autenticada.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Reemplazar identificadores secuenciales por `UUIDv4`, filtrar estrictamente toda consulta SQLite por `(id, tenant_id)` derivado de la sesión verificada y responder `404` uniforme ante inexistencia o falta de pertenencia al inquilino.
