# Lab 42 — Integridad Temporal en Webhooks

**Capítulo:** VIII (*Sistemas Distribuidos Asíncronos (Chaski)*)  
**Cliente ficticio:** Kuntur Hooks · **Puerto:** `8042/tcp`

El receptor procesa notificaciones JSON de eventos financieros sin validar firma HMAC-SHA256, marca temporal (X-Webhook-Timestamp) ni unicidad del nonce, aceptando solicitudes sin autenticar, expiradas o reenviadas.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Verificar firma HMAC-SHA256 sobre f'{ts}.{nonce}.{raw_body}' mediante hmac.compare_digest, validar X-Webhook-Timestamp dentro de una ventana máxima de 300 segundos y registrar nonces en caché thread-safe rechazando duplicados con 409 Conflict.
