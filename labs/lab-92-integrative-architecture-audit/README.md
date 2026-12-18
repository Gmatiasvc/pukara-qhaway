# Lab 92 — Estudio de Caso Integrador

**Capítulo:** XIX (*Arquitectura Defensiva Integral (Amachay)*)  
**Cliente ficticio:** Amachay PlatformSuite · **Puerto:** `8093/tcp`

La suite monolítica `Amachay PlatformSuite` concentra gestión de órdenes por inquilino (`/api/v1/orders`), búsqueda en `sqlite3` (`/api/v1/orders/search`) y recepción de eventos asíncronos (`/api/v1/events/webhook`). En su diseño inicial permisivo carece de verificación de inquilino, construye SQL mediante formato de cadena, acepta webhooks sin firma ni protección contra repetición y omite trazabilidad criptográfica encadenada.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Integrar defensa en profundidad transversal en los cuatro planos de la plataforma: verificación criptográfica HMAC-SHA256 de tokens con aislamiento estricto por `tenant_id`, consultas SQLite parametrizadas con marcadores `?` y proyección mínima de DTO, verificación obligatoria de firma HMAC + ventana temporal de 300s + nonce único contra repetición en webhooks, cabeceras HTTP defensivas y registro de auditoría encadenado por SHA-256.
