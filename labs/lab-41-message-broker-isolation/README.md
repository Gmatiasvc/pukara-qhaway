# Lab 41 — Aislamiento en Brókers de Mensajería

**Capítulo:** VIII (*Sistemas Distribuidos Asíncronos (Chaski)*)  
**Cliente ficticio:** Chaski Broker · **Puerto:** `8041/tcp`

El simulador de bróker gestiona colas de eventos multi-inquilino (events.public.*, events.tenant_a.*, events.tenant_b.*) sin autenticar al principal ni aplicar aislamiento por prefijo de tópico.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Autenticar cada operación con token HMAC-SHA256 de principal, validar sintaxis canónica del tópico y aplicar una matriz ACL estricta por prefijo (events.<principal>.* y events.public.*) rechazando con 403 cualquier acceso fuera de ámbito.
