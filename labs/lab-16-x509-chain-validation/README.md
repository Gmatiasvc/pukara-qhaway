# Lab 16 — Validación Completa de Cadenas X.509 (RFC 5280)

**Capítulo:** IV (*Chimpuy — Infraestructura de Clave Pública*)  
**Cliente ficticio:** Chimpuy Trust Broker · **Puerto:** `8016/tcp`

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```
