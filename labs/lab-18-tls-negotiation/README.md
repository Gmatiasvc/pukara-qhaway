# Lab 18 — Negociación TLS 1.3, ECDHE y Cabecera HSTS

**Capítulo:** IV (*Chimpuy — Infraestructura de Clave Pública*)  
**Cliente ficticio:** Ayllu Edge TLS Policy · **Puerto:** `8018/tcp`

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```
