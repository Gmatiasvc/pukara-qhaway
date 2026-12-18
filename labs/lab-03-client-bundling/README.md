# Lab 03 — Empaquetado Frontend, Source Maps y Secretos BFF

**Capítulo:** I (*Mask'ay — Superficie de Exposición*)  
**Cliente ficticio:** Ayllu Billing SaaS  
**Puerto:** `8003/tcp`

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```
