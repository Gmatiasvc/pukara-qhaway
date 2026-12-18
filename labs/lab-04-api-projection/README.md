# Lab 04 — Proyección Mínima en Contratos de API y OpenAPI

**Capítulo:** I (*Mask'ay — Superficie de Exposición*)  
**Cliente ficticio:** Chasqui Identity API  
**Puerto:** `8004/tcp`

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```
