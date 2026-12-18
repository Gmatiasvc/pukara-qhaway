# Lab 17 — Revocación OCSP Stapling: Fail-Open frente a Fail-Closed

**Capítulo:** IV (*Chimpuy — Infraestructura de Clave Pública*)  
**Cliente ficticio:** Suyu OCSP Stapler · **Puerto:** `8017/tcp`

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```
