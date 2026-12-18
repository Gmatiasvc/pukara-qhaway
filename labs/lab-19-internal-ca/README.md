# Lab 19 — Autoridades Certificadoras Internas y Autorización SAN en mTLS

**Capítulo:** IV (*Chimpuy — Infraestructura de Clave Pública*)  
**Cliente ficticio:** Kuntur Internal PKI · **Puerto:** `8019/tcp`

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```
