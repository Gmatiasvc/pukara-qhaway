# Lab 05 — Gobernanza de Zonas DNS e Higiene en Repositorios

**Capítulo:** I (*Mask'ay — Superficie de Exposición*)  
**Cliente ficticio:** Qullqa Infra & DNS  
**Puerto:** `8005/tcp`

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```
