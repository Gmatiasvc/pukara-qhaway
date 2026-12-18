# Lab 07 — Derivación Resistente a Memoria y Tiempo Constante

**Capítulo:** II (*Rikch'ay — Autenticación Criptográfica*)  
**Cliente ficticio:** Wanka Vault Gateway · **Puerto:** `8007/tcp`

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```
