# Lab 09 — Gestión de Claves Asimétricas JWKS y Confusión de Algoritmo

**Capítulo:** II (*Rikch'ay — Autenticación Criptográfica*)  
**Cliente ficticio:** Tampu Federation Hub · **Puerto:** `8009/tcp`

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```
