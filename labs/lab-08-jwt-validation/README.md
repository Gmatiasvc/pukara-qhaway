# Lab 08 — Validación Estricta de Tokens JWT y Lista Blanca de Algoritmos

**Capítulo:** II (*Rikch'ay — Autenticación Criptográfica*)  
**Cliente ficticio:** Sayri API Gateway · **Puerto:** `8008/tcp`

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```
