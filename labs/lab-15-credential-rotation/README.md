# Lab 15 — Rotación Continua y Revocación de Claves de Servicio

**Capítulo:** III (*Pakay — Integridad Criptográfica*)  
**Cliente ficticio:** Urqu Service Mesh · **Puerto:** `8015/tcp`

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```
