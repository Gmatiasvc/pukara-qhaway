# Lab 13 — Unicidad de Nonces en Cifrado por Flujo de Claves

**Capítulo:** III (*Pakay — Integridad Criptográfica*)  
**Cliente ficticio:** Anti-Counter Vault · **Puerto:** `8013/tcp`

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```
