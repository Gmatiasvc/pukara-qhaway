# Lab 12 — Extensión de Longitud Merkle-Damgård frente a HMAC

**Capítulo:** III (*Pakay — Integridad Criptográfica*)  
**Cliente ficticio:** Rumi Signer API · **Puerto:** `8012/tcp`

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```
