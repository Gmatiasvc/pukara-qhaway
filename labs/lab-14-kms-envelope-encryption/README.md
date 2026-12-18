# Lab 14 — Cifrado por Sobres con KMS y Trasplante sin AAD

**Capítulo:** III (*Pakay — Integridad Criptográfica*)  
**Cliente ficticio:** Killa Document KMS · **Puerto:** `8014/tcp`

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```
