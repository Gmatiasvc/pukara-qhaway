# Lab 72 — Microsegmentación y Control de Bastiones

**Capítulo:** XV (*Segmentación y Tránsito en Red (Puriy)*)  
**Cliente ficticio:** Puriy NetMatrix · **Puerto:** `8072/tcp`

El enrutador interno simula tránsito entre las zonas DMZ, APP, BASTION y CORE_DB en una topología plana sin matriz default-deny ni verificación MFA en sesiones administrativas.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Imponer una matriz default-deny por zona y puerto que restrinja el acceso a CORE_DB exclusivamente desde APP en puerto 5432 o desde BASTION tras verificar un token MFA firmado con HMAC.
