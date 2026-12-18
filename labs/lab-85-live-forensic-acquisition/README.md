# Lab 85 — Adquisición Forense en Sistemas Activos

**Capítulo:** XVIII (*Forense Digital e Instrumentación (Qhawariy)*)  
**Cliente ficticio:** Qhawariy EvidenceCollector · **Puerto:** `8085/tcp`

El servicio de recolección recopila artefactos de sistemas activos sin operar en modo solo lectura ni respetar el orden de volatilidad RFC 3227, alterando contadores internos del origen y omitiendo huellas SHA-256 de custodia.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar adquisición sobre instantánea inmutable de solo lectura sin alterar la fuente viva, imponer orden estricto de volatilidad RFC 3227 y sellar cada artefacto con SHA-256 y manifiesto firmado por HMAC.
