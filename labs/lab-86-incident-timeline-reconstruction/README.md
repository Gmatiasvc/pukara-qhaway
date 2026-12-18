# Lab 86 — Reconstrucción Cronológica de Incidentes

**Capítulo:** XVIII (*Forense Digital e Instrumentación (Qhawariy)*)  
**Cliente ficticio:** Quipu AuditChain · **Puerto:** `8086/tcp`

La bitácora operativa permite modificar registros históricos sin invalidar una cadena de hashes ni comprobar monotonicidad de marcas MACB.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar bitácora exclusivamente append-only donde cada registro incluye el hash SHA-256 del registro anterior y exigir marcas temporales MACB no decrecientes.
