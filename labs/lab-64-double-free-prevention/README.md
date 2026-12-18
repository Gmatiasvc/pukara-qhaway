# Lab 64 — Prevención de Liberaciones Duplicadas

**Capítulo:** XIII (*Integridad del Montículo Dinámico (Ukhupi)*)  
**Cliente ficticio:** Wari ChunkPool · **Puerto:** `8064/tcp`

El gestor de lista libre acepta liberaciones repetidas sobre un mismo identificador de bloque sin comprobar su estado previo, produciendo entradas duplicadas en la lista libre y alias entre asignaciones subsecuentes.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Mantener una máquina de estados estricta por bloque (ALLOCATED, QUARANTINED, FREED) protegida con threading.Lock, rechazar liberaciones duplicadas o de bloques no asignados con HTTP 409 Conflict y garantizar unicidad en la lista libre.
