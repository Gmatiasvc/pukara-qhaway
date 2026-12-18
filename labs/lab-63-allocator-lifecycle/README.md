# Lab 63 — Ciclo de Vida en Asignadores Dinámicos

**Capítulo:** XIII (*Integridad del Montículo Dinámico (Ukhupi)*)  
**Cliente ficticio:** Ukhupi ArenaTracker · **Puerto:** `8063/tcp`

El asignador por ranuras reutiliza índices tras una liberación sin invalidar identificadores previos ni limpiar el contenido almacenado, permitiendo que referencias antiguas accedan a datos de asignaciones posteriores.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Emitir manejadores generacionales (slot_id, generation), ejecutar borrado determinista de datos al liberar cada ranura, incrementar el contador generacional y rechazar lecturas con generación vencida mediante HTTP 410 Gone.
