# Lab 30 — Mitigación de Canales Temporales SQL

**Capítulo:** VI (*Inyección en Motores de Datos (Ch'uya)*)  
**Cliente ficticio:** Suyay Audit · **Puerto:** `8030/tcp`

El servicio de consulta de registros construye sentencias SQL sin parametrizar sobre el parámetro ref, registra la función auxiliar COMPUTE_WEIGHT(n) en SQLite y reporta elapsed_ms en la respuesta JSON, exponiendo un canal temporal medible.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Validar ref con ^[A-Z0-9-]{3,24}$, usar consultas parametrizadas (WHERE ref = ?), omitir funciones de pausa en SQLite e instalar conn.set_progress_handler con presupuesto estricto de opcodes VM.
