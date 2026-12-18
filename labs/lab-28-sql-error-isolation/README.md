# Lab 28 — Aislamiento de Errores en Motores Relacionales

**Capítulo:** VI (*Inyección en Motores de Datos (Ch'uya)*)  
**Cliente ficticio:** Mayu Inventory · **Puerto:** `8028/tcp`

El servicio `Mayu Inventory` consulta una base `sqlite3` en memoria con la tabla `items(sku, stock)` interpolando el parámetro `sku` directamente en la sentencia SQL. Ante una excepción `sqlite3.Error`, el manejador retorna un diagnóstico interno detallado con el error del motor, la consulta SQL cruda y `debug_flag`.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Validar el identificador `sku` contra `^[A-Z0-9-]{3,24}$` devolviendo `400`, emplear consultas SQLite parametrizadas (`WHERE sku = ?`) y aislar todas las excepciones internas tras respuestas HTTP `500` opacas con `{"error": "storage_unavailable", "trace_id": ...}`.
