# Lab 27 — Consultas Parametrizadas en SQL

**Capítulo:** VI (*Inyección en Motores de Datos (Ch'uya)*)  
**Cliente ficticio:** Qollqa Catalog · **Puerto:** `8027/tcp`

El servicio `Qollqa Catalog` consulta una base `sqlite3` en memoria con la tabla pública `products(id, category, name, public)` y la tabla interna `service_metadata(key, val)`. Al concatenar el parámetro `category` directamente en una cadena f-string SQL, la entrada del cliente puede alterar la estructura sintáctica de la consulta.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Validar estrictamente el parámetro `category` contra la expresión regular `^[a-z0-9_-]{1,32}$` y separar de forma irreversible el árbol sintáctico SQL de los datos mediante consultas parametrizadas con marcadores `?` en `sqlite3`.
