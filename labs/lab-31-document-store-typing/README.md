# Lab 31 — Tipado Estricto en Bases Documentales

**Capítulo:** VI (*Inyección en Motores de Datos (Ch'uya)*)  
**Cliente ficticio:** Wari Docs · **Puerto:** `8031/tcp`

El servicio `Wari Docs` evalúa los filtros recibidos en `POST /api/v1/auth/verify` directamente sobre la colección de documentos de usuario en memoria. Al no restringir el tipo de `username` y `password` a cadenas escalares, un diccionario JSON con operadores de comparación (`{"op": "ne", "value": ""}`) transforma la verificación de igualdad en una condición verdadera para la cuenta privilegiada.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Validar estrictamente tipos escalares primitivos (`isinstance(val, str)` con límites de longitud y rechazo de bytes nulos) antes de construir el filtro de búsqueda, rechazar objetos o tipos no textuales con `400 Bad Request`, indexar usuarios por identificador escalar exacto y verificar secretos en tiempo constante con `hmac.compare_digest`.
