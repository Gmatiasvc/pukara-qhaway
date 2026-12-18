# Lab 29 — Invariancia Observacional en Consultas

**Capítulo:** VI (*Inyección en Motores de Datos (Ch'uya)*)  
**Cliente ficticio:** Urku Accounts · **Puerto:** `8029/tcp`

El servicio de consulta de cuentas construye la cláusula WHERE por interpolación de cadenas y devuelve diferencias observables (estado y conteo) según el resultado dinámico del predicado, creando un oráculo sobre atributos privados.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Validar username con ^[a-z0-9._-]{3,32}$, ejecutar consultas parametrizadas proyectando exclusivamente columnas públicas (username, tier) y emitir respuestas de estructura y longitud uniformes independientes de campos privados.
