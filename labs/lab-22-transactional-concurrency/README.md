# Lab 22 — Consistencia Transaccional ante Concurrencia

**Capítulo:** V (*Control de Acceso (Kichay)*)  
**Cliente ficticio:** Qollqa Credits · **Puerto:** `8022/tcp`

El endpoint `POST /api/v1/coupons/redeem` ejecuta una lectura previa (`SELECT`) seguida de procesamiento en memoria y una escritura tardía (`UPDATE`) sin bloqueo ni transacción `BEGIN IMMEDIATE`, exponiendo una ventana TOCTOU bajo peticiones simultáneas.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Serializar el estado crítico con `threading.Lock` y transacción SQLite `BEGIN IMMEDIATE`, aplicando actualización atómica condicional `UPDATE coupons SET redeemed = 1 WHERE code = ? AND redeemed = 0` y verificando `cursor.rowcount == 1`.
