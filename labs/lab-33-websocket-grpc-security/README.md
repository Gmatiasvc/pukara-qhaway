# Lab 33 — Seguridad en WebSockets y gRPC

**Capítulo:** VI (*Inyección en Motores de Datos (Ch'uya)*)  
**Cliente ficticio:** Kuntur Stream · **Puerto:** `8033/tcp`

La pasarela `Kuntur Stream` acepta el handshake WebSocket en `GET /ws/handshake` desde cualquier cabecera `Origin` sin verificar token de sesión, entregando eventos internos confidenciales. Asimismo, el método RPC `POST /grpc/TelemetryService/GetSummary` confía directamente en la cabecera no firmada `x-role` y carece de validación estricta de esquema sobre el mensaje de solicitud.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Validar coincidencia exacta de `Origin` contra lista blanca (`https://portal.kuntur.local`), exigir token HMAC-SHA256 válido y vigente tanto en `/ws/handshake` como en cada invocación gRPC ignorando cabeceras `x-role` no firmadas, y aplicar validación estricta de tipos, rangos y campos permitidos sobre los mensajes RPC.
