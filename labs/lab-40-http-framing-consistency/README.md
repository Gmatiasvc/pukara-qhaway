# Lab 40 — Consistencia de Enmarcado HTTP

**Capítulo:** VII (*Fronteras de Ejecución en Servidor (Yaykuy)*)  
**Cliente ficticio:** Pukara EdgeProxy · **Puerto:** `8040/tcp`

El parser de borde delimita el cuerpo usando Content-Length mientras que el servidor trasero prioriza Transfer-Encoding cuando ambos encabezados coexisten, generando ambigüedad en las fronteras de mensajes HTTP/1.1.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar validación estricta RFC 9112 en borde y backend rechazando con 400 Bad Request la coexistencia de Content-Length y Transfer-Encoding, Content-Length duplicados inconsistentes o Transfer-Encoding no canónico.
