# Lab 91 — Ingeniería de Telemetría y Detección

**Capítulo:** XIX (*Arquitectura Defensiva Integral (Amachay)*)  
**Cliente ficticio:** Qhawariy SIEMEngine · **Puerto:** `8092/tcp`

El motor `Qhawariy SIEMEngine` recibe eventos operativos en `POST /api/v1/siem/ingest` en texto libre sin validación de esquema JSON, sin exigir `correlation_id` ni marca temporal ISO, almacena credenciales sin redacción y carece de reglas de correlación en ventana deslizante para alertar sobre ráfagas de fallos.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Imponer esquema JSON estricto con `correlation_id` obligatorio y marca temporal ISO-8601 con zona horaria, aplicar redacción recursiva de claves sensibles (`authorization`, `password`, `token`, `cookie`, `api_key`) y patrones JWT/Bearer antes de persistir logs, y evaluar ráfagas de eventos fallidos por actor sobre una ventana deslizante temporal de 60 segundos.
