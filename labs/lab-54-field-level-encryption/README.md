# Lab 54 — Cifrado Selectivo a Nivel de Campo

**Capítulo:** XI (*Ingeniería de Privacidad (Waqaychay)*)  
**Cliente ficticio:** Waqaychay PatientVault · **Puerto:** `8054/tcp`

El servicio almacena identificadores nacionales y diagnósticos médicos en claro dentro de SQLite y expone un volcado completo de registros en GET /api/v1/records/dump sin controles de autorización ni protección criptográfica a nivel de campo.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Cifrar cada campo sensible con sobres autenticados AEAD (clave derivada por campo, nonce aleatorio único, AAD vinculado a fila/campo y etiqueta HMAC-SHA256), reemplazar columnas consultables en claro por índices ciegos HMAC-SHA256(blind_key, valor) y exigir autorización explícita antes de proyectar datos.
