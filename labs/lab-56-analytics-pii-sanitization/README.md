# Lab 56 — Saneamiento de Identificadores en Tuberías Analíticas

**Capítulo:** XI (*Ingeniería de Privacidad (Waqaychay)*)  
**Cliente ficticio:** Mayu Telemetry · **Puerto:** `8056/tcp`

La tubería de ingestión registra trazas de auditoría conservando correos electrónicos, documentos nacionales de identidad y cabeceras Authorization o tokens secretos en texto claro tanto en memoria como en el endpoint de consulta.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar una tubería obligatoria de saneamiento antes de persistir y devolver eventos: eliminar recursivamente campos prohibidos (Authorization, Cookie, x-api-key, tokens crudos) y reemplazar correos, documentos nacionales y credenciales detectados por seudónimos HMAC-SHA256 deterministas (tok_<hex>).
