# Lab 73 — Confidencialidad en Tránsito Interno

**Capítulo:** XV (*Segmentación y Tránsito en Red (Puriy)*)  
**Cliente ficticio:** Tambo ServiceMesh · **Puerto:** `8073/tcp`

El plano de datos interno opera en modo permisivo y acepta descriptores de transporte en texto claro o sin verificación mTLS ni lista blanca estricta de identidades SPIFFE.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Deshabilitar el modo permisivo de la malla de servicios exigiendo protocol igual a mtls, mtls_verified booleano True y coincidencia exacta de identidad spiffe://pukara.local/... contra una lista blanca explícita.
