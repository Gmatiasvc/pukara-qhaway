# Lab 81 — Control de Identidad IAM y Metadatos

**Capítulo:** XVII (*Infraestructura Nativa de Nube (Phuyu)*)  
**Cliente ficticio:** Phuyu MetadataIAM · **Puerto:** `8081/tcp`

El servicio de metadatos responde directamente a peticiones GET sin requerir sesión IMDSv2 y asigna una política IAM con comodines administrativos globales.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Exigir protocolo IMDSv2 de dos fases mediante PUT /latest/api/token con TTL acotado entre 1 y 21600 segundos, rechazar cabeceras proxy como X-Forwarded-For con HTTP 403, verificar token HMAC temporal en GET y restringir la política IAM a acciones y recursos explícitos sin comodines.
