# Lab 37 — Filtrado de Solicitudes Salientes

**Capítulo:** VII (*Fronteras de Ejecución en Servidor (Yaykuy)*)  
**Cliente ficticio:** Tawa LinkPreview · **Puerto:** `8037/tcp`

El servicio resuelve en memoria metadatos de enlaces contra un catálogo estático simulado (sin abrir red real), pero acepta cualquier esquema o dirección destino sin restringir dominios permitidos ni filtrar rangos IP internos.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Exigir esquema https, validar hostname contra una lista blanca estricta y verificar la IP resuelta mediante ipaddress.ip_address rechazando con 403 direcciones loopback, privadas, link-local, reservadas o multicast.
