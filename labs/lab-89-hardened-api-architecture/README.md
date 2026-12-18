# Lab 89 — Arquitectura Endurecida de Servicios API

**Capítulo:** XIX (*Arquitectura Defensiva Integral (Amachay)*)  
**Cliente ficticio:** Amachay CoreAPI · **Puerto:** `8089/tcp`

La API interna `Amachay CoreAPI` expone un buscador de proyectos sobre `sqlite3` sin verificar criptográficamente el token del cliente, permitiendo consultas sin filtro por `tenant_id`, construcción SQL por concatenación de cadenas y devolución de columnas internas completas en el DTO de salida.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Imponer verificación criptográfica HMAC-SHA256 de tokens con expiración y audiencia, extraer `tenant_id` exclusivamente de los claims verificados, validar DTOs de entrada con lista blanca estricta (rechazando campos extra con HTTP 422), parametrizar todas las consultas `sqlite3` con `?`, proyectar únicamente los campos públicos en la respuesta e inyectar cabeceras HTTP defensivas en todas las respuestas.
