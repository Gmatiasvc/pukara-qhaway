# Lab 48 — Gobierno de Políticas CORS

**Capítulo:** IX (*Aislamiento en el Navegador (Llanthu)*)  
**Cliente ficticio:** Andes DataAPI · **Puerto:** `8048/tcp`

El servicio responde a GET y OPTIONS /api/v1/profile/keys reflejando dinámicamente cualquier cabecera Origin recibida dentro de Access-Control-Allow-Origin junto con Access-Control-Allow-Credentials: true.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar una lista blanca estática exacta ALLOWED_ORIGINS = {"https://portal.andes.local"}, emitir Access-Control-Allow-Origin junto con Vary: Origin únicamente para orígenes permitidos y omitir cabeceras CORS rechazando con 403 los orígenes externos o null.
