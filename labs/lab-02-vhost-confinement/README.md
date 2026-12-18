# Lab 02 — Confinamiento de Anfitriones Virtuales y Plano Administrativo

**Capítulo:** I (*Mask'ay — Superficie de Exposición*)  
**Cliente ficticio:** Kuntur Logistics Corp.  
**Formato de Flag:** `PQ{...}`

## Despliegue rápido

```bash
# Modo vulnerable
LAB_BIND_IP=127.0.0.1 docker compose up -d --build

# Modo parcheado
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build

# Limpieza completa
docker compose down -v --remove-orphans
```

## Puertos expuestos
- `8002/tcp`: Proxy Nginx hacia Kuntur Logistics (`Host: portal.pukara.local` o fallback directo en `http://127.0.0.1:8002/`)

## Verificación automatizada
```bash
uv run --with flask python3 verify/test_lab.py
```
