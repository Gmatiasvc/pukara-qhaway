# Lab 01 — Aislamiento de Servicios de Transporte y Banners

**Capítulo:** I (*Mask'ay — Superficie de Exposición*)  
**Cliente ficticio:** IntiPay FinTech S.A.  
**Formato de Flag:** `PQ{...}`

## Despliegue rápido

```bash
# Modo vulnerable (solo loopback o IP LAN dedicada)
LAB_BIND_IP=127.0.0.1 docker compose up -d --build

# Modo parcheado
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build

# Limpieza completa
docker compose down -v --remove-orphans
```

## Puertos expuestos (modo vulnerable)
- `8001/tcp`: Portal HTTP tras Nginx (`http://127.0.0.1:8001/`)
- `9101/tcp`: Demonio interno de telemetría mal enlazado a `0.0.0.0`

## Verificación automatizada
```bash
python3 verify/test_lab.py
```
