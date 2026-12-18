# Lab 75 — Integridad de Mecanismos de Arranque

**Capítulo:** XV (*Segmentación y Tránsito en Red (Puriy)*)  
**Cliente ficticio:** Suyay BootGuard · **Puerto:** `8075/tcp`

El servicio evalúa descriptores de unidades de arranque sin comprobar su resumen SHA-256 canónico ni la firma HMAC del manifiesto autorizado, permitiendo cargar definiciones modificadas.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Calcular el resumen hashlib.sha256 canónico de cada descriptor de unidad, verificar la coincidencia contra un manifiesto firmado con HMAC usando hmac.compare_digest y enviar a cuarentena con HTTP 403 toda unidad no firmada o alterada.
