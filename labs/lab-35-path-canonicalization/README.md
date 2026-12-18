# Lab 35 — Canonicalización de Rutas en Disco

**Capítulo:** VII (*Fronteras de Ejecución en Servidor (Yaykuy)*)  
**Cliente ficticio:** Quipu Reports · **Puerto:** `8035/tcp`

El servicio inicializa un almacenamiento temporal aislado con reportes públicos en public_reports/ y secretos de configuración en private_config/. El endpoint GET /api/v1/reports/read concatena directamente el parámetro file sobre public_reports/ sin validar nombres de archivo ni permanencia dentro de la frontera pública.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Validar el nombre de archivo contra ^[a-zA-Z0-9_-]+\.txt$, canonicalizar con Path.resolve() y exigir resolved.is_relative_to(PUBLIC_DIR.resolve()), rechazando cualquier entrada fuera de frontera con 400 o 403.
