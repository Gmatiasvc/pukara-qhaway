# Lab 67 — Identidades POSIX y Enlazado Dinámico

**Capítulo:** XIV (*Seguridad en el Núcleo Linux (Pukara)*)  
**Cliente ficticio:** Pukara LinkerAudit · **Puerto:** `8067/tcp`

El servicio simula la resolución de bibliotecas compartidas de un binario con transición de privilegios (euid != ruid), pero omite la bandera AT_SECURE y permite variables ld_preload y rutas rpath relativas o fuera de directorios del sistema.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar la invariante AT_SECURE = (euid != ruid) rechazando ld_preload y rutas no canónicas durante transiciones de privilegio, y restringir la búsqueda dinámica exclusivamente a directorios canónicos confiables (/usr/lib/x86_64-linux-gnu y /lib/x86_64-linux-gnu) pertenecientes a root.
