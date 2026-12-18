# Lab 69 — Particionamiento con Linux Capabilities

**Capítulo:** XIV (*Seguridad en el Núcleo Linux (Pukara)*)  
**Cliente ficticio:** Andes CapGate · **Puerto:** `8069/tcp`

El controlador de admisión acepta perfiles de servicio con capacidades equivalentes a superusuario (CAP_SYS_ADMIN, CAP_DAC_OVERRIDE), UID privilegiado y sin la restricción no_new_privs, permitiendo acceso directo a una bóveda local.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar principio de mínimo privilegio limitando las capacidades permitidas exclusivamente a CAP_NET_BIND_SERVICE, exigir no_new_privs == True, imponer ejecución bajo usuario no root (uid >= 1000) y bloquear la lectura directa de bóvedas locales.
