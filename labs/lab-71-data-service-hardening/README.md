# Lab 71 — Endurecimiento de Servicios de Datos

**Capítulo:** XIV (*Seguridad en el Núcleo Linux (Pukara)*)  
**Cliente ficticio:** Qollqa CacheGuard · **Puerto:** `8071/tcp`

El servicio de caché clave-valor atiende solicitudes sin autenticación ACL (usuario default activo y protected-mode deshabilitado), permite comandos administrativos peligrosos como CONFIG_GET y FLUSHALL, y admite enlaces en 0.0.0.0.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Deshabilitar el usuario default y exigir token ACL válido verificado en tiempo constante (verify_acl_auth), bloquear los comandos administrativos peligrosos (CONFIG_GET, CONFIG_SET, FLUSHALL, DEBUG) con HTTP 403 y restringir la interfaz de escucha exclusivamente a loopback o subredes privadas RFC 1918 controladas.
