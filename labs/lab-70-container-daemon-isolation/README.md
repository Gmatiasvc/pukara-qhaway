# Lab 70 — Aislamiento del Daemon de Contenedores

**Capítulo:** XIV (*Seguridad en el Núcleo Linux (Pukara)*)  
**Cliente ficticio:** Wamani RuntimeGuard · **Puerto:** `8070/tcp`

El validador de manifiestos de despliegue permite contenedores con bandera privileged=true, compartición de namespaces del anfitrión (host_pid) y montajes directos del socket del daemon (/var/run/docker.sock) o de la raíz del sistema host (/).

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Imponer modo rootless (user_ns == True y uid != 0), exigir read_only_rootfs == True y privileged == False, bloquear cualquier namespace compartido con el anfitrión (host_pid, host_network, host_ipc) y prohibir el montaje de sockets del daemon o rutas críticas del sistema host.
