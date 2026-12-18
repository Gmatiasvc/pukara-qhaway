# Lab 90 — Endurecimiento de Contenedores

**Capítulo:** XIX (*Arquitectura Defensiva Integral (Amachay)*)  
**Cliente ficticio:** Pukara CISValidator · **Puerto:** `8091/tcp`

El servicio `Pukara CISValidator` evalúa manifiestos declarativos de despliegue antes de programar contenedores en producción. En su configuración inicial, el evaluador admite especificaciones que ejecutan procesos como `root` (`user_uid: 0`), permiten escritura en el sistema de archivos raíz, deshabilitan `seccomp` y conceden capacidades Linux adicionales.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar evaluación integral conforme al CIS Docker Benchmark: UID no privilegiado (`user_uid >= 1000`), sistema de archivos raíz inmutable (`read_only_rootfs: true`), revocación total de capacidades (`capabilities_drop == ["ALL"]` sin `capabilities_add`), bloqueo de escalada (`no_new_privs: true`), perfil `seccomp_profile == "RuntimeDefault"` y cuotas acotadas de CPU/memoria, devolviendo HTTP 422 con informe por control ante cualquier desviación.
