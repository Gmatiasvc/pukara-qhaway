# Lab 87 — Observabilidad en el Kernel con eBPF

**Capítulo:** XVIII (*Forense Digital e Instrumentación (Qhawariy)*)  
**Cliente ficticio:** Pukara SyscallTap · **Puerto:** `8087/tcp`

El monitor de eventos registra llamadas al sistema de forma pasiva sin correlacionar el perfil del servicio (`web-api`) frente a rutas o conexiones fuera de su comportamiento esperado.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Correlacionar eventos eBPF por `(workload_profile, syscall, target_path)` contra una lista blanca declarativa de comportamiento esperado, bloqueando desviaciones y redactando credenciales en telemetría.
