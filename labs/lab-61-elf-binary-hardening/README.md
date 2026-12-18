# Lab 61 — Endurecimiento de Binarios ELF

**Capítulo:** XII (*Descubrimiento de Vulnerabilidades (K'uskikuy)*)  
**Cliente ficticio:** Qhawariy ReleaseGate · **Puerto:** `8061/tcp`

La puerta de despliegue inspecciona descriptores JSON de compilación ELF (nx, pie, relro, canary) pero aprueba la publicación sin validar la activación de protecciones de memoria ni la arquitectura permitida.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Imponer una política obligatoria en la puerta de liberación que exija arquitectura permitida (x86_64), nx=True, pie=True, relro="full" y canary=True con tipos booleanos estrictos, rechazando artefactos débiles con 422.
