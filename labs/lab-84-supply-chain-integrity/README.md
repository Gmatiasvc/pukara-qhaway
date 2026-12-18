# Lab 84 — Integridad de la Cadena de Suministro

**Capítulo:** XVII (*Infraestructura Nativa de Nube (Phuyu)*)  
**Cliente ficticio:** Suyay ArtifactRegistry · **Puerto:** `8084/tcp`

El instalador acepta especificaciones de versión flotantes y omite comprobar el resumen sha256_digest y la firma de procedencia SBOM contra el lockfile fijado.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Exigir versiones exactas fijadas en LOCKFILE_DIGESTS, verificar igualdad exacta de sha256_digest en tiempo constante con hmac.compare_digest, exigir sbom_verified=True y validar firma HMAC de procedencia SLSA rechazando cualquier discrepancia con HTTP 422.
