# Lab 66 — Inspección Estática de Binarios Compilados

**Capítulo:** XIII (*Integridad del Montículo Dinámico (Ukhupi)*)  
**Cliente ficticio:** Qhawariy SymbolAudit · **Puerto:** `8066/tcp`

El auditor de metadatos binarios aprueba artefactos compilados que conservan tablas de símbolos de depuración y literales sensibles en la sección de solo lectura (.rodata), sin exigir delegación declarativa hacia un KMS externo.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Exigir binarios depurados (stripped == True y symtab_entries == 0), escanear todas las cadenas estáticas de .rodata para bloquear secretos o claves embebidas y validar una referencia declarativa a un proveedor KMS externo, devolviendo HTTP 422 ante cualquier incumplimiento.
