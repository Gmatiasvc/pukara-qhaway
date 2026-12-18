# Lab 55 — Anonimización Formal

**Capítulo:** XI (*Ingeniería de Privacidad (Waqaychay)*)  
**Cliente ficticio:** Kuntur OpenStats · **Puerto:** `8055/tcp`

El portal exporta microdatos tabulares sin eliminar ni generalizar cuasi-identificadores exactos (zip_code, exact_age, role), permitiendo aislar registros únicos (k = 1) y vincular su atributo sensible.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar generalización por rangos sobre cuasi-identificadores (age_band, zip_prefix), suprimir estadísticamente toda clase de equivalencia con k < 3 o l < 2 en el atributo sensible y validar la invariante formal antes de exportar.
