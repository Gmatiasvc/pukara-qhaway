# Lab 39 — Deserialización Declarativa Segura

**Capítulo:** VII (*Fronteras de Ejecución en Servidor (Yaykuy)*)  
**Cliente ficticio:** Kuntur ConfigSync · **Puerto:** `8039/tcp`

El decodificador JSON despacha el campo type contra una tabla abierta de constructores (FACTORIES) en lugar de restringirse a un DTO declarativo cerrado de preferencias.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Eliminar el registro dinámico de constructores y validar estrictamente el JSON como diccionario cerrado con type igual a preference y campos tipados key: str y value: str.
