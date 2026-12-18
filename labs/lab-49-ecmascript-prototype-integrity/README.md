# Lab 49 — Integridad de Prototipos en ECMAScript

**Capítulo:** IX (*Aislamiento en el Navegador (Llanthu)*)  
**Cliente ficticio:** Kuntur ConfigMerger · **Puerto:** `8049/tcp`

El motor de fusión recursiva en POST /api/v1/preferences/merge procesa objetos JSON sin filtrar claves especiales (__proto__, constructor, prototype), permitiendo mutar la plantilla compartida DEFAULT_PROTOTYPE.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Rechazar con 400 las claves reservadas (__proto__, constructor, prototype) en cualquier nivel de anidamiento de objetos y listas, y construir copias frescas por petición partiendo de valores por defecto inmutables con types.MappingProxyType.
