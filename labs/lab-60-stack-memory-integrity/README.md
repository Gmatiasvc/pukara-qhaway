# Lab 60 — Integridad de la Pila en Memoria

**Capítulo:** XII (*Descubrimiento de Vulnerabilidades (K'uskikuy)*)  
**Cliente ficticio:** Ukhupi FrameModel · **Puerto:** `8060/tcp`

El modelo de marco [buffer(16), canary, control_slot] copia entradas en POST /api/v1/stack/write sin comprobar longitud máxima ni validar la integridad del canary antes de consultar o transicionar estados.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar verificación estricta de cota (len(data) <= 16) antes de escribir en el búfer de ranuras, generar un canary criptográfico único por instancia y comprobar su integridad mediante hmac.compare_digest antes de cualquier transición o lectura diagnóstica.
