# Lab 65 — Desbordamientos Enteros en Dimensionamiento

**Capítulo:** XIII (*Integridad del Montículo Dinámico (Ukhupi)*)  
**Cliente ficticio:** Kuntur BufferSizer · **Puerto:** `8065/tcp`

El calculador de tamaño emula aritmética entera sin signo de 32 bits sin verificar desbordamientos al multiplicar cantidad de elementos por tamaño unitario, generando asignaciones insuficientes respecto al conteo declarado.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Exigir enteros positivos estrictos (excluyendo booleanos), comprobar ausencia de desbordamiento sobre enteros arbitrarios de Python antes de multiplicar (item_size > 0 and count <= MAX_BUFFER_BYTES // item_size) y devolver HTTP 400 cuando se exceda MAX_BUFFER_BYTES.
