# Lab 59 — Fuzzing Guiado por Cobertura

**Capítulo:** XII (*Descubrimiento de Vulnerabilidades (K'uskikuy)*)  
**Cliente ficticio:** Pacha FrameParser · **Puerto:** `8059/tcp`

El decodificador procesa tramas hexadecimales con formato MAGIC + uint16 len + payload sin validar cabecera mínima, firma mágica, cota máxima ni coincidencia de longitud.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Validar tamaño mínimo de cabecera, firma mágica b"PQF1", límite MAX_PAYLOAD = 256 y coincidencia exacta len(payload) == declared_len antes de extraer el cuerpo, devolviendo 400 controlado sin volcados internos.
