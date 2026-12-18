# Lab 44 — Agotamiento por Descompresión y Colisiones

**Capítulo:** VIII (*Sistemas Distribuidos Asíncronos (Chaski)*)  
**Cliente ficticio:** Suyay Archive · **Puerto:** `8044/tcp`

El servicio descomprime flujos zlib mediante zlib.decompress sin cota de bytes de salida ni razón de expansión y analiza metadata_json sin limitar tamaño, profundidad máxima ni número total de claves.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar descompresión acotada con zlib.decompressobj().decompress(data, MAX_DECOMPRESSED_BYTES + 1), rechazar con 413 razones de expansión > 20x o tamaños excesivos y validar iterativamente metadata_json con límites de tamaño, profundidad <= 5 y claves <= 100.
