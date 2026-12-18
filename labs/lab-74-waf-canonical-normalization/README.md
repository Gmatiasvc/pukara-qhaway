# Lab 74 — Normalización Canónica frente a Filtros WAF

**Capítulo:** XV (*Segmentación y Tránsito en Red (Puriy)*)  
**Cliente ficticio:** Chaski EdgeWAF · **Puerto:** `8074/tcp`

El WAF perimetral aplica una regla de prefijo literal antes de decodificar secuencias porcentuales o normalizar mayúsculas y segmentos relativos, generando una discrepancia semántica con el enrutador backend.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar decodificación porcentual iterativa acotada rechazando doble codificación con 400, normalizar minúsculas y barras con posixpath.normpath antes del filtro WAF y evaluar los prefijos restringidos sobre la ruta canónica final.
