# Lab 76 — Detección Estadística de Tráfico Periódico

**Capítulo:** XV (*Segmentación y Tránsito en Red (Puriy)*)  
**Cliente ficticio:** Qhawariy FlowAnalyzer · **Puerto:** `8076/tcp`

El analizador evalúa únicamente umbrales de volumen total de bytes por flujo sin medir la regularidad temporal de los intervalos entre envíos ni contrastar el destino contra hosts salientes autorizados.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Calcular los intervalos entre marcas temporales consecutivas con statistics.mean y statistics.stdev, obtener CV = stdev / mean y emitir alerta con bloqueo HTTP 403 cuando CV < 0.15 hacia destinos fuera de ALLOWED_EGRESS_HOSTS.
