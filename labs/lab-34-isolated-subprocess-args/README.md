# Lab 34 — Ejecución Aislada de Subprocesos

**Capítulo:** VII (*Fronteras de Ejecución en Servidor (Yaykuy)*)  
**Cliente ficticio:** Puka NetCheck · **Puerto:** `8034/tcp`

El despachador en memoria acepta una cadena libre command y la segmenta por separadores (;, &, |) sin imponer estructura de arreglo ni restringir los comandos internos disponibles.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Sustituir la cadena libre segmentada por separadores por un arreglo estructurado argv: [tool, host] de exactamente dos cadenas, restringiendo tool a {"ping-check", "dns-check"} y validando host contra ^[a-zA-Z0-9.-]{1,64}$.
