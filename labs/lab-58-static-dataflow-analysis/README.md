# Lab 58 — Análisis Estático de Flujo de Datos

**Capítulo:** XII (*Descubrimiento de Vulnerabilidades (K'uskikuy)*)  
**Cliente ficticio:** Kuskikuy SASTGate · **Puerto:** `8058/tcp`

La puerta CI únicamente verifica validez sintáctica mediante ast.parse sin rastrear propagación de datos no confiables desde fuentes de entrada hasta sumideros sensibles.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Implementar un analizador de flujo con ast.NodeVisitor que propague contaminación desde fuentes no confiables hasta sumideros sensibles, bloqueando con 422 cualquier ruta que no atraviese sanitize_param.
