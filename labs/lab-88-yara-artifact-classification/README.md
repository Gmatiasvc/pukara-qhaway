# Lab 88 — Clasificación de Artefactos mediante YARA

**Capítulo:** XVIII (*Forense Digital e Instrumentación (Qhawariy)*)  
**Cliente ficticio:** Tambo ArtifactScanner · **Puerto:** `8088/tcp`

El escáner de artefactos clasifica ficheros basándose únicamente en su extensión nominal (`.txt` o `.png`) sin examinar marcadores internos, coherencia de cabecera mágica ni entropía de Shannon.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Clasificar artefactos exclusivamente mediante reglas estructurales multi-condición (cabeceras mágicas, marcadores internos y umbral de entropía de Shannon) ignorando extensiones declaradas por el usuario.
