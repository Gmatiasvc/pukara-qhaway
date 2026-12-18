# Lab 53 — Endurecimiento de Pasarelas Móviles

**Capítulo:** X (*Seguridad en Plataformas Móviles (Apaychay)*)  
**Cliente ficticio:** Tambo MobileBFF · **Puerto:** `8053/tcp`

La pasarela móvil autentica operaciones privilegiadas confiando únicamente en una clave de API estática compartida y en cabeceras autodeclaradas por el cliente (X-Device-Integrity: passed), sin desafío criptográfico ni limitador de tasa.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Sustituir las cabeceras autodeclaradas y claves estáticas por un flujo de desafío-respuesta (POST /api/v1/bff/challenge) con atestación HMAC firmada vinculada a dispositivo y nonce de un solo uso, junto a un limitador de tasa por ventana deslizante (RATE_LIMIT_PER_WINDOW = 5, 429).
