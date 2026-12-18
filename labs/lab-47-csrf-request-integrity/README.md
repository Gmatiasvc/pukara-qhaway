# Lab 47 — Integridad de Peticiones entre Sitios

**Capítulo:** IX (*Aislamiento en el Navegador (Llanthu)*)  
**Cliente ficticio:** Inti Settings · **Puerto:** `8047/tcp`

El servicio emite cookies de sesión sin atributo SameSite y procesa actualizaciones de correo electrónico en POST /api/v1/settings/email confiando únicamente en la cookie recibida, sin validar cabeceras Origin/Sec-Fetch-Site ni token anti-CSRF vinculado a la sesión.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Emitir cookies con SameSite=Lax; HttpOnly, validar estrictamente la cabecera Origin esperada (y rechazar Sec-Fetch-Site cross-site) y exigir un token X-CSRF-Token vinculado a la sesión verificado mediante hmac.compare_digest.
