# Lab 46 — Confinamiento del DOM mediante CSP

**Capítulo:** IX (*Aislamiento en el Navegador (Llanthu)*)  
**Cliente ficticio:** Llanthu Portal · **Puerto:** `8046/tcp`

La vista HTML principal refleja parámetros de aviso en el documento sin política Content-Security-Policy restrictiva, sin nonce por respuesta y sin cabeceras contra incrustación en marcos.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Generar un nonce criptográfico efímero por respuesta con secrets.token_urlsafe(16), emitir Content-Security-Policy estricta (default-src 'self'; script-src 'nonce-...' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'), añadir X-Frame-Options: DENY y escapar parámetros reflejados.
