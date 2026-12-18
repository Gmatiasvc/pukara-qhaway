# Lab 23 — Delegación Segura con OAuth 2.0

**Capítulo:** V (*Control de Acceso (Kichay)*)  
**Cliente ficticio:** Inti SSO · **Puerto:** `8023/tcp`

El endpoint `/oauth/authorize` valida `redirect_uri` mediante prefijo laxo (`startswith("http://app.inti.local")`) y omite los controles `state` y PKCE (`S256`). Asimismo, `/oauth/token` intercambia códigos sin verificar `code_verifier` ni coincidencia exacta de `redirect_uri`.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar lista blanca exacta de `redirect_uri`, exigir `state` obligatorio, imponer PKCE `S256` verificando `BASE64URL(SHA256(code_verifier)) == code_challenge` con `hmac.compare_digest`, comprobar `redirect_uri` exacto en `/oauth/token` y consumir el código en un solo uso.
