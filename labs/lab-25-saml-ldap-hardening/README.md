# Lab 25 — Federación SAML y Consultas de Directorio

**Capítulo:** V (*Control de Acceso (Kichay)*)  
**Cliente ficticio:** Pachamama IAM · **Puerto:** `8025/tcp`

El Service Provider valida la firma HMAC sobre una `<Assertion>` referenciada pero extrae `<NameID>` con búsqueda global sobre todo el documento XML (vulnerable a XML Signature Wrapping). Además, `/api/v1/directory/search` interpola la entrada sin escape RFC 4515 en un filtro LDAP.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Rechazar DTD/XXE y documentos con más de un `<Assertion>`, extraer `<NameID>` exclusivamente desde el subárbol `<Assertion>` cuya firma HMAC fue validada junto con `<Audience>` y ventana temporal, y aplicar escape RFC 4515 (`\5c`, `\2a`, `\28`, `\29`, `\00`) en toda consulta de directorio.
