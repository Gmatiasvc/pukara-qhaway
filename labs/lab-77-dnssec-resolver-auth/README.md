# Lab 77 — Autenticación Criptográfica en Resolución DNS

**Capítulo:** XVI (*Protocolos de Red Perimetrales (T'inkiy)*)  
**Cliente ficticio:** Tinkiy DNSValidator · **Puerto:** `8077/tcp`

El resolvedor evalúa respuestas RRset simuladas sin verificar la firma criptográfica rrsig frente al ancla de confianza TRUST_ANCHOR de la zona ni controlar la vigencia temporal del registro.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Validar la firma HMAC-SHA256 en tiempo constante sobre la tupla canónica (qname, rdata, key_tag, ttl) y su ventana de vigencia temporal contra TRUST_ANCHOR, devolviendo HTTP 403 SERVFAIL ante cualquier registro sin firmar, expirado o alterado.
