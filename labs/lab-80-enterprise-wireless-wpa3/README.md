# Lab 80 — Seguridad Inalámbrica Empresarial

**Capítulo:** XVI (*Protocolos de Red Perimetrales (T'inkiy)*)  
**Cliente ficticio:** Wamani WLANPolicy · **Puerto:** `8080/tcp`

El punto de acceso acepta degradación hacia suites heredadas sin Protected Management Frames (802.11w) y omite validar el pin SHA-256 del certificado RADIUS durante la asociación.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Restringir la asociación inalámbrica a WPA3-Enterprise y WPA3-SAE, exigir Protected Management Frames en modo required y validar la huella SHA-256 fijada del servidor RADIUS mediante hmac.compare_digest.
