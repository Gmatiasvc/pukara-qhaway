# Lab 52 — Fijación de Certificados en Transporte Móvil

**Capítulo:** X (*Seguridad en Plataformas Móviles (Apaychay)*)  
**Cliente ficticio:** Pukara PinGuard · **Puerto:** `8052/tcp`

El cliente móvil valida únicamente que la cadena presentada derive de una autoridad presente en el almacén del sistema o del usuario, omitiendo la comprobación criptográfica de la huella SPKI fijada.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Fijar exclusivamente las huellas SHA-256 de SubjectPublicKeyInfo ({PRIMARY_SPKI_PIN, BACKUP_SPKI_PIN}) comparadas mediante hmac.compare_digest, exigir anclas de confianza del sistema (excluyendo almacenes de usuario) y abortar el enlace con 403 ante cualquier fallo de pin.
