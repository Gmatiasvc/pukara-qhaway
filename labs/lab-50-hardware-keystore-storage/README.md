# Lab 50 — Resguardo Criptográfico Respaldado por Hardware

**Capítulo:** X (*Seguridad en Plataformas Móviles (Apaychay)*)  
**Cliente ficticio:** Apaychay VaultSync · **Puerto:** `8050/tcp`

El cliente móvil persiste tokens y secretos de sesión en preferencias compartidas locales con respaldos habilitados (allow_backup=True) sin envoltorio criptográfico vinculado al Keystore de hardware.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Deshabilitar respaldos exportables (allow_backup=False), envolver las credenciales de sesión mediante una clave no exportable respaldada por hardware (Keystore/Secure Enclave) con autenticación HMAC ligada al contexto y evitar almacenar o serializar secretos en claro.
