# Lab 79 — Control de Acceso en Capa de Enlace

**Capítulo:** XVI (*Protocolos de Red Perimetrales (T'inkiy)*)  
**Cliente ficticio:** Qollqa SwitchNAC · **Puerto:** `8079/tcp`

El conmutador asigna acceso directo a la VLAN de producción validando únicamente la dirección MAC en una tabla plana (MAC Authentication Bypass) sin requerir certificado EAP-TLS.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Deshabilitar el respaldo MAB hacia VLANs de producción, exigir autenticación IEEE 802.1X EAP-TLS verificando firma HMAC/CA del certificado, vinculación MAC, vigencia temporal y estado activo del dispositivo para asignar dinámicamente la VLAN.
