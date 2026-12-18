# Lab 78 — Túneles Criptográficos con WireGuard

**Capítulo:** XVI (*Protocolos de Red Perimetrales (T'inkiy)*)  
**Cliente ficticio:** Andes TunnelGate · **Puerto:** `8078/tcp`

El servicio evalúa descriptores de pares WireGuard sin restringir claves públicas contra una lista fija ni acotar las rutas permitidas, habilitando el envío de tráfico arbitrario hacia la red interna.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Verificar peer_pubkey contra PEER_ALLOWLIST con comparación constante, validar subredes específicas y disjuntas con ipaddress.ip_network rechazando 0.0.0.0/0 o solapamientos y confirmar que source_ip pertenezca a las rutas allowed_ips del par.
