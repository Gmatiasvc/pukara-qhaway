# Lab 83 — Seguridad en Tuberías de Integración

**Capítulo:** XVII (*Infraestructura Nativa de Nube (Phuyu)*)  
**Cliente ficticio:** Chaski CI-OIDC · **Puerto:** `8083/tcp`

El servicio de entrega de credenciales entrega un secreto estático de producción incluso en flujos disparados por pull_request_target o bifurcaciones externas sin verificar identidad OIDC.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Eliminar secretos estáticos de despliegue, aislar con HTTP 403 todos los eventos pull_request/pull_request_target y bifurcaciones externas (fork_pr=True) sin acceso a secretos, y exigir un token OIDC efímero firmado con reclamaciones verificadas (sub exacto, event_type push y rama main).
