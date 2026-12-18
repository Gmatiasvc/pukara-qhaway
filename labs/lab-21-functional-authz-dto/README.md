# Lab 21 — Autorización Funcional e Integridad de DTOs

**Capítulo:** V (*Control de Acceso (Kichay)*)  
**Cliente ficticio:** Chaski Workspace · **Puerto:** `8021/tcp`

El servicio de perfiles aplica el cuerpo JSON recibido en `PATCH /api/v1/profile` directamente sobre el registro del usuario (permitiendo modificar `role`), mientras que el endpoint administrativo `/api/v1/admin/audit-export` solo comprueba autenticación sin exigir rol `admin`.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Filtrar toda entrada de `PATCH /api/v1/profile` mediante un DTO estricto con lista blanca explícita (`display_name`, `locale`), rechazar campos privilegiados con `400` e imponer verificación RBAC obligatoria (`role == 'admin'`, `403` en caso contrario) en `/api/v1/admin/audit-export`.
