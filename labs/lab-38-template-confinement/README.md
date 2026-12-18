# Lab 38 — Confinamiento en Motores de Plantillas

**Capítulo:** VII (*Fronteras de Ejecución en Servidor (Yaykuy)*)  
**Cliente ficticio:** Chaski Mailer · **Puerto:** `8038/tcp`

El renderizador acepta plantillas enviadas por el cliente y resuelve rutas con punto sobre el diccionario interno de contexto, mezclando el plano de datos con la estructura de la plantilla.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Restringir el renderizado a plantillas fijas seleccionadas por template_id en servidor, proyectar únicamente claves en ALLOWED_FIELDS y aplicar html.escape en cada sustitución.
