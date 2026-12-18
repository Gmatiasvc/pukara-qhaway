# Lab 51 — Confinamiento de Enlaces Profundos

**Capítulo:** X (*Seguridad en Plataformas Móviles (Apaychay)*)  
**Cliente ficticio:** Chaski MobileRouter · **Puerto:** `8051/tcp`

El despachador móvil acepta esquemas personalizados (apaychay://) y parámetros next_url o action sin comprobar asociación verificada de dominio (assetlinks) ni token de autorización firmado.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Restringir el enrutamiento exclusivamente a App Links / Universal Links HTTPS sobre el dominio verificado (app.apaychay.local), validar rutas y acciones contra listas blancas estrictas, prohibir redirecciones next_url arbitrarias y exigir un action_token HMAC válido con verification_state == verified.
