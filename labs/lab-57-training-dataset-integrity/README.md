# Lab 57 — Integridad en Conjuntos de Entrenamiento

**Capítulo:** XI (*Ingeniería de Privacidad (Waqaychay)*)  
**Cliente ficticio:** Suyay MLRegistry · **Puerto:** `8057/tcp`

El registro acepta lotes de entrenamiento sin comprobar firma HMAC sobre el manifiesto SHA-256, sin validar límites numéricos del esquema y sin controlar la tasa de etiquetas invertidas, además de exponer configuración interna en el estado del servicio.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Verificar firma HMAC-SHA256 sobre el hash SHA-256 canónico del lote antes de procesarlo, imponer esquema estricto con cotas numéricas finitas, poner en cuarentena cualquier lote cuya tasa de inversión de etiquetas supere MAX_OUTLIER_RATIO y no exponer configuración ni secretos internos en los endpoints de estado.
