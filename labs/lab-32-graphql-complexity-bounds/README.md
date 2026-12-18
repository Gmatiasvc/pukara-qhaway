# Lab 32 — Acotación de Complejidad en GraphQL

**Capítulo:** VI (*Inyección en Motores de Datos (Ch'uya)*)  
**Cliente ficticio:** Tambo Graph · **Puerto:** `8032/tcp`

El motor `Tambo Graph` expone un único endpoint `POST /graphql` con relaciones cíclicas (`teams -> members -> team`), introspección habilitada (`__schema`) y ausencia de cotas de profundidad o coste por alias. Adicionalmente, el campo administrativo `internalConfig` carece de autorización por rol de sesión.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Deshabilitar la introspección (`__schema`, `__type`, `__typename`), analizar estáticamente el AST GraphQL antes de la ejecución imponiendo profundidad máxima (`MAX_DEPTH = 3`) y presupuesto de complejidad (`MAX_COST = 20`), rechazar lotes no autorizados y validar autorización basada en token HMAC firmado por cada campo administrativo.
