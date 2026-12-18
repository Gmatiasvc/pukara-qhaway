# Lab 26 — Autenticación Corporativa con Kerberos

**Capítulo:** V (*Control de Acceso (Kichay)*)  
**Cliente ficticio:** Wamani AD · **Puerto:** `8026/tcp`

El controlador de dominio mantiene la cuenta heredada `svc_legacy` con la bandera `DONT_REQUIRE_PREAUTH` y admite `RC4_HMAC` (`etype 23`). Además, el servicio TGS carece de ACL estricta por SPN y concede tickets para `HTTP/vault.wamani.local` a cualquier principal con TGT válido.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Eliminar `DONT_REQUIRE_PREAUTH` y rechazar cuentas con esa bandera, exigir `PA-ENC-TIMESTAMP` verificado en tiempo constante con ventana <= 300s, restringir tipos de cifrado exclusivamente a `AES256_CTS_HMAC_SHA1`, rotar claves de servicio de alta entropía e imponer ACL explícita por cada SPN en TGS-REQ.
