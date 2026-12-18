#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "XIX",
  quechua: "Amachay",
  quechua-meaning: "Defensa coordinada y detección multicapa",
  title: "Arquitectura Defensiva Integral",
  summary: "Cierre integrador dedicado a la ingeniería de sistemas resilientes: defensa en profundidad formalizada, modelado de amenazas STRIDE, endurecimiento de APIs FastAPI, confinamiento de contenedores según CIS Benchmark, telemetría JSON con detección estadística y auditoría arquitectónica de una plataforma multi-servicio.",
  accent: rgb("#1e3a8a"),
)

== Principios de Defensa en Profundidad

En la tradición andina que da nombre a esta obra, _Amachay_ designa el acto deliberado de proteger, resguardar y sostener una estructura frente a presiones externas. En ingeniería de ciberseguridad, dicho principio se traduce en pasar de la remediación reactiva de fallos aislados al diseño sistémico de arquitecturas defensivas verificables. Ningún control individual —por sofisticado que sea su algoritmo criptográfico o su regla de filtrado— puede garantizar inmunidad absoluta ante defectos de implementación, errores de configuración o deriva operativa. La resiliencia emerge de componer capas heterogéneas e independientes de prevención, confinamiento y detección temprana.

Este capítulo cierra el recorrido de _Pukara Qhaway_ integrando cuatro pilares técnicos sobre una base formal común: el endurecimiento de servicios web en FastAPI, el confinamiento estricto de contenedores conforme a CIS Docker Benchmark, la instrumentación de telemetría JSON redactada con detección determinista y estadística, y la auditoría arquitectónica integral de una plataforma de seis servicios.

=== Modelos Formales de Contención, Riesgo y Detección Estadística

Sea un sistema protegido por $k$ capas defensivas dispuestas en serie —por ejemplo, borde HTTP, validación de esquemas, control de acceso criptográfico, aislamiento del núcleo y monitoreo continuo—. Si cada capa $i in {1, dots, k}$ presenta una probabilidad residual de fallo $p_i in (0, 1)$ frente a una clase de amenaza dada, y las capas operan con modos de fallo estadísticamente independientes, la probabilidad conjunta de que un evento adverso atraviese simultáneamente todas las barreras y la probabilidad acumulada de contención defensiva vienen dadas por:

$ P_"fallo" = product_(i=1)^k p_i, quad quad P_"def" = 1 - product_(i=1)^k p_i $

Esta formulación evidencia por qué la heterogeneidad tecnológica es un requisito estructural y no un adorno organizativo. Cuando dos controles comparten la misma base de código, biblioteca de análisis sintáctico o credencial de ejecución, sus fallos exhiben un coeficiente de correlación positiva $rho in [0, 1]$. Bajo un modelo de dependencia de fallo común de primer orden, la probabilidad efectiva de compromiso se degrada conforme a:

$ P_"fallo"^"corr" = p_1 dot product_(i=2)^k (p_i + rho (1 - p_i)) $

Cuando $rho -> 1$, el producto colapsa hacia $p_1$ y las capas adicionales dejan de aportar contención real. En consecuencia, la arquitectura defensiva exige combinar mecanismos de naturaleza distinta: verificación formal de tipos en espacio de usuario, consultas parametrizadas en el motor relacional, capacidades restringidas en el kernel Linux y observabilidad fuera de banda.

Para priorizar inversiones de ingeniería sobre un portafolio real de activos, el riesgo residual $R_"risk"$ de un componente se cuantifica combinando su probabilidad de exposición $P_"exp" in [0, 1]$, el impacto operativo normalizado $S_"imp" in [0, 10]$ y la eficacia agregada de los controles desplegados $C_"def" = P_"def" in [0, 1)$:

$ R_"risk" = P_"exp" dot S_"imp" dot (1 - C_"def") = P_"exp" dot S_"imp" dot P_"fallo" $

Toda barrera preventiva admite una tasa de fallo no nula ($P_"fallo" > 0$). Por ello, la ingeniería de detección actúa como capa transversal que acorta el tiempo medio de detección ($"MTTD"$) y el tiempo medio de respuesta ($"MTTR"$). Dado un flujo temporal de métricas operativas $x_t$ (tasa de respuestas `4xx` / `5xx`, entropía de rutas HTTP o latencia de autenticación) observado sobre una ventana base con media $mu_"base"$ y desviación estándar $sigma_"base" > 0$, el puntaje tipificado $z$-score evalúa la desviación instantánea:

$ z_t = (x_t - mu_"base") / sigma_"base" $

Un detector calibrado dispara una alerta cuando $|z_t| >= tau_"z"$, lo que equivale lógicamente a identificar una salida estadísticamente significativa del régimen estacionario:

$ |z_t| >= tau_"z" <==> x_t in.not (mu_"base" - tau_"z" sigma_"base", mu_"base" + tau_"z" sigma_"base") $

Bajo una distribución estacionaria aproximadamente normal $H_0: x_t tilde cal(N)(mu_"base", sigma_"base"^2)$, la tasa esperada de falsos positivos $"fpr"$ depende de forma monótona del umbral $tau_"z"$ mediante la función de distribución acumulada normal estándar $Phi$:

$ "fpr" = 2 (1 - Phi(tau_"z")) $

Al elegir $tau_"z" = 3.0$, se obtiene $"fpr" approx 0.0027$, equilibrando sensibilidad operativa y fatiga de alertas; cuando la serie presenta colas pesadas, el estimador clásico $(mu_"base", sigma_"base")$ se complementa con la mediana y la desviación absoluta mediana para preservar la robustez frente a picos espurios.

#diagram-frame(caption: [Arquitectura de defensa en profundidad en tres planos y ciclo cerrado de detección estadística.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Plano de Borde* \ TLS, Rate Limit y Cabeceras], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((1, 0), [*Plano de Aplicación* \ Pydantic v2, JWT y SQL Param.], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((2, 0), [*Plano de Ejecución* \ CIS Container, `read_only`, UID], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((0, 1), [*Respuesta y Ajuste* \ Cuarentena y Parche], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((1, 1), [*Motor de Detección* \ Reglas + $z$-score + Entropía], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((2, 1), [*Telemetría JSON* \ Redacción y Trazas], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", text(size: 7pt)[tráfico\ filtrado], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", text(size: 7pt)[contexto\ mínimo], label-side: top, label-sep: 4pt),
    edge((2, 0), (2, 1), "->", text(size: 7pt)[eventos], label-side: right, label-sep: 4pt),
    edge((1, 0), (2, 1), "->", text(size: 7pt)[logs API], label-side: left, label-sep: 4pt),
    edge((2, 1), (1, 1), "->", text(size: 7pt)[series $x_t$], label-side: bottom, label-sep: 4pt),
    edge((1, 1), (0, 1), "->", text(size: 7pt)[alerta\ $|z_t| >= tau_"z"$], label-side: bottom, label-sep: 4pt),
    edge((0, 1), (0, 0), "->", text(size: 7pt)[política\ adaptativa], label-side: left, label-sep: 4pt),
  )
]

=== Modelado de Amenazas STRIDE Aplicado a Servicios Modernos

El modelado STRIDE descompone sistemáticamente las superficies de riesgo en seis categorías ortogonales vinculadas a propiedades de seguridad bien definidas. En lugar de producir listas genéricas de verificación, su valor académico y profesional reside en asociar cada frontera de confianza con controles arquitectónicos verificables y señales observables en telemetría.

#table(
  columns: (0.95fr, 0.85fr, 0.9fr, 1.35fr, 1.25fr),
  inset: 6pt,
  align: left,
  table.header(
    [*Categoría STRIDE*],
    [*Propiedad*],
    [*Frontera*],
    [*Control Arquitectónico*],
    [*Señal en Telemetría*],
  ),
  [*Spoofing* \ (Suplantación)],
  [Autenticación],
  [Cliente -> API],
  [JWT firmado con `Ed25519` (`EdDSA`), rotación de claves públicas (`kid`) y validación estricta de `iss`, `aud` y `exp`.],
  [Picos `401`, fallos de firma `EdDSA` y ráfagas de tokens expirados o con `alg` inválido.],
  [*Tampering* \ (Manipulación)],
  [Integridad],
  [API -> BD y FS],
  [Validación Pydantic v2 con `extra="forbid"`, SQL parametrizado en SQLAlchemy y sistema de archivos `read_only: true`.],
  [Aumento de `422`, rechazos de esquema y eventos de escritura denegada en el contenedor.],
  [*Repudiation* \ (Repudio)],
  [No repudio],
  [API -> Logs],
  [Registros JSON estructurados inmutables con `request_id`, marca temporal UTC ISO-8601 y sujeto autenticado.],
  [Ausencia de `request_id`, brechas en secuencia de eventos o discrepancia en relojes.],
  [*Information Disclosure* \ (Divulgación)],
  [Confidencialidad],
  [API -> Cliente y Logs],
  [Redacción automática de secretos en logs, `HSTS`, `CSP`, errores genéricos `500` y aislamiento de red interna.],
  [Intentos de redacción disparados, lecturas masivas `200` anómalas y alta entropía en rutas.],
  [*Denial of Service* \ (Denegación)],
  [Disponibilidad],
  [Borde -> API y Host],
  [Limitación de tasa distribuida en Redis, límites `pids_limit`, memoria, CPU y `tmpfs` acotado en Docker.],
  [Incremento de `429`, saturación de cola de workers y $z$-score sostenido en latencia.],
  [*Elevation of Privilege* \ (Elevación)],
  [Autorización],
  [Contenedor -> Kernel],
  [Usuario UID no privilegiado, `cap_drop: [ALL]`, `no-new-privileges`, RBAC explícito y roles mínimos en PostgreSQL.],
  [Respuestas `403` repetidas, intentos de `exec` no autorizados y violaciones de política.],
)

#callout(kind: "azul", title: "Principio de Verificabilidad Defensiva")[
  Un control de seguridad solo se considera desplegado cuando satisface tres condiciones simultáneas: existe como código declarativo bajo control de versiones, posee una prueba automatizada (`pytest`) que falla si el control se degrada, y emite telemetría estructurada que permite medir su eficacia en operación continua.
]

== Arquitectura Endurecida de Servicios API

Las APIs REST modernas construidas sobre FastAPI concentran simultáneamente la deserialización de entradas no confiables, la verificación de identidad, el control de flujo y la mediación hacia bases de datos relacionales. En el entorno de referencia de la API, se construye una arquitectura endurecida que aplica el principio de _fallo cerrado_ (_fail-closed_) en cada frontera interna del proceso ASGI, combinando cinco controles ortogonales: validación estricta con Pydantic v2, consultas parametrizadas con SQLAlchemy 2.0, limitación de tasa distribuida en Redis, verificación de tokens JWT firmados con `Ed25519` y cabeceras HTTP defensivas inmutables.

=== Fundamento Teórico

Desde la teoría de lenguajes formales, una vulnerabilidad de entrada ocurre cuando un servicio acepta cadenas fuera de la gramática prevista y las propaga a intérpretes secundarios. Un esquema Pydantic v2 configurado con `extra="forbid"` y tipos acotados implementa un analizador total que restringe el espacio de entrada $cal(X)$ al subconjunto válido $cal(V) inter cal(D)_"dom"$ antes de alcanzar la lógica de negocio:

$ "admitir"(x) <==> (x in cal(V)_"schema") and (x in cal(D)_"dom") $

En la capa de persistencia, las consultas parametrizadas de SQLAlchemy preservan la invarianza del árbol de sintaxis abstracta (_AST_). Si $Q_"ast"$ denota la plantilla SQL compilada y $theta$ el vector de parámetros enlazados, el motor de base de datos garantiza que $theta$ se evalúa estrictamente como literal tipado y nunca altera la estructura gramatical de $Q_"ast"$. Esto anula la probabilidad de inyección estructural en esa frontera ($p_"sqli" -> 0$).

Para mitigar el abuso volumétrico y la fuerza bruta distribuida en despliegues con múltiples réplicas de `uvicorn`, el conteo local en memoria falla porque divide el límite efectivo entre $m$ procesos. Un limitador de ventana deslizante en Redis centraliza el estado mediante un conjunto ordenado por marca temporal: una petición recibida en el instante $t$ para la clave de identidad $u$ es admitida si y solo si la cardinalidad de eventos recientes respeta el presupuesto $B_"max"$ sobre la ventana $W$:

$ |"Req"_u (t - W, t]| < B_"max" <==> "estado" = 200, quad quad |"Req"_u (t - W, t]| >= B_"max" <==> "estado" = 429 $

Respecto a la autenticación sin estado, los tokens JWT firmados simétricamente (`HS256`) obligan a distribuir el mismo secreto entre el emisor y cada microservicio verificador, incrementando la superficie de compromiso. El esquema asimétrico `Ed25519` (`EdDSA` sobre curva de Edwards) separa estrictamente la clave privada de firma $k_"priv"$ de la clave pública de verificación $k_"pub"$, ofreciendo seguridad de 128 bits con firmas compactas de 64 bytes y resistencia determinista frente a reutilización de _nonces_. Al restringir el verificador a una lista blanca explícita (`algorithms=["EdDSA"]`), se elimina la confusión de algoritmos (`none` o degradación a HMAC).

=== Fronteras de Confianza

El flujo de una solicitud en la API endurecida atraviesa tres fronteras bien delimitadas: el borde de entrada donde se normalizan metadatos y se inyectan cabeceras de respuesta, la capa de políticas donde concurren el limitador distribuido, la validación Pydantic v2 y la verificación `Ed25519`, y la capa de datos aislada que interactúa con Redis y PostgreSQL mediante sesiones parametrizadas.

#diagram-frame(caption: [Fronteras de confianza y controles encadenados en la arquitectura de referencia FastAPI.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Borde ASGI* \ Cabeceras HTTP y `request_id`], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((1, 0), [*Políticas de API* \ Pydantic v2 + JWT `EdDSA`], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((2, 0), [*Capa de Persistencia* \ SQLAlchemy 2.0 Param.], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((1, 1), [*Redis Distribuido* \ Ventana Deslizante `429`], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((2, 1), [*PostgreSQL* \ Rol de Mínimo Privilegio], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", text(size: 7pt)[JSON sin\ confiar], label-side: top, label-sep: 4pt),
    edge((1, 0), (1, 1), "<->", text(size: 7pt)[cuota\ $B_"max"$], label-side: right, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", text(size: 7pt)[DTO\ validado], label-side: top, label-sep: 4pt),
    edge((2, 0), (2, 1), "<->", text(size: 7pt)[consulta\ enlazada], label-side: right, label-sep: 4pt),
  )
]

Cada frontera implementa una responsabilidad única: si el limitador distribuido rechaza una ráfaga en el plano de políticas, la solicitud nunca consume conexiones del _pool_ de PostgreSQL; y si una respuesta de error abandona la aplicación, el _middleware_ de borde garantiza de forma incondicional la emisión de `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff` y `Referrer-Policy: no-referrer`.

=== Diagnóstico del Defecto

Las auditorías de servicios FastAPI en producción revelan cinco causas raíz recurrentes: aceptación de diccionarios arbitrarios (`dict[str, Any]`) que habilitan asignación masiva; interpolación de cadenas en consultas `text(f"...")`; ausencia de control de tasa compartido entre réplicas; aceptación implícita de algoritmos JWT definidos por la cabecera del propio cliente; y omisión de cabeceras defensivas en respuestas de error. Para impedir regresiones, la suite `pytest` del servicio formaliza estos invariantes como pruebas unitarias obligatorias en integración continua.

#code-block(title: "Suite de verificación defensiva para los controles de FastAPI", lang: "python", ```python
import time
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from app.hardened_api import app, set_public_key_for_tests, reset_rate_limiter

@pytest.fixture
def auth_keys():
    priv = Ed25519PrivateKey.generate()
    set_public_key_for_tests(priv.public_key())
    reset_rate_limiter()
    return priv

def _make_token(priv_key, alg="EdDSA", exp_offset=300):
    payload = {"sub": "analyst-01", "aud": "pukara-api", "iss": "pukara-idp",
               "exp": int(time.time()) + exp_offset}
    return jwt.encode(payload, priv_key, algorithm=alg)

def test_security_headers_and_strict_schema(auth_keys):
    client = TestClient(app)
    token = _make_token(auth_keys)
    resp = client.post(
        "/v1/records/search",
        headers={"Authorization": f"Bearer {token}"},
        json={"query": "sensor-a", "limit": 10, "is_admin": True},
    )
    assert resp.status_code == 422
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'none'" in resp.headers["Content-Security-Policy"]
    assert "max-age=63072000" in resp.headers["Strict-Transport-Security"]

def test_rejects_algorithm_confusion_token(auth_keys):
    client = TestClient(app)
    forged = jwt.encode({"sub": "analyst-01", "aud": "pukara-api"}, "weak", algorithm="HS256")
    resp = client.post(
        "/v1/records/search",
        headers={"Authorization": f"Bearer {forged}"},
        json={"query": "sensor-a", "limit": 5},
    )
    assert resp.status_code == 401

def test_distributed_rate_limit_triggers_429(auth_keys):
    client = TestClient(app)
    token = _make_token(auth_keys)
    codes = [
        client.post("/v1/records/search", headers={"Authorization": f"Bearer {token}"},
                    json={"query": "sensor-a", "limit": 5}).status_code
        for _ in range(12)
    ]
    assert 429 in codes
```)

=== Remediación

La implementación endurecida integra los cinco controles en módulos desacoplados con dependencias explícitas de FastAPI (`Depends`), garantizando que ninguna ruta protegida pueda omitir la verificación criptográfica ni la limitación de tasa.

#code-block(title: "Implementación de referencia endurecida en FastAPI (app/hardened_api.py)", lang: "python", ```python
import time
import jwt
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
bearer = HTTPBearer(auto_error=True)

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}

@app.middleware("http")
async def inject_security_headers(request: Request, call_next):
    response = await call_next(request)
    for header, value in SECURITY_HEADERS.items():
        response.headers[header] = value
    return response

class SearchQuery(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    query: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    limit: int = Field(default=10, ge=1, le=50)

def verify_ed25519_jwt(creds: HTTPAuthorizationCredentials = Depends(bearer)) -> dict:
    try:
        return jwt.decode(
            creds.credentials,
            get_ed25519_public_key(),
            algorithms=["EdDSA"],
            audience="pukara-api",
            issuer="pukara-idp",
            options={"require": ["exp", "sub", "aud", "iss"]},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token invalido") from exc

def enforce_redis_rate_limit(request: Request, claims: dict = Depends(verify_ed25519_jwt)) -> None:
    key = f"rl:v1:{claims['sub']}:{request.url.path}"
    now = time.time()
    pipe = redis_client.pipeline()
    pipe.zremrangebyscore(key, 0, now - 60)
    pipe.zadd(key, {f"{now}": now})
    pipe.zcard(key)
    pipe.expire(key, 60)
    _, _, count, _ = pipe.execute()
    if count > 10:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Cuota excedida")
```)

El siguiente parche `diff` sintetiza la migración quirúrgica del servicio base hacia la arquitectura de referencia endurecida, eliminando consultas dinámicas, firma simétrica y validación permisiva.

#code-block(title: "Parche de endurecimiento integral para el servicio FastAPI", lang: "diff", ```diff
--- a/src/app/main.py
+++ b/src/app/main.py
@@ -1,24 +1,28 @@
-from fastapi import FastAPI
-from sqlalchemy import text
-import jwt
-
-app = FastAPI()
-SECRET = "dev-shared-secret"
-
-@app.post("/v1/records/search")
-def search_records(body: dict, authorization: str, db: Session = Depends(get_db)):
-    token = authorization.replace("Bearer ", "")
-    claims = jwt.decode(token, SECRET, options={"verify_signature": True})
-    q = body.get("query", "")
-    limit = body.get("limit", 50)
-    sql = text(f"SELECT id, code FROM records WHERE code LIKE '%{q}%' LIMIT {limit}")
-    rows = db.execute(sql).fetchall()
-    return {"subject": claims["sub"], "items": [dict(r._mapping) for r in rows]}
+from fastapi import Depends, FastAPI
+from sqlalchemy import select
+from app.hardened_api import (
+    SearchQuery,
+    enforce_redis_rate_limit,
+    inject_security_headers,
+    verify_ed25519_jwt,
+)
+from app.models import Record
+
+app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
+app.middleware("http")(inject_security_headers)
+
+@app.post("/v1/records/search", dependencies=[Depends(enforce_redis_rate_limit)])
+def search_records(
+    body: SearchQuery,
+    claims: dict = Depends(verify_ed25519_jwt),
+    db: Session = Depends(get_db),
+):
+    stmt = (
+        select(Record.id, Record.code)
+        .where(Record.code.ilike(f"%{body.query}%"))
+        .limit(body.limit)
+    )
+    rows = db.execute(stmt).all()
+    return {"subject": claims["sub"], "items": [{"id": r.id, "code": r.code} for r in rows]}
```)

#callout(kind: "verde", title: "Defensa en Profundidad en la Capa de Aplicación")[
  Observar la sinergia entre controles: incluso si una expresión regular en `SearchQuery` se ampliara en el futuro para aceptar caracteres especiales, `select().where()` mantendría la separación estricta entre código SQL y datos; a la inversa, aunque el motor relacional sea inmune a inyección, `SearchQuery` impide consultas costosas acotando `limit <= 50` y longitud máxima.
]

== Endurecimiento de Contenedores

Un servicio API impecablemente programado pierde gran parte de su garantía de aislamiento si se ejecuta dentro de un contenedor con privilegios excesivos, herramientas de compilación accesibles en producción y un sistema de archivos raíz escribible. El entorno de confinamiento traslada los controles del estándar _CIS Docker Benchmark_ a artefactos reproducibles: compilación _multi-stage_, ejecución con usuario no privilegiado (UID alto), raíz inmutable (`read_only: true`), revocación total de capacidades POSIX (`cap_drop: [ALL]`), memoria temporal acotada (`tmpfs`) y bloqueo de escalada mediante `no-new-privileges`.

=== Fundamento Teórico

A diferencia de una máquina virtual con hipervisor de hardware, un contenedor comparte el núcleo Linux del anfitrión y depende de tres primitivas del kernel: espacios de nombres (`pid`, `net`, `mnt`, `ipc`, `uts`, `user`), grupos de control (`cgroups` v2) y capacidades POSIX (`capabilities`). Si un proceso dentro del contenedor resulta comprometido, su radio de impacto depende directamente de los binarios disponibles en la imagen $B_"img"$, las capacidades activas del proceso $K_"cap"$ y los puntos de montaje con permiso de escritura y ejecución $W_"exec"$. Podemos modelar la superficie residual de post-compromiso $A_"cont"$ mediante la combinación ponderada:

$ A_"cont" = alpha |B_"img"| + beta |K_"cap"| + gamma |W_"exec"| $

La arquitectura endurecida busca minimizar simultáneamente los tres términos bajo restricciones estrictas de funcionalidad:

1. *Compilación _multi-stage_*: separa la etapa de construcción (compiladores, encabezados C y gestores de paquetes) de la imagen final minimalista, reduciendo $|B_"img"|$ en más de un orden de magnitud.
2. *Revocación de capacidades y UID sin privilegios*: al especificar `cap_drop: [ALL]` y un usuario dedicado (`10001:10001`), se obtiene $|K_"cap"| = 0$, eliminando capacidades heredadas por defecto como `CAP_NET_RAW`, `CAP_CHOWN` o `CAP_DAC_OVERRIDE`.
3. *Sistema de archivos inmutable y `tmpfs` acotado*: activar `read_only: true` bloquea la persistencia en el sistema de archivos raíz; cualquier archivo efímero legítimo se redirige a un volumen `tmpfs` montado con `noexec,nosuid,nodev` y tamaño máximo explícito, garantizando $|W_"exec"| = 0$.
4. *Invariante `PR_SET_NO_NEW_PRIVS`*: la opción `no-new-privileges:true` impide que llamadas `execve` otorguen privilegios adicionales mediante bits `setuid` o `setgid`, cerrando vectores clásicos de elevación local.

=== Fronteras de Confianza

El ciclo de vida seguro del contenedor endurecido introduce una frontera estricta entre la etapa de ensamblado (donde existen herramientas de red y compilación) y la etapa de ejecución confinada por el kernel Linux.

#diagram-frame(caption: [Separación _multi-stage_ y confinamiento de ejecución conforme a CIS Docker Benchmark.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Etapa Builder* \ `gcc`, `pip wheel` \ Dependencias verificadas], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((1, 0), [*Imagen Runtime* \ Solo ruedas y código \ UID `10001` sin shell], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((2, 0), [*Confinamiento Kernel* \ `cap_drop: [ALL]` \ `no-new-privileges`], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((1, 1), [*Raíz Inmutable* \ `read_only: true` \ Sin escritura en `/app`], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((2, 1), [*Cuotas `cgroups` v2* \ `tmpfs` `64m,noexec` \ `pids_limit: 128`], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", text(size: 7pt)[copia\ artefactos], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", text(size: 7pt)[ejecución], label-side: top, label-sep: 4pt),
    edge((2, 0), (1, 1), "--", text(size: 7pt)[montaje RO], label-side: left, label-sep: 4pt),
    edge((2, 0), (2, 1), "--", text(size: 7pt)[límites\ host], label-side: right, label-sep: 4pt),
  )
]

#table(
  columns: (0.7fr, 1.35fr, 1.55fr),
  inset: 6pt,
  align: left,
  table.header([*CIS Ref.*], [*Requisito de Endurecimiento*], [*Verificación en el Entorno Controlado*]),
  [`CIS 4.1`], [Crear un usuario específico no privilegiado para el contenedor.], [Directiva `USER 10001:10001` en `Dockerfile` y `user: "10001:10001"` en Compose.],
  [`CIS 4.6`], [Incluir comprobación declarativa de salud (`HEALTHCHECK`).], [Sonda HTTP local sin dependencias externas de `curl`.],
  [`CIS 5.3`], [Restringir capacidades del kernel Linux dentro del contenedor.], [`cap_drop: [ALL]` sin `cap_add` innecesarios.],
  [`CIS 5.10`], [Limitar asignación de memoria y CPU del servicio.], [`mem_limit: 512m` y `cpus: "1.0"` en el descriptor del servicio.],
  [`CIS 5.12`], [Montar el sistema de archivos raíz en modo solo lectura.], [`read_only: true` más `tmpfs` `/tmp` con `rw,noexec,nosuid,size=64m`.],
  [`CIS 5.25`], [Impedir que el proceso adquiera privilegios adicionales.], [`security_opt: ["no-new-privileges:true"]`.],
  [`CIS 5.28`], [Establecer límite de descriptores de procesos (`pids`).], [`pids_limit: 128` para neutralizar agotamiento de tabla de procesos.],
)

=== Diagnóstico del Defecto

Los errores más frecuentes en definiciones de contenedores de producción provienen de copiar plantillas de desarrollo: imágenes base completas (`python:3.12`) que conservan compiladores y utilidades de red, ausencia de directiva `USER` (ejecución por defecto como `root`, UID `0`), sistemas de archivos raíz modificables que facilitan la alteración de scripts en tiempo de ejecución, y omisión de cuotas de procesos o memoria. La siguiente suite `pytest` valida automáticamente los invariantes CIS sobre los descriptores declarativos antes de construir o desplegar la imagen.

#code-block(title: "Verificación automatizada de invariantes CIS Docker Benchmark", lang: "python", ```python
from pathlib import Path
import yaml

ROOT = Path("src/container")

def test_dockerfile_is_multistage_and_non_root():
    content = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    from_lines = [line.strip() for line in content.splitlines() if line.strip().startswith("FROM ")]
    assert len(from_lines) >= 2, "Se requiere compilacion multi-stage"
    assert any(" AS builder" in line for line in from_lines)
    assert "USER 10001:10001" in content
    assert "chmod 777" not in content

def test_compose_enforces_cis_runtime_controls():
    cfg = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    svc = cfg["services"]["pukara-api"]
    assert svc.get("read_only") is True
    assert svc.get("user") == "10001:10001"
    assert svc.get("cap_drop") == ["ALL"]
    assert "no-new-privileges:true" in svc.get("security_opt", [])
    assert svc.get("pids_limit", 0) <= 256
    tmpfs_entries = svc.get("tmpfs", [])
    assert any(
        entry.startswith("/tmp:") and "noexec" in entry and "nosuid" in entry and "size=" in entry
        for entry in tmpfs_entries
    )
```)

=== Remediación

La remediación despliega un descriptor `docker-compose.yml` endurecido donde el contenedor opera completamente desprovisto de capacidades, confinado a su red privada y limitado en CPU, memoria, procesos y almacenamiento volátil.

#code-block(title: "Descriptor Compose endurecido conforme a CIS Benchmark (src/container/docker-compose.yml)", lang: "yaml", ```yaml
services:
  pukara-api:
    build:
      context: .
      dockerfile: Dockerfile
    image: pukara-api:hardened
    user: "10001:10001"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=64m
    pids_limit: 128
    mem_limit: 512m
    cpus: "1.0"
    environment:
      PYTHONDONTWRITEBYTECODE: "1"
      PYTHONUNBUFFERED: "1"
    networks:
      - pukara_internal
    restart: unless-stopped

networks:
  pukara_internal:
    driver: bridge
    internal: true
```)

El parche `diff` muestra la transformación completa del `Dockerfile` de referencia, pasando de una imagen monolítica ejecutada como `root` a una construcción _multi-stage_ determinista con usuario dedicado y sin compiladores en tiempo de ejecución.

#code-block(title: "Parche multi-stage y no privilegiado para el contenedor (src/container/Dockerfile)", lang: "diff", ```diff
--- a/src/container/Dockerfile
+++ b/src/container/Dockerfile
@@ -1,9 +1,24 @@
-FROM python:3.12
-WORKDIR /app
-COPY . .
-RUN pip install -r requirements.txt
-EXPOSE 8000
-CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
+FROM python:3.12-slim AS builder
+WORKDIR /build
+COPY requirements.txt .
+RUN pip install --no-cache-dir --prefix=/install -r requirements.txt
+
+FROM python:3.12-slim AS runtime
+ENV PYTHONDONTWRITEBYTECODE=1 \
+    PYTHONUNBUFFERED=1 \
+    PATH="/install/bin:${PATH}"
+RUN groupadd --gid 10001 pukara \
+    && useradd --uid 10001 --gid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin pukara
+WORKDIR /app
+COPY --from=builder /install /install
+COPY --chown=10001:10001 app/ /app/app/
+USER 10001:10001
+EXPOSE 8000
+HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
+  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]
+CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
```)

#callout(kind: "cian", title: "Inmutabilidad y Variable PYTHONDONTWRITEBYTECODE")[
  Al habilitar `read_only: true` en aplicaciones Python, es esencial definir `PYTHONDONTWRITEBYTECODE=1` y precompilar o evitar escrituras en `__pycache__`. De igual manera, cualquier archivo temporal de carga o caché en disco debe canalizarse exclusivamente hacia `/tmp`, cuyo montaje `tmpfs` acotado impide tanto la saturación del disco anfitrión como la ejecución de binarios depositados en tiempo de ejecución.
]

== Ingeniería de Telemetría y Detección

Sin visibilidad confiable, la defensa en profundidad opera a ciegas. El entorno de telemetría y auditoría desarrolla una canalización de observabilidad defensiva en dos etapas: un emisor de telemetría JSON estructurada con redacción automática de credenciales antes de abandonar el proceso, y un motor de detección híbrido en Python que combina reglas deterministas con indicadores estadísticos sobre tasas de error `4xx` / `5xx`, entropía de rutas HTTP y periodicidad temporal.

=== Fundamento Teórico

La emisión segura de registros se modela como una transformación determinista $rho_"red": cal(E) -> cal(E)_"safe"$ aplicada de forma obligatoria antes de la serialización hacia `stdout` o un colector central. Si $cal(S)$ representa el conjunto de patrones sensibles (cabeceras `Authorization`, `Cookie`, tokens JWT, claves `api_key` o contraseñas), la propiedad de no divulgación exige:

$ cal(S) inter "Im"(rho_"red") = emptyset $

Sobre el flujo saneado de eventos, el motor de detección evalúa tres estadísticos complementarios para capturar tanto anomalías volumétricas como comportamiento automatizado sutil:

1. *Puntaje $z$-score de tasa de errores `4xx` / `5xx`*: dada la fracción de respuestas de error $r_t in [0, 1]$ en la ventana temporal $t$, comparada con la línea base histórica $(mu_"err", sigma_"err")$, se activa una señal estadística cuando:

$ z_"err" = (r_t - mu_"err") / sigma_"err", quad quad z_"err" >= tau_"z" $

2. *Entropía de Shannon de rutas HTTP*: las rutas legítimas de una API siguen un vocabulario acotado y repetitivo, mientras que el escaneo de rutas aleatorias o cargas codificadas en URL elevan la dispersión de símbolos. Para una cadena de ruta con distribución empírica de caracteres $p_1, dots, p_n$:

$ H(X) = - sum_(i=1)^n p_i log_2(p_i) $

Un incremento sostenido tal que $H(X) > H_"base" + tau_"ent"$ alerta sobre enumeración o manipulación anómala de parámetros.

3. *Periodicidad temporal mediante coeficiente de variación*: las peticiones humanas exhiben llegadas irregulares con alta dispersión, mientras que clientes automatizados de sondeo persistente generan intervalos entre llegadas $Delta t_k = t_k - t_(k-1)$ casi constantes. El detector calcula el coeficiente de variación:

$ "cv" = sigma_(Delta t) / mu_(Delta t) $

Cuando el número de muestras supera un mínimo estadístico ($N >= 10$) y se cumple $"cv" << 1$ (por ejemplo, $"cv" < 0.15$), el motor marca el origen como candidato a automatización periódica de baja frecuencia (_low-and-slow_).

=== Fronteras de Confianza

La frontera crítica de telemetría se sitúa entre el contexto de solicitud (que manipula cabeceras autenticadas en memoria) y el sumidero de registros (accesible por sistemas de agregación y analistas). La redacción ocurre estrictamente _in-process_ antes de emitir el objeto JSON.

#diagram-frame(caption: [Canalización de telemetría JSON redactada y motor de detección híbrido.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Middleware ASGI* \ Captura `status`, `path`, `dt`], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((1, 0), [*Redactor JSON* \ Filtra secretos y PII \ Esquema UTC + `request_id`], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((2, 0), [*Detector Híbrido* \ Reglas + $z_"err"$ + $H(X)$ + $"cv"$], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((1, 1), [*Almacén Inmutable* \ Logs JSON Estructurados], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((2, 1), [*Cola de Alertas* \ Severidad y Trazabilidad], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", text(size: 7pt)[evento\ crudo], label-side: top, label-sep: 4pt),
    edge((1, 0), (1, 1), "->", text(size: 7pt)[JSON\ seguro], label-side: right, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", text(size: 7pt)[flujo\ tipado], label-side: top, label-sep: 4pt),
    edge((2, 0), (2, 1), "->", text(size: 7pt)[alerta\ contextual], label-side: right, label-sep: 4pt),
  )
]

#code-block(title: "Evento canónico de telemetría JSON redactada emitido por el servicio", lang: "json", ```json
{
  "timestamp": "2026-12-17T15:10:42.318Z",
  "service": "pukara-api",
  "request_id": "req-9f3c2a1b",
  "subject": "analyst-01",
  "method": "POST",
  "path": "/v1/records/search",
  "status_code": 401,
  "latency_ms": 14.6,
  "headers": {
    "authorization": "[REDACTED]",
    "user_agent": "pukara-cli/2.1"
  },
  "signals": {
    "path_entropy": 3.42,
    "error_zscore": 3.85
  }
}
```)

=== Diagnóstico del Defecto

Las plataformas sin ingeniería de telemetría suelen combinar tres deficiencias: trazas en texto libre difíciles de agregar, registro accidental de credenciales en excepciones o encabezados completos (introduciendo una vulnerabilidad de divulgación de información en el propio sistema de monitoreo), y umbrales estáticos que generan ruido operacional sin detectar sondeos periódicos. La suite `pytest` verifica tanto la invarianza de redacción como la precisión del motor estadístico.

#code-block(title: "Pruebas defensivas de redacción y detección estadística", lang: "python", ```python
import pytest
from app.telemetry_engine import HybridAnomalyDetector, redact_payload, shannon_entropy

def test_redaction_removes_secrets_and_jwt():
    raw = {
        "headers": {"Authorization": "Bearer eyJhbGciOiJFZERTQSJ9.abc.def", "Cookie": "sid=xyz"},
        "body": {"password": "super-secret-value", "query": "sensor-01"},
    }
    clean = redact_payload(raw)
    assert clean["headers"]["Authorization"] == "[REDACTED]"
    assert clean["headers"]["Cookie"] == "[REDACTED]"
    assert clean["body"]["password"] == "[REDACTED]"
    assert clean["body"]["query"] == "sensor-01"

def test_statistical_detector_flags_error_spike_entropy_and_periodicity():
    det = HybridAnomalyDetector(err_mean=0.02, err_std=0.01, z_threshold=3.0, entropy_threshold=4.2)
    assert det.check_error_rate(0.03) is None
    err_alert = det.check_error_rate(0.18)
    assert err_alert is not None and err_alert["rule"] == "stat_error_rate_zscore"

    assert shannon_entropy("/v1/health") < 3.5
    ent_alert = det.check_path_entropy("/v1/a9X4kQ2mZ8pL0wR7vN5cT1bY6fH3jD")
    assert ent_alert is not None and ent_alert["rule"] == "stat_path_entropy"

    timestamps = [1000.0 + i * 30.0 for i in range(12)]
    per_alert = det.check_periodicity("203.0.113.42", timestamps)
    assert per_alert is not None and per_alert["rule"] == "stat_temporal_periodicity"
```)

=== Remediación

El módulo `app/telemetry_engine.py` implementa el redactor recursivo basado en nombres de campos sensibles y expresiones regulares de tokens compactos, junto con la clase `HybridAnomalyDetector` lista para operar en flujo continuo sobre ventanas deslizantes.

#code-block(title: "Redactor JSON y motor de detección determinista y estadístico (app/telemetry_engine.py)", lang: "python", ```python
import math
import re
import statistics
from collections import Counter

SENSITIVE_KEYS = frozenset({"authorization", "cookie", "set-cookie", "password", "api_key", "token"})
JWT_PATTERN = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")

def redact_payload(obj):
    if isinstance(obj, dict):
        return {
            k: "[REDACTED]" if k.lower() in SENSITIVE_KEYS else redact_payload(v)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_payload(item) for item in obj]
    if isinstance(obj, str):
        return JWT_PATTERN.sub("[REDACTED_JWT]", obj)
    return obj

def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())

class HybridAnomalyDetector:
    def __init__(self, err_mean: float, err_std: float, z_threshold: float = 3.0,
                 entropy_threshold: float = 4.2, cv_threshold: float = 0.15):
        self.err_mean = err_mean
        self.err_std = max(err_std, 1e-6)
        self.z_threshold = z_threshold
        self.entropy_threshold = entropy_threshold
        self.cv_threshold = cv_threshold

    def check_error_rate(self, current_rate: float) -> dict | None:
        z_score = (current_rate - self.err_mean) / self.err_std
        if z_score >= self.z_threshold:
            return {"rule": "stat_error_rate_zscore", "z_score": round(z_score, 3), "severity": "high"}
        return None

    def check_path_entropy(self, path: str) -> dict | None:
        entropy = shannon_entropy(path)
        if entropy >= self.entropy_threshold:
            return {"rule": "stat_path_entropy", "entropy": round(entropy, 3), "severity": "medium"}
        return None

    def check_periodicity(self, actor: str, timestamps: list[float]) -> dict | None:
        if len(timestamps) < 10:
            return None
        deltas = [b - a for a, b in zip(timestamps, timestamps[1:]) if b > a]
        if len(deltas) < 9:
            return None
        mean_dt = statistics.fmean(deltas)
        cv = statistics.pstdev(deltas) / max(mean_dt, 1e-6)
        if cv < self.cv_threshold:
            return {"rule": "stat_temporal_periodicity", "actor": actor, "cv": round(cv, 4), "severity": "medium"}
        return None
```)

El parche `diff` muestra la sustitución de registros en texto plano sin saneamiento por emisión JSON redactada acoplada al motor de detección en el _middleware_ de auditoría.

#code-block(title: "Parche de migración a telemetría JSON redactada y detección activa", lang: "diff", ```diff
--- a/src/telemetry/app/logging_mw.py
+++ b/src/telemetry/app/logging_mw.py
@@ -1,10 +1,23 @@
+import json
+import sys
+from datetime import datetime, timezone
+from app.telemetry_engine import HybridAnomalyDetector, redact_payload, shannon_entropy
+
+detector = HybridAnomalyDetector(err_mean=0.02, err_std=0.01)
+
 async def audit_middleware(request, call_next):
     response = await call_next(request)
-    print(f"REQ {request.method} {request.url.path} headers={dict(request.headers)} status={response.status_code}")
+    event = redact_payload({
+        "timestamp": datetime.now(timezone.utc).isoformat(),
+        "request_id": request.headers.get("x-request-id", "generated"),
+        "method": request.method,
+        "path": request.url.path,
+        "status_code": response.status_code,
+        "headers": dict(request.headers),
+        "path_entropy": round(shannon_entropy(request.url.path), 3),
+    })
+    alert = detector.check_path_entropy(request.url.path)
+    if alert is not None:
+        event["alert"] = alert
+    sys.stdout.write(json.dumps(event, sort_keys=True) + "\n")
     return response
```)

#callout(kind: "morado", title: "Calibración de Línea Base y Control de Falsos Positivos")[
  Un detector estadístico solo resulta útil si su línea base $(mu_"base", sigma_"base")$ se recalcula por ventana horaria (por ejemplo, horario hábil frente a ventanas de mantenimiento) y distingue errores de cliente (`401` / `403` / `429`) de fallos internos del servidor (`5xx`). Combinar `z_score` con entropía y periodicidad reduce sustancialmente el ruido operativo frente a reglas de conteo simple.
]

== Estudio de Caso Integrador

El caso de estudio integrador que cierra el libro integra todas las disciplinas desarrolladas a lo largo de la obra sobre una plataforma empresarial realista de seis servicios acoplados: proxy inverso `Nginx`, aplicación cliente `SPA`, servicio API `FastAPI`, procesador asíncrono `Worker`, base de datos relacional `PostgreSQL` y almacén en memoria `Redis`. El propósito del estudio _Capstone Pukara_ no es corregir fallos aislados, sino conducir una auditoría arquitectónica de extremo a extremo, coordinar un parche multicapa verificable y emitir un informe técnico ejecutivo de cierre.

=== Fundamento Teórico

En una plataforma distribuida, el riesgo global no es la suma ingenua de vulnerabilidades individuales, sino una función de los caminos críticos que atraviesan múltiples fronteras de confianza. Sea $cal(G) = (V, E)$ el grafo de conectividad entre los seis servicios y sean $L_1, dots, L_m$ las rutas de amenaza STRIDE desde el borde público hasta los activos de datos. Si cada ruta $j$ tiene peso operativo $w_j$, severidad $S_j$ y atraviesa un conjunto de controles independientes con probabilidad residual de fallo $p_(i,j)$, el riesgo sistémico compuesto se expresa como:

$ R_"sis" = sum_(j=1)^m w_j dot S_j dot product_(i in L_j) p_(i,j) $

Al aplicar simultáneamente segmentación de red, endurecimiento FastAPI, confinamiento CIS de contenedores y detección estadística en telemetría, la eficacia neta de la remediación coordinada se cuantifica mediante la razón de reducción de riesgo residual:

$ eta_"def" = 1 - R_"sis"^"def" / R_"sis"^"base" $

Complementariamente, la observabilidad transversal introduce un criterio temporal de contención. Para impedir que un incidente en el borde derive en movimiento lateral hacia `PostgreSQL` o `Redis`, la suma del tiempo medio de detección y el tiempo medio de respuesta debe permanecer estrictamente por debajo del tiempo característico de propagación lateral $T_"lat"$:

$ "MTTD" + "MTTR" << T_"lat" $

=== Fronteras de Confianza

La auditoría inicial del entorno integrador identifica una topología plana donde todos los contenedores comparten una única red puente. La arquitectura objetivo segrega el tráfico en tres planos estrictos (`edge_net`, `app_net` y `data_net`), de modo que `Nginx` nunca alcanza directamente `PostgreSQL` ni `Redis`, mientras `FastAPI` y `Worker` consumen credenciales distintas de mínimo privilegio.

#diagram-frame(caption: [Topología segmentada en tres planos de la plataforma integradora Capstone Pukara.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Borde `Nginx`* \ TLS 1.3 + `CSP` \ Red `edge_net`], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((1, 0), [*API `FastAPI`* \ `EdDSA` + Pydantic \ Redes `edge` y `app`], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((2, 0), [*`PostgreSQL`* \ Roles separados \ Red `data_net`], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((0, 1), [*Cliente `SPA`* \ Estáticos inmutables \ Sin secretos en bundle], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((1, 1), [*`Worker` Asíncrono* \ CIS `read_only` \ Redes `app` y `data`], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    node((2, 1), [*`Redis` ACL* \ Rate Limit y Colas \ Red `data_net`], stroke: 0.8pt, corner-radius: 3pt, inset: 6pt),
    edge((0, 1), (0, 0), "<->", text(size: 7pt)[HTTPS], label-side: left, label-sep: 4pt),
    edge((0, 0), (1, 0), "->", text(size: 7pt)[proxy `/api`], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", text(size: 7pt)[rol `api_rw`], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 1), "<->", text(size: 7pt)[ACL cuota], label-side: left, label-sep: 4pt),
    edge((1, 1), (2, 1), "<->", text(size: 7pt)[ACL cola], label-side: bottom, label-sep: 4pt),
    edge((1, 1), (2, 0), "<->", text(size: 7pt)[rol\ `worker_job`], label-side: left, label-sep: 4pt),
  )
]

La matriz integrada de riesgos y controles vincula cada servicio con su amenaza STRIDE dominante, el hallazgo de auditoría y el control coordinado adoptado:

#table(
  columns: (0.75fr, 0.85fr, 1.25fr, 1.35fr, 0.7fr),
  inset: 5.5pt,
  align: left,
  table.header([*Servicio*], [*STRIDE*], [*Hallazgo Inicial*], [*Control Coordinado*], [*Riesgo Res.*]),
  [`Nginx`], [*Tampering* / *DoS*], [Sin `HSTS`, `CSP` ni límite de tamaño de cuerpo.], [Cabeceras estrictas, `client_max_body_size 1m` y TLS 1.3.], [Bajo],
  [`SPA`], [*Info. Disclosure*], [Scripts externos sin `SRI` y tokens en `localStorage`.], [Estáticos servidos con `CSP` estricto y cookies `HttpOnly`.], [Bajo],
  [`FastAPI`], [*Spoofing* / *Tampering*], [JWT `HS256`, SQL dinámico y logs en texto plano.], [Controles API (`EdDSA`, Pydantic, SQL param.) + redacción JSON + `request_id`.], [Bajo],
  [`Worker`], [*Elev. Privilege*], [Ejecución como `root` y raíz escribible.], [Contenedor CIS endurecido (`10001`, `read_only`, `cap_drop`).], [Bajo],
  [`PostgreSQL`], [*Elev. Privilege*], [Superusuario compartido por API y Worker.], [Roles dedicados `api_rw` y `worker_job` en `data_net` interna.], [Bajo],
  [`Redis`], [*DoS* / *Spoofing*], [Instancia sin contraseña accesible en red plana.], [ACL diferenciada por servicio, `requirepass` y red `data_net`.], [Bajo],
)

=== Diagnóstico del Defecto

La auditoría de extremo a extremo demuestra que el mayor riesgo arquitectónico surge de la *composición no controlada* entre servicios: una red plana convierte cualquier debilidad en el borde en acceso directo a las colas de `Redis` y al motor `PostgreSQL`; de igual modo, compartir credenciales administrativas entre `FastAPI` y `Worker` acopla sus modos de fallo ($rho -> 1$). Para impedir deriva arquitectónica tras el despliegue, el entorno de auditoría incorpora una compuerta de verificación `pytest` transversal que audita la topología completa.

#code-block(title: "Compuerta de verificación arquitectónica transversal (src/capstone/tests/test_capstone_gate.py)", lang: "python", ```python
from pathlib import Path
import yaml

BASE = Path("src/capstone")

def test_network_segmentation_isolates_edge_from_data_tier():
    cfg = yaml.safe_load((BASE / "docker-compose.yml").read_text(encoding="utf-8"))
    svcs = cfg["services"]
    assert "data_net" not in svcs["nginx"].get("networks", [])
    assert cfg["networks"]["data_net"].get("internal") is True
    assert set(svcs["postgres"]["networks"]) == {"data_net"}
    assert set(svcs["redis"]["networks"]) == {"data_net"}

def test_application_and_worker_enforce_cis_hardening():
    cfg = yaml.safe_load((BASE / "docker-compose.yml").read_text(encoding="utf-8"))
    for name in ("fastapi", "worker"):
        svc = cfg["services"][name]
        assert svc.get("read_only") is True
        assert svc.get("cap_drop") == ["ALL"]
        assert "no-new-privileges:true" in svc.get("security_opt", [])
        assert svc.get("user") == "10001:10001"

def test_nginx_enforces_csp_hsts_and_body_limit():
    conf = (BASE / "nginx/default.conf").read_text(encoding="utf-8")
    assert "Content-Security-Policy" in conf
    assert "Strict-Transport-Security" in conf
    assert "client_max_body_size 1m;" in conf
    assert "server_tokens off;" in conf
```)

=== Remediación

La remediación en el caso de estudio integrador se aplica como un parche coordinado atómico sobre borde, orquestación y separación de credenciales para evitar ventanas intermedias de inconsistencia durante el despliegue.

#code-block(title: "Parche integral coordinado por capas para Capstone Pukara", lang: "diff", ```diff
--- a/src/capstone/docker-compose.yml
+++ b/src/capstone/docker-compose.yml
@@ -1,22 +1,46 @@
 services:
   nginx:
     image: nginx:1.27-alpine
-    networks: [default]
+    read_only: true
+    cap_drop: [ALL]
+    cap_add: [NET_BIND_SERVICE]
+    security_opt: ["no-new-privileges:true"]
+    tmpfs: ["/var/cache/nginx:rw,noexec,nosuid,size=32m", "/var/run:rw,noexec,nosuid,size=8m"]
+    networks: [edge_net]
   fastapi:
     build: ./api
-    environment:
-      DATABASE_URL: postgresql://postgres:postgres@postgres:5432/pukara
-      REDIS_URL: redis://redis:6379/0
-    networks: [default]
+    user: "10001:10001"
+    read_only: true
+    cap_drop: [ALL]
+    security_opt: ["no-new-privileges:true"]
+    tmpfs: ["/tmp:rw,noexec,nosuid,size=64m"]
+    environment:
+      DATABASE_URL_FILE: /run/secrets/api_db_url
+      REDIS_URL_FILE: /run/secrets/api_redis_url
+    networks: [edge_net, app_net, data_net]
   worker:
     build: ./worker
-    environment:
-      DATABASE_URL: postgresql://postgres:postgres@postgres:5432/pukara
-    networks: [default]
+    user: "10001:10001"
+    read_only: true
+    cap_drop: [ALL]
+    security_opt: ["no-new-privileges:true"]
+    tmpfs: ["/tmp:rw,noexec,nosuid,size=64m"]
+    environment:
+      DATABASE_URL_FILE: /run/secrets/worker_db_url
+      REDIS_URL_FILE: /run/secrets/worker_redis_url
+    networks: [app_net, data_net]
   postgres:
     image: postgres:16-alpine
-    networks: [default]
+    networks: [data_net]
   redis:
     image: redis:7-alpine
-    networks: [default]
+    command: ["redis-server", "--aclfile", "/usr/local/etc/redis/users.acl", "--appendonly", "yes"]
+    networks: [data_net]
+
+networks:
+  edge_net:
+    driver: bridge
+  app_net:
+    driver: bridge
+    internal: true
+  data_net:
+    driver: bridge
+    internal: true
```)

De forma coordinada, el parche de borde sobre `nginx/default.conf` suprime la divulgación de versiones (`server_tokens off`), acota el tamaño de carga útil, refuerza TLS 1.3 e inyecta políticas estrictas para el cliente `SPA` y el proxy hacia `FastAPI`, propagando siempre el identificador de correlación `X-Request-ID`.

#code-block(title: "Parche de endurecimiento de borde Nginx y políticas SPA (src/capstone/nginx/default.conf)", lang: "diff", ```diff
--- a/src/capstone/nginx/default.conf
+++ b/src/capstone/nginx/default.conf
@@ -1,11 +1,24 @@
 server {
     listen 443 ssl http2;
+    server_tokens off;
+    client_max_body_size 1m;
+    ssl_protocols TLSv1.3;
+    ssl_prefer_server_ciphers off;
+
+    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
+    add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'" always;
+    add_header X-Content-Type-Options "nosniff" always;
+    add_header Referrer-Policy "no-referrer" always;
+
     location / {
         root /usr/share/nginx/html;
         try_files $uri /index.html;
     }
+
     location /api/ {
         proxy_pass http://fastapi:8000/;
+        proxy_set_header X-Request-ID $request_id;
+        proxy_set_header X-Forwarded-Proto https;
+        proxy_hide_header X-Powered-By;
     }
 }
```)

==== Estructura del Informe Técnico Ejecutivo de Cierre

Toda auditoría arquitectónica culmina en un entregable auditable que traduce hallazgos técnicos en decisiones de gobierno de riesgo. El informe de cierre de _Capstone Pukara_ sigue una estructura estandarizada en cinco secciones obligatorias:

#table(
  columns: (0.45fr, 1.1fr, 2.05fr),
  inset: 6pt,
  align: left,
  table.header([*Sección*], [*Bloque del Informe*], [*Contenido Verificable Exigido*]),
  [`01`], [*Resumen Ejecutivo*], [Postura inicial frente a postura endurecida, razón de reducción $eta_"def"$ y cumplimiento de criterios de salida.],
  [`02`], [*Modelo de Amenazas*], [Diagrama de fronteras de confianza de los seis servicios y tabla STRIDE priorizada por exposición e impacto.],
  [`03`], [*Evidencia de Controles*], [Resultados de suites `pytest` (API, contenedores, telemetría e integrador), verificación CIS y cobertura de cabeceras.],
  [`04`], [*Observabilidad y Respuesta*], [Esquema JSON redactado, calibración de $z_"err"$, $H(X)$ y $"cv"$, y objetivos operativos de $"MTTD"$ y $"MTTR"$.],
  [`05`], [*Riesgo Residual y Hoja de Ruta*], [Riesgos aceptados documentados, rotación periódica de claves `Ed25519` y plan de mejora continua a 30, 60 y 90 días.],
)

#callout(kind: "naranja", title: "Epílogo de Pukara Qhaway: Amachay como Disciplina Continua")[
  La seguridad defensiva no concluye con el último parche de un proyecto integrador. Así como una _pukara_ exige vigilancia sostenida (_qhaway_) y mantenimiento estructural (_amachay_), una plataforma moderna solo conserva su resiliencia cuando cada cambio de código, imagen o topología atraviesa pruebas automatizadas de seguridad, confinamiento mínimo en ejecución y telemetría estadística calibrada.
]
