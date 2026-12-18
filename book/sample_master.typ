// ============================================================================
// Pukara Qhaway — Muestra del Estilo Editorial Maestro Final
// Compilar con:
//   typst compile book/sample_master.typ book/preview-master.pdf
// ============================================================================

#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "styles/pukara-master.typ": apply-style, chapter-opener, callout, code-block, diagram-frame

#show: apply-style.with(book-title: "Pukara Qhaway")

#chapter-opener(
  num: "II",
  quechua: "Rikch'ay",
  title: "Cryptography, Hashing & Authentication",
  summary: "Muestra de validación del estilo maestro definitivo: jerarquía de títulos sin numeración desde nivel 2, cajas semánticas de 6 colores, bloques de código con numeración de líneas y color uniforme por lenguaje, diagramas Fletcher y encabezados dinámicos.",
)

== Fundamento Teórico y Modelo Matemático

La seguridad de un sistema de autenticación depende de la asimetría computacional entre la verificación legítima y la búsqueda exhaustiva por parte de un atacante que ha obtenido la tabla de credenciales. Cuando una base de datos almacena digests rápidos sin factor de coste adaptativo (como `SHA-256` puro), una GPU moderna evalúa miles de millones de candidatos por segundo.

Para modelar formalmente la resistencia de una contraseña generada uniformemente sobre un alfabeto $Sigma$ de longitud $L$, definimos su entropía en bits como:

$ H = L dot log_2 |Sigma| $

=== Entropía Real y Derivación de Claves

Si el atacante dispone de una tasa de evaluación de $R$ hashes por segundo (por ejemplo $R approx 2 times 10^(10) "H/s"$ para `SHA-256` en GPU frente a $R approx 1.5 times 10^(3) "H/s"$ para `Argon2id` con $m = 64 "MiB"$), el tiempo esperado para recorrer el $50%$ del espacio de claves $|cal(K)| = |Sigma|^L$ es:

$ EE[T_"crack"] = frac(|Sigma|^L, 2 dot R) $

Cuando la distribución de contraseñas humanas no es uniforme, la métrica relevante deja de ser la entropía de Hartley y pasa a ser la *entropía de Shannon* y la *min-entropía* del diccionario real:

$ H(X) = - sum_(i=1)^n p_i log_2 p_i, quad H_infinity (X) = - log_2 (max_i p_i) $

==== Comparación Temporal y Memoria Interna

Incluso cuando se elige una primitiva adecuada, los detalles de implementación en memoria y comparación de cadenas determinan la exposición real frente a canales laterales.

#callout(kind: "azul", title: "Canal lateral temporal en comparación de tokens")[
  Comparar cadenas byte a byte con el operador estándar `==` introduce un *timing oracle*: la instrucción de CPU retorna en el primer byte distinto, filtrando la longitud del prefijo correcto en $cal(O)(k dot |Sigma|)$ mediciones en lugar de $cal(O)(|Sigma|^k)$.
]

#diagram-frame(caption: [Topología aislada de auditoría LAN y frontera de confianza en el laboratorio.])[
  #diagram(
    spacing: (22mm, 10mm),
    node-stroke: 0.8pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.8pt + rgb("#334155"),

    node((0, 0), [
      *Auditor Linux*\
      `192.168.1.20`
    ], fill: rgb("#f0f9ff"), stroke: 0.9pt + rgb("#0e7490"), inset: 7pt),

    node((1, 0), [
      *UFW + DOCKER-USER*\
      `192.168.1.50:8006`
    ], fill: rgb("#fff7ed"), stroke: 0.9pt + rgb("#c2410c"), inset: 7pt),

    node((2, 0), [
      *FastAPI App*\
      `pq-lab-06-api`
    ], fill: rgb("#eff6ff"), stroke: 0.9pt + rgb("#1d4ed8"), inset: 7pt),

    node((2, 1), [
      *PostgreSQL 16*\
      `pq-net-06 (interna)`
    ], fill: rgb("#f0fdf4"), stroke: 0.9pt + rgb("#15803d"), inset: 7pt),

    edge((0, 0), (1, 0), "->", label: text(size: 7.5pt)[HTTP / SSH], label-side: left, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7.5pt)[Port Bind], label-side: left, label-sep: 4pt),
    edge((2, 0), (2, 1), "<->", label: text(size: 7.5pt)[SQL :5432], label-side: left, label-sep: 5pt),
  )
]

#pagebreak()

== Escenario de Caja Negra y Auditoría Ofensiva

Desde la máquina cliente (`pukara-client`), el auditor únicamente conoce la dirección IP privada asignada al laboratorio y el puerto TCP expuesto (`8006`). No se dispone inicialmente del código fuente del servidor.

#callout(kind: "naranja", title: "Aislamiento perimetral y balanceo de tráfico")[
  En arquitecturas distribuidas detrás de proxies inversos o balanceadores de carga, la latencia añadida por las colas de conexión debe medirse antes de ejecutar sondas temporales sobre la aplicación backend.
]

#callout(kind: "cian", title: "Inspección de cabeceras HTTP y negociación TLS")[
  Observa las cabeceras de respuesta (`Server`, `X-Request-Id`, `Set-Cookie`) mediante `curl -i` para identificar el servidor ASGI y verificar si los tokens de sesión carecen de los atributos `HttpOnly` o `SameSite`.
]

=== Sonda de Tiempo y Evidencia en Python

#code-block(
  title: "scripts/timing_probe.py",
  lang: "python",
  ```python
import statistics
import time
import httpx

URL = "http://192.168.1.50:8006/api/v1/internal/metrics"

for prefix in ["0000", "a000", "pq_d"]:
    samples = []
    for _ in range(40):
        t0 = time.perf_counter_ns()
        httpx.get(URL, headers={"X-API-Key": prefix + "x" * 28})
        samples.append((time.perf_counter_ns() - t0) / 1e3)
    print(f"prefix={prefix} median={statistics.median(samples):.1f} us")
  ```,
)

#callout(kind: "rojo", title: "Explotación de oráculo temporal y hashes sin salt")[
  Un incremento consistente en la mediana de latencia para el prefijo `pq_d` confirma una comparación no constante en servidor. De forma paralela, los hashes `SHA-256` sin *salt* expuestos en el endpoint de diagnóstico pueden auditarse offline con `hashcat -m 1400`.
]

#callout(kind: "morado", title: "Filtrado estadístico automatizado")[
  En redes LAN con jitter ocasional, sustituye la media aritmética por el percentil 25 (`p25`) o aplica detección de atípicos por encima de $mu + 2 sigma$ para estabilizar la señal del oráculo sin incrementar el ruido de red.
]

#pagebreak()

== Cierre Defensivo y Parche Arquitectónico

La remediación definitiva no consiste en añadir retardos aleatorios (`time.sleep`), ya que un atacante puede promediar el ruido blanco con suficientes muestras. La solución estructural exige derivación resistente a memoria con `Argon2id` y comparación en tiempo constante mediante `hmac.compare_digest`.

=== Persistencia Segura en Base de Datos

#callout(kind: "verde", title: "Separación de esquemas y mínimo privilegio en PostgreSQL")[
  Ninguna consulta de soporte o telemetría debe proyectar la columna `password_hash`. Define vistas o DTOs explícitos y restringe el rol de la aplicación exclusivamente a los permisos `SELECT`, `INSERT` y `UPDATE` requeridos sobre la tabla de usuarios.
]

#code-block(
  title: "sql/audit_schema.sql",
  lang: "sql",
  ```sql
CREATE TABLE IF NOT EXISTS users (
    id            SERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

REVOKE ALL ON TABLE users FROM PUBLIC;
GRANT SELECT (id, username, created_at), INSERT, UPDATE (password_hash) ON TABLE users TO pq_app_role;
  ```,
)

=== Parche de Código en Backend

#code-block(
  title: "patch/auth_service.diff",
  lang: "diff",
  ```diff
--- a/src/auth_service.py
+++ b/src/auth_service.py
@@ -1,18 +1,22 @@
-import hashlib
+import hmac
+from argon2 import PasswordHasher
+from argon2.exceptions import VerifyMismatchError
+
+ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
 
 def hash_password(password: str) -> str:
-    return hashlib.sha256(password.encode()).hexdigest()
+    return ph.hash(password)
 
 def verify_password(password: str, stored_hash: str) -> bool:
-    candidate = hashlib.sha256(password.encode()).hexdigest()
-    return candidate == stored_hash
+    try:
+        return ph.verify(stored_hash, password)
+    except VerifyMismatchError:
+        return False
 
 def verify_api_key(provided: str, expected: str) -> bool:
-    return provided == expected
+    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))
  ```,
)

===== Verificación Posterior al Despliegue

Tras reconstruir el contenedor con `docker compose up -d --build`, repite la sonda de latencia y confirma que la diferencia entre prefijos permanece por debajo de $5 mu"s"$.

====== Nota Final de Control

Documenta los resultados en el registro del capítulo antes de destruir los contenedores con `docker compose down -v`.
