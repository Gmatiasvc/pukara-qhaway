// ============================================================================
// Pukara Qhaway — Archivo de Prueba Visual para Comparación de Estilos
// Compilar con:
//   typst compile --input style=nodezero  book/sample_preview.typ book/preview-estilo-1-nodezero.pdf
//   typst compile --input style=editorial book/sample_preview.typ book/preview-estilo-2-editorial.pdf
//   typst compile --input style=blueprint book/sample_preview.typ book/preview-estilo-3-blueprint.pdf
// ============================================================================

#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge

#import "styles/estilo-1-nodezero.typ" as s1
#import "styles/estilo-2-editorial.typ" as s2
#import "styles/estilo-3-blueprint.typ" as s3

#let style-name = sys.inputs.at("style", default: "nodezero")
#let theme = if style-name == "editorial" {
  s2
} else if style-name == "blueprint" {
  s3
} else {
  s1
}

#let apply-style = theme.apply-style
#let chapter-opener = theme.chapter-opener
#let callout = theme.callout
#let badge = theme.badge
#let code-block = theme.code-block
#let tech-meta = theme.tech-meta
#let diagram-frame = theme.diagram-frame

#show: apply-style.with(book-title: "Pukara Qhaway")

#chapter-opener(
  num: "II",
  quechua: "Rikch'ay",
  subtitle: "Cryptography, Hashing & Authentication",
  lab-id: "lab-06-weak-kdf-vs-argon2",
  summary: "Muestra editorial de validación tipográfica (Fira Sans / Fira Code / Fira Math), encabezados dinámicos, diagramas vectoriales en Fletcher y bloques de auditoría ofensiva y defensiva sobre papel blanco A4.",
)

#tech-meta(items: (
  ("FILE REF", "labs/lab-06-weak-kdf-vs-argon2"),
  ("TARGET", "192.168.1.50:8006 (LAN aislada)"),
  ("STACK", "Python FastAPI + PostgreSQL 16"),
  ("CVSS v3.1", "8.2 HIGH (AV:N/AC:L/PR:N/UI:N)"),
))

#block(below: 8pt)[
  Etiquetas de clasificación:
  #badge("CRITICAL", kind: "critical") #h(3pt)
  #badge("KDF / TIMING", kind: "lowlevel") #h(3pt)
  #badge("FASTAPI", kind: "info") #h(3pt)
  #badge("ARGON2ID PATCH", kind: "patch") #h(3pt)
  #badge("AUTOMATION", kind: "ai")
]

== 2.1 Fundamento Teórico y Modelo Matemático

La seguridad de un sistema de autenticación depende de la asimetría computacional entre la verificación legítima y la búsqueda exhaustiva por parte de un atacante que ha obtenido la tabla de credenciales. Cuando una base de datos almacena digests rápidos sin factor de coste adaptativo (como `SHA-256` puro), una GPU moderna evalúa miles de millones de candidatos por segundo.

Para modelar formalmente la resistencia de una contraseña generada uniformemente sobre un alfabeto $Sigma$ de longitud $L$, definimos su entropía en bits como:

$ H = L dot log_2 |Sigma| $

Si el atacante dispone de una tasa de evaluación de $R$ hashes por segundo (por ejemplo $R approx 2 times 10^(10) "H/s"$ para `SHA-256` en GPU frente a $R approx 1.5 times 10^(3) "H/s"$ para `Argon2id` con $m = 64 "MiB"$), el tiempo esperado para recorrer el $50%$ del espacio de claves $|cal(K)| = |Sigma|^L$ es:

$ EE[T_"crack"] = frac(|Sigma|^L, 2 dot R) $

Cuando la distribución de contraseñas humanas no es uniforme, la métrica relevante deja de ser la entropía de Hartley y pasa a ser la *entropía de Shannon* y la *min-entropía* del diccionario real:

$ H(X) = - sum_(i=1)^n p_i log_2 p_i, quad H_infinity (X) = - log_2 (max_i p_i) $

#callout(kind: "lowlevel", title: "Canal lateral temporal en comparación de tokens")[
  Incluso si el digest utiliza una función robusta, comparar cadenas byte a byte con el operador estándar `==` introduce un *timing oracle*: la función aborta en el primer byte distinto, filtrando la longitud del prefijo correcto en $cal(O)(k dot |Sigma|)$ mediciones en lugar de $cal(O)(|Sigma|^k)$.
]

#diagram-frame(caption: [Topología aislada de auditoría LAN y frontera de confianza en `lab-06`.])[
  #diagram(
    spacing: (22mm, 10mm),
    node-stroke: 0.8pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.8pt + rgb("#334155"),

    node((0, 0), [
      *Auditor Linux*\
      `192.168.1.20`
    ], fill: rgb("#f0f9ff"), stroke: 0.9pt + rgb("#0284c7"), inset: 7pt),

    node((1, 0), [
      *UFW + DOCKER-USER*\
      `192.168.1.50:8006`
    ], fill: rgb("#fff7ed"), stroke: 0.9pt + rgb("#ea580c"), inset: 7pt),

    node((2, 0), [
      *FastAPI App*\
      `pq-lab-06-api`
    ], fill: rgb("#eff6ff"), stroke: 0.9pt + rgb("#1d4ed8"), inset: 7pt),

    node((2, 1), [
      *PostgreSQL 16*\
      `pq-net-06 (interna)`
    ], fill: rgb("#ecfdf5"), stroke: 0.9pt + rgb("#059669"), inset: 7pt),

    edge((0, 0), (1, 0), "->", label: text(size: 7.5pt)[HTTP / SSH], label-side: left, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7.5pt)[Port Bind], label-side: left, label-sep: 4pt),
    edge((2, 0), (2, 1), "<->", label: text(size: 7.5pt)[SQL :5432], label-side: left, label-sep: 5pt),
  )
]

#pagebreak()

== 2.2 Escenario de Caja Negra y Auditoría Ofensiva

Desde la máquina cliente (`pukara-client`), el auditor únicamente conoce la dirección IP privada asignada al laboratorio y el puerto TCP expuesto (`8006`). No se dispone inicialmente del código fuente del servidor.

#callout(kind: "network", title: "Alcance y verificación inicial de conectividad")[
  Antes de lanzar pruebas de carga o fuerza bruta controlada, confirma que el contenedor responde exclusivamente dentro de la subred autorizada y observa las cabeceras de respuesta HTTP para identificar el stack backend.
]

#code-block(
  title: "bash // Reconocimiento inicial y detección de timing",
  kind: "attack",
  lang: "bash",
  ```bash
# 1. Verificación de cabeceras y endpoint OpenAPI residual
curl -i http://192.168.1.50:8006/api/v1/health

# 2. Auditoría de canal lateral temporal sobre cabecera X-API-Key
python3 - <<'EOF'
import statistics, time, httpx

URL = "http://192.168.1.50:8006/api/v1/internal/metrics"
for prefix in ["0000", "a000", "pq_d"]:
    samples = []
    for _ in range(40):
        t0 = time.perf_counter_ns()
        httpx.get(URL, headers={"X-API-Key": prefix + "x" * 28})
        samples.append((time.perf_counter_ns() - t0) / 1e3)
    print(f"prefix={prefix} median={statistics.median(samples):.1f} us")
EOF
  ```,
)

#callout(kind: "attack", title: "Interpretación de evidencia en caja negra")[
  Un incremento consistente en la mediana de latencia para el prefijo `pq_d` confirma una comparación no constante en servidor. De forma paralela, los hashes `SHA-256` sin *salt* filtrados en el endpoint de diagnóstico pueden auditarse offline mediante `hashcat -m 1400` con reglas de mutación.
]

#callout(kind: "ai", title: "Heurística estadística para reducir ruido de red")[
  En redes LAN con jitter ocasional, sustituye la media aritmética por el percentil 25 (`p25`) o la mediana tras descartar valores atípicos por encima de $mu + 2 sigma$. Esto estabiliza la señal del oráculo temporal sin incrementar agresivamente el tráfico.
]

#pagebreak()

== 2.3 Cierre Defensivo y Parche Arquitectónico

La remediación definitiva no consiste en añadir retardos aleatorios (`time.sleep`), ya que un atacante puede promediar el ruido blanco con suficientes muestras. La solución estructural exige dos controles simultáneos:

1. *Derivación resistente a hardware paralelo:* Sustituir `SHA-256` por *Argon2id* con parámetros explícitos de memoria ($m = 65536 "KiB"$), iteraciones ($t = 3$) y paralelismo ($p = 2$).
2. *Comparación en tiempo constante:* Emplear `hmac.compare_digest` (sobre digests o secretos de longitud normalizada) para eliminar toda dependencia entre el contenido del secreto y el tiempo de retorno.

#callout(kind: "patch", title: "Principio de defensa en profundidad")[
  Además del parche criptográfico, aplica *rate limiting* por IP/identidad y asegúrate de que ningún endpoint de soporte o telemetría serialize columnas de credenciales (`password_hash`) en la respuesta JSON mediante esquemas DTO explícitos.
]

#code-block(
  title: "patch/auth_service.diff",
  kind: "patch",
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

#callout(kind: "network", title: "Verificación posterior al parche")[
  Tras aplicar el parche y reconstruir el contenedor con `docker compose up -d --build`, repite exactamente el script de medición temporal y confirma que la diferencia entre prefijos cae dentro del ruido de medición ($Delta < 5 mu"s"$).
]
