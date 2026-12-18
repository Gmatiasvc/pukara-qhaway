#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "V",
  quechua: "Kichay",
  quechua-meaning: "Apertura controlada y gobierno de permisos",
  title: "Control de Acceso",
  summary: "Modelos formales de autorización (DAC, MAC, RBAC, ABAC y ReBAC), separación estructural entre AuthN y AuthZ, entropía de identificadores, aislamiento transaccional frente a condiciones de carrera TOCTOU, integridad de máquinas de estado, protocolos federados OAuth 2.0 y SAML 2.0, saneamiento LDAP y arquitectura de tickets Kerberos v5 en dominios corporativos.",
  accent: rgb("#155e75"),
)

En quechua, _Kichay_ significa abrir, desbloquear y franquear el paso. En la arquitectura de sistemas distribuidos modernos, decidir a quién se le abre una puerta, qué recursos puede inspeccionar o mutar y bajo qué garantías de estado e identidad corporativa se otorga dicho acceso constituye el núcleo de la ingeniería de autorización. Mientras la autenticación establece quién es el principal que invoca una operación, la autorización gobierna si esa operación preserva los invariantes de seguridad y negocio del sistema una vez superada la frontera de entrada.

La evidencia empírica en auditorías de aplicaciones empresariales muestra que los fallos más costosos no derivan únicamente de errores sintácticos de memoria o de inyecciones clásicas, sino de rupturas lógicas en los límites de privilegio, concurrencia transaccional sin serialización y confianza implícita entre sistemas federados. Un mismo servicio puede emplear primitivas criptográficas robustas para autenticar sesiones y, sin embargo, exponer facturas de otros inquilinos por ausencia de verificación de pertenencia, permitir saldos negativos bajo peticiones simultáneas o aceptar aserciones SAML cuya firma criptográfica cubre un subárbol distinto al consumido por la lógica de aplicación.

Este capítulo desarrolla los fundamentos matemáticos y arquitectónicos del control de acceso, la consistencia transaccional y la federación de identidades, aplicados de forma sistemática a los siete casos de estudio del capítulo sobre entornos de auditoría controlados. Cada módulo combina la formalización teórica del invariante, el diagrama de fronteras de confianza, una batería reproducible de pruebas diagnósticas defensivas y el parche arquitectónico en formato `diff`.

== Modelos Formales de Autorización

Un sistema de control de acceso auditable no puede descansar en comprobaciones dispersas e informales dentro de controladores HTTP. Su corrección requiere separar la verificación de identidad de la evaluación de políticas, modelar las operaciones válidas mediante estructuras matemáticas discretas y garantizar que la concurrencia y las transiciones de flujo de trabajo respeten invariantes demostrables.

=== Separación Formal entre Autenticación y Autorización

En ingeniería de seguridad de software, la *autenticación* (`AuthN`) y la *autorización* (`AuthZ`) son dos funciones lógicas ortogonales con dominios, codominios y supuestos de falla distintos. Sea $cal(C)$ el conjunto de credenciales o evidencias presentadas en una petición (tokens firmados, certificados cliente, tickets Kerberos o aserciones federadas), $cal(S)$ el conjunto finito de sujetos o principales reconocidos por el sistema, $cal(O)$ el conjunto de objetos o recursos protegidos y $cal(R)$ el conjunto de derechos o acciones atómicas (por ejemplo, `"read"`, `"write"`, `"approve"`, `"delete"`).

La autenticación se formaliza como una función parcial verificable que mapea evidencia criptográfica o de sesión hacia una identidad verificada (o al símbolo de rechazo $bot$):

$ f_"AuthN" : cal(C) -> cal(S) union {bot} $

Una vez determinado un sujeto $s = f_"AuthN"(c) != bot$, la autorización evalúa si el sujeto $s$ posee el derecho $r in cal(R)$ sobre el objeto $o in cal(O)$ dentro de un contexto operativo $chi in cal(X)$ (que puede incluir inquilino, marca temporal, estado del recurso o nivel de riesgo):

$ f_"AuthZ" : cal(S) times cal(O) times cal(R) times cal(X) -> {"allow", "deny"} $

El modelo clásico de Lampson (1971) representa la política base sin contexto dinámico mediante la *matriz de control de acceso* $(cal(S), cal(O), cal(R))$, definida como una matriz $M$ indexada por filas $s in cal(S)$ y columnas $o in cal(O)$, cuyas celdas contienen subconjuntos de derechos $M[s, o] subset.eq cal(R)$. Bajo este formalismo, una petición $(s, o, r)$ es autorizada si y solo si:

$ f_"AuthZ"(s, o, r) = "allow" <==> r in M[s, o] $

Una política segura opera siempre bajo el principio de *denegación por defecto* (*fail-closed*): toda celda no especificada se inicializa como $M[s, o] = emptyset$, y cualquier error de resolución de identidad, excepción en el motor de políticas o ausencia de metadatos de propiedad produce la salida `"deny"`. Confundir `AuthN` con `AuthZ` —asumiendo que todo sujeto autenticado ($s != bot$) puede acceder a cualquier recurso cuyo identificador conoce— equivale a colapsar todas las filas de $M$ en un único principal compartido, dando origen directo a fallas de autorización a nivel de objeto (BOLA) y de función (BFLA).

=== Taxonomía de Modelos: DAC, MAC, RBAC, ABAC y ReBAC

Dado que en sistemas reales las cardinalidades $|cal(S)|$ y $|cal(O)|$ pueden superar millones de entidades, materializar explícitamente la matriz $M$ resulta ineficiente y propenso a inconsistencias administrativas. Las arquitecturas modernas proyectan la matriz $(cal(S), cal(O), cal(R))$ mediante cinco familias formales de control de acceso:

1. *Control de Acceso Discrecional (DAC):* Cada objeto $o in cal(O)$ tiene un propietario $"owner"(o) in cal(S)$ con facultad para delegar derechos a otros sujetos mediante listas de control de acceso (ACLs, almacenamiento por columnas de $M$) o capacidades (almacenamiento por filas). Aunque flexible en sistemas de archivos POSIX y directorios corporativos, DAC es vulnerable a propagación transitiva no controlada de permisos cuando las ACLs se administran sin principio de mínimo privilegio.
2. *Control de Acceso Obligatorio (MAC):* Una autoridad central asigna etiquetas de sensibilidad desde un retículo parcialmente ordenado $(cal(L), lt.eq)$ tanto a sujetos $lambda(s)$ como a objetos $lambda(o)$. En el modelo de confidencialidad de Bell-LaPadula se imponen la propiedad de lectura simple ($"read" in M[s, o] ==> lambda(o) lt.eq lambda(s)$, sin lectura hacia arriba) y la propiedad estrella ($"write" in M[s, o] ==> lambda(s) lt.eq lambda(o)$, sin escritura hacia abajo). En el modelo de integridad de Biba las desigualdades se invierten para impedir que datos no confiables contaminen procesos críticos.
3. *Control de Acceso Basado en Roles (RBAC, estándar NIST INCITS 359):* Desacopla sujetos y permisos introduciendo un conjunto intermedio de roles $cal(K)_"role"$ mediante dos relaciones: asignación usuario-rol $"UA" subset.eq cal(S) times cal(K)_"role"$ y asignación permiso-rol $"PA" subset.eq (cal(O) times cal(R)) times cal(K)_"role"$. Un sujeto $s$ obtiene el derecho $r$ sobre $o$ si existe un rol activo $k$ tal que:
   $ exists k in cal(K)_"role" : (s, k) in "UA" and ((o, r), k) in "PA" $
   RBAC simplifica la auditoría de funciones administrativas (BFLA), pero por sí solo resulta insuficiente cuando las decisiones dependen de la propiedad específica de una fila o inquilino.
4. *Control de Acceso Basado en Atributos (ABAC):* Evalúa predicados booleanos arbitrarios $P$ sobre vectores de atributos del sujeto $A(s)$, del objeto $A(o)$, de la acción $A(r)$ y del entorno $A(chi)$:
   $ f_"ABAC"(s, o, r, chi) = "allow" <==> P(A(s), A(o), A(r), A(chi)) = "true" $
   En sistemas multi-inquilino, la restricción $A(s)."tenant" = A(o)."tenant"$ constituye una cláusula ABAC indispensable para garantizar aislamiento horizontal.
5. *Control de Acceso Basado en Relaciones (ReBAC):* Modela las autorizaciones como alcanzabilidad en un grafo dirigido etiquetado $G = (cal(V), cal(E))$, donde una petición $(s, o, r)$ es permitida si existe un camino válido entre el nodo sujeto $s$ y el nodo recurso $o$ que satisface una regla de composición relacional (como en arquitecturas inspiradas en Google Zanzibar).

#figure(
  caption: [Comparativa formal de los principales modelos de control de acceso y su aplicación defensiva.],
  table(
    columns: (0.8fr, 1.35fr, 1.35fr, 1.2fr),
    stroke: 0.5pt + rgb("#cbd5e1"),
    inset: 6pt,
    align: left,
    fill: (_, row) => if row == 0 { rgb("#f1f5f9") } else if calc.odd(row) { white } else { rgb("#f8fafc") },
    table.header(
      [*Modelo*], [*Mecanismo de Decisión*], [*Fortaleza Principal*], [*Límite Estructural*],
    ),
    [*DAC*], [ACLs por objeto y propietario], [Granularidad en archivos y AD], [Riesgo de delegación excesiva],
    [*MAC*], [Retículo de etiquetas $(cal(L), lt.eq)$], [Aislamiento estricto sin evasión], [Alta rigidez operativa],
    [*RBAC*], [Relaciones `"UA"` y `"PA"` por rol], [Gobierno de endpoints y BFLA], [Explosión de roles por fila],
    [*ABAC*], [Predicado $P(A(s), A(o), A(chi))$], [Aislamiento multi-inquilino y contexto], [Complejidad de políticas],
    [*ReBAC*], [Alcanzabilidad en grafo $G = (cal(V), cal(E))$], [Jerarquías colaborativas complejas], [Latencia de resolución en grafo],
  ),
)

=== Predecibilidad y Entropía de Identificadores de Recursos

La arquitectura de identificadores primarios expuestos en APIs constituye una capa secundaria de defensa en profundidad (*defense-in-depth*), jamás un sustituto de `f_AuthZ`. Cuando una aplicación expone claves primarias enteras autoincrementales (`1001`, `1002`, `1003`), el espacio de búsqueda entre dos registros consecutivos tiene cardinalidad unitaria y entropía efectiva $H_"eff" approx 0$ bits: conocer un identificador propio revela de inmediato el volumen aproximado de negocio y los identificadores adyacentes de otros clientes.

Una confusión frecuente en desarrollo consiste en migrar de enteros secuenciales a `UUIDv1` (RFC 9562) asumiendo impredecibilidad criptográfica. Sin embargo, un `UUIDv1` de 128 bits posee una estructura determinista compuesta por:

- Un sello temporal de 60 bits medido en intervalos de $100 "ns"$ desde el 15 de octubre de 1582 (`time_low`, `time_mid`, `time_hi_and_version`).
- Un valor `clock_seq` de 14 bits para desempate en retrocesos de reloj.
- Un identificador `node` de 48 bits derivado habitualmente de la dirección MAC de la interfaz de red del servidor.
- 6 bits fijos de versión (`0001`) y variante (`10`).

Dado que el campo `node` es constante para un mismo host generador y `clock_seq` cambia raramente, la incertidumbre real de un `UUIDv1` emitido dentro de una ventana temporal conocida $Delta T$ segundos se reduce exclusivamente a los ticks contenidos en dicha ventana:

$ H_"UUIDv1"(Delta T) = log_2 (Delta T dot 10^7) $

Para una ventana de $Delta T = 1 "s"$, el espacio de candidatos es $10^7$ ($approx 23.25$ bits), y si el reloj del sistema solo tiene resolución de milisegundos o se observan dos identificadores propios cercanos, el espacio se colapsa a pocos miles de valores predecibles.

En contraste, un `UUIDv4` asigna 6 bits a los metadatos de versión (`0100`) y variante (`10`) y extrae los 122 bits restantes de un generador pseudoaleatorio criptográficamente seguro (CSPRNG del kernel, como `getrandom(2)`). Su min-entropía es máxima sobre su espacio efectivo:

$ H_infinity ("UUIDv4") = log_2 (2^(122)) = 122 "bits" $

Bajo la paradoja del cumpleaños, la probabilidad de colisión tras generar $n$ identificadores `UUIDv4` independientes queda acotada por:

$ p_"col"(n) approx 1 - exp (- frac(n (n - 1), 2 dot 2^(122))) $

Incluso generando $n = 10^9$ identificadores diarios durante un siglo ($n approx 3.65 times 10^(13)$), la probabilidad acumulada de colisión permanece por debajo de $1.3 times 10^(-10)$, mientras la probabilidad de acertar un identificador válido en $q$ consultas arbitrarias satisface $q / 2^(122)$, prácticamente nula. Aun así, un identificador `UUIDv4` puede filtrarse en registros de proxy, cabeceras `Referer` o enlaces compartidos; por consiguiente, el control de acceso autoritativo siempre debe verificar $f_"AuthZ"(s, o, r, chi) = "allow"$ en el servidor.

=== Concurrencia Transaccional, Autómatas Finitos y Ventanas TOCTOU

Numerosas fallas de lógica de negocio emergen porque las reglas de dominio se verifican de manera puntual en el tiempo y sin modelar formalmente las transiciones válidas del ciclo de vida de una entidad. Todo proceso estructurado —como un flujo de pago, un cambio de credenciales con OTP o la redención de un cupón— puede formalizarse como un *autómata finito determinista* (AFD):

$ M = (Q, Sigma, delta, q_0, F) $

donde $Q$ es el conjunto finito de estados persistidos en el servidor, $Sigma$ el alfabeto finito de eventos o acciones autorizadas, $delta : Q times Sigma -> Q union {bot}$ la función de transición parcial que define las únicas transiciones legales, $q_0 in Q$ el estado inicial y $F subset.eq Q$ el conjunto de estados finales aceptados. Un flujo de negocio preserva su integridad si y solo si toda secuencia de eventos observada $w = sigma_1 sigma_2 dots.c sigma_m in Sigma^*$ conduce desde $q_0$ a un estado final $q_m in F$ sin pasar jamás por una transición indefinida $delta(q_(i-1), sigma_i) = bot$.

Aún cuando el autómata $M$ sea secuencialmente correcto, la ejecución concurrente de múltiples hilos o corrutinas puede violar los invariantes del sistema mediante una condición de carrera *Time-of-Check to Time-of-Use* (TOCTOU). Sea $I(sigma)$ un invariante de estado (por ejemplo, `"balance" gt.eq 0` o `"redeemed_count" lt.eq 1`). Una operación no atómica consta de dos instantes separados en el tiempo: la lectura de verificación $t_"check"$ y la escritura de mutación $t_"use"$, definiendo una ventana de vulnerabilidad:

$ Delta t = t_"use" - t_"check" > 0 $

Si $k$ peticiones concurrentes sobre el mismo registro alcanzan $t_"check"$ dentro del intervalo $[t_0, t_0 + Delta t]$ bajo el nivel de aislamiento por defecto `READ COMMITTED` en PostgreSQL, todas observan la misma instantánea previa $S_0$ donde el predicado $I(S_0)$ se cumple. Posteriormente, cada transacción ejecuta su mutación $t_"use"$ provocando anomalías de *Lost Update* o *Write Skew* que violan el invariante global ($I(S_"final") = "false"$).

#callout(kind: "verde", title: "Garantías de aislamiento SQL frente a TOCTOU")[
  El estándar ANSI SQL-92 y la arquitectura MVCC de PostgreSQL distinguen niveles de aislamiento con garantías crecientes. `READ COMMITTED` permite que dos transacciones lean el mismo saldo inicial simultáneamente. Para eliminar ventanas TOCTOU en operaciones financieras o de estado único se requiere una de tres defensas estructurales: (1) bloqueo pesimista a nivel de fila mediante `SELECT ... FOR UPDATE` dentro de una transacción explícita; (2) actualización atómica condicional (`UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1`) respaldada por restricciones `CHECK (balance >= 0)`; o (3) nivel de aislamiento `SERIALIZABLE` (SSI en PostgreSQL) con reintento controlado ante códigos de error `40001` (`serialization_failure`).
]

El siguiente diagrama sintetiza las tres fronteras que debe atravesar toda petición antes de modificar el estado persistente del sistema: verificación de identidad (`AuthN`), evaluación formal de autorización (`AuthZ`) y ejecución serializada sobre el autómata y la base de datos.

#diagram-frame(caption: [Arquitectura de referencia: separación entre AuthN, motor de políticas AuthZ y frontera de aislamiento transaccional.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), text(size: 8pt)[*Principal / Cliente*\ Credencial `c` · Petición `(o, r)`], fill: rgb("#f2f8fa"), stroke: 0.7pt + rgb("#155e75"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8pt)[*Capa AuthN*\ `f_AuthN(c) -> s`], fill: rgb("#f3f6fb"), stroke: 0.7pt + rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8pt)[*Motor AuthZ*\ RBAC · ABAC · ReBAC], fill: rgb("#fcf6f3"), stroke: 0.7pt + rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    node((0, 1), text(size: 8pt)[*Rechazo Fail-Closed*\ `401` / `403` / `409`], fill: rgb("#fbf4f6"), stroke: 0.7pt + rgb("#881337"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8pt)[*Autómata de Negocio*\ `delta(q, sigma) -> q'`], fill: rgb("#f6f4fb"), stroke: 0.7pt + rgb("#4c1d95"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8pt)[*Persistencia ACID*\ `FOR UPDATE` · `CHECK`], fill: rgb("#f3f9f5"), stroke: 0.7pt + rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", text(size: 7.5pt)[Token /\ Ticket], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", text(size: 7.5pt)[Identidad\ `s`], label-side: top, label-sep: 4pt),
    edge((1, 0), (0, 1), "->", text(size: 7.5pt)[`s = bot`], label-side: left, label-sep: 4pt),
    edge((2, 0), (0, 1), "->", text(size: 7.5pt)[`"deny"`], label-side: left, label-sep: 4pt),
    edge((2, 0), (1, 1), "->", text(size: 7.5pt)[`"allow"`], label-side: left, label-sep: 4pt),
    edge((1, 1), (2, 1), "<->", text(size: 7.5pt)[Transacción], label-side: bottom, label-sep: 4pt),
  )
]


== Autorización a Nivel de Objeto

En arquitecturas SaaS multi-inquilino, la falla de autorización a nivel de objeto (*Broken Object Level Authorization*, BOLA, históricamente catalogada como IDOR) ocurre cuando un servicio recibe un identificador de recurso proporcionado por el cliente y recupera o modifica la fila correspondiente sin validar que el principal autenticado posea legitimidad sobre dicho objeto específico. El primer caso de estudio (FastAPI + PostgreSQL) modela un sistema corporativo de gestión de facturas multi-inquilino donde convergen dos debilidades estructurales: la ausencia de verificación de pertenencia en las consultas SQL y la exposición de claves primarias predecibles (enteros secuenciales y `UUIDv1`).

=== Fundamento Teórico

Sea $cal(T)$ el conjunto de inquilinos (*tenants*) registrados en la plataforma y sea $cal(S)$ el conjunto de usuarios autenticados. Cada sujeto $s in cal(S)$ pertenece a un único inquilino asignado por la capa de identidad mediante la función $"tenant" : cal(S) -> cal(T)$, mientras que cada objeto factura $o in cal(O)$ mantiene dos atributos de propiedad inmutables en persistencia: su inquilino propietario $"tenant"(o) in cal(T)$ y su creador $"owner"(o) in cal(S)$.

El invariante fundamental de aislamiento horizontal multi-inquilino exige que la función de autorización ABAC evalúe simultáneamente la coincidencia de inquilino y el predicado de titularidad o rol privilegiado dentro de ese mismo inquilino:

$ f_"AuthZ"(s, o, r) = "allow" <==> ("tenant"(s) = "tenant"(o)) and ("owner"(o) = s or "role"(s) = "tenant_admin") $

Cuando el controlador omite la cláusula `AND tenant_id = :tenant_id` y delega únicamente en la clave primaria `WHERE id = :invoice_id`, el dominio efectivo de acceso del sujeto $s$ se expande de su partición lógica $cal(O)_("tenant"(s))$ al universo completo $cal(O)$. Si el espacio de identificadores está conformado por enteros secuenciales o `UUIDv1`, la entropía condicional $H(o | o_"propio")$ se aproxima a cero para secuencias autoincrementales y a $log_2(Delta T dot 10^7)$ bits para `UUIDv1` generados en una ventana de $Delta T$ segundos. La migración a identificadores externos `UUIDv4` (RFC 9562) eleva la incertidumbre ciega a $H_infinity("UUIDv4") = 122 "bits"$, pero solo la evaluación autoritativa del predicado $f_"AuthZ"$ garantiza el aislamiento cuando un identificador se divulga incidentalmente en enlaces, correos electrónicos o registros de auditoría.

=== Fronteras de Confianza

En el diseño defensivo del servicio FastAPI sobre PostgreSQL, el identificador enviado en la ruta HTTP (`GET /api/v1/invoices/{invoice_uuid}`) es tratado como una entrada no confiable que cruza la frontera de red. El contexto del inquilino (`tenant_id`) y del sujeto (`user_id`, `role`) nunca se acepta desde el cuerpo JSON ni desde parámetros de consulta: se deriva exclusivamente del token firmado verificado en la dependencia `AuthN` del servidor y se propaga tanto a la cláusula `WHERE` parametrizada como a la variable de sesión de PostgreSQL para políticas de *Row-Level Security* (RLS).

#diagram-frame(caption: [Frontera de aislamiento multi-inquilino: verificación de identidad, resolución por UUIDv4 y refuerzo RLS en PostgreSQL.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), text(size: 8pt)[*Cliente API*\ Token JWT + `invoice_uuid`], fill: rgb("#f2f8fa"), stroke: rgb("#155e75"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8pt)[*FastAPI Dependency*\ Verifica JWT · Extrae `tenant_id`], fill: rgb("#f3f6fb"), stroke: rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8pt)[*Repositorio Scoped*\ `WHERE public_id = $1`\ `AND tenant_id = $2`], fill: rgb("#fcf6f3"), stroke: rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8pt)[*Respuesta Uniforme*\ `404 Not Found` (sin oráculo)], fill: rgb("#fbf4f6"), stroke: rgb("#881337"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8pt)[*PostgreSQL + RLS*\ `ENABLE ROW LEVEL SECURITY`\ Índice único `UUIDv4`], fill: rgb("#f3f9f5"), stroke: rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", text(size: 7.5pt)[HTTPS], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", text(size: 7.5pt)[Contexto `s`], label-side: top, label-sep: 4pt),
    edge((2, 0), (2, 1), "<->", text(size: 7.5pt)[`SET LOCAL`], label-side: right, label-sep: 4pt),
    edge((2, 0), (1, 1), "->", text(size: 7.5pt)[Fila nula], label-side: left, label-sep: 4pt),
  )
]

Obsérvese un detalle crucial en la respuesta de rechazo: cuando un usuario autenticado del inquilino $A$ solicita un `UUIDv4` perteneciente al inquilino $B$, la API debe devolver `404 Not Found` en lugar de `403 Forbidden`, evitando crear un oráculo de existencia sobre recursos ajenos a su partición.

=== Diagnóstico del Defecto

El siguiente fragmento representa el antipatrón clásico presente en la implementación base analizada. Aunque la ruta exige un usuario autenticado mediante `Depends(get_current_user)`, la consulta SQL ignora por completo el atributo `current_user.tenant_id` y expone directamente la clave primaria entera autoincremental.

#code-block(
  title: "Antipatrón BOLA en FastAPI: búsqueda sin alcance de inquilino ni propiedad",
  lang: "python",
  ```python
  from fastapi import APIRouter, Depends, HTTPException
  from sqlalchemy import text
  from app.auth import Principal, get_current_user
  from app.db import get_db

  router = APIRouter(prefix="/api/v1/invoices")

  @router.get("/{invoice_id}")
  async def get_invoice(
      invoice_id: int,
      current_user: Principal = Depends(get_current_user),
      db=Depends(get_db),
  ):
      # CAUSA RAIZ: AuthN presente, pero ausencia total de predicado AuthZ
      # sobre tenant_id y owner_id; ademas expone clave entera secuencial.
      row = await db.fetch_one(
          text("SELECT id, tenant_id, owner_id, amount_cents, pdf_path "
               "FROM invoices WHERE id = :invoice_id"),
          {"invoice_id": invoice_id},
      )
      if row is None:
          raise HTTPException(status_code=404, detail="Invoice not found")
      return dict(row)
  ```
)

=== Verificación de Invariantes

Para verificar de forma automatizada el invariante de aislamiento multi-inquilino y la entropía de identificadores en integración continua, la batería defensiva de pruebas con `pytest` valida tres propiedades: (1) un usuario puede leer sus propias facturas mediante su `UUIDv4`, (2) cualquier consulta cruzada entre inquilinos o entre usuarios sin rol administrativo del mismo inquilino retorna `404` sin filtrar metadatos, y (3) todo identificador emitido cumple estrictamente la versión 4 de RFC 9562.

#code-block(
  title: "Prueba unitaria defensiva de aislamiento multi-inquilino y UUIDv4 (pytest)",
  lang: "python",
  ```python
  import uuid
  import pytest
  from httpx import AsyncClient

  @pytest.mark.asyncio
  async def test_invoice_cross_tenant_isolation_and_uuidv4(
      client: AsyncClient,
      token_tenant_a_user: str,
      token_tenant_b_user: str,
  ):
      # Crear factura bajo el inquilino A y comprobar version UUIDv4
      resp_create = await client.post(
          "/api/v1/invoices",
          json={"amount_cents": 15000, "currency": "USD"},
          headers={"Authorization": f"Bearer {token_tenant_a_user}"},
      )
      assert resp_create.status_code == 201
      public_id = resp_create.json()["public_id"]
      parsed = uuid.UUID(public_id)
      assert parsed.version == 4, "El identificador externo debe ser UUIDv4"

      # El propietario legitimo accede correctamente
      resp_owner = await client.get(
          f"/api/v1/invoices/{public_id}",
          headers={"Authorization": f"Bearer {token_tenant_a_user}"},
      )
      assert resp_owner.status_code == 200

      # Un principal autenticado de otro inquilino recibe 404 uniforme
      resp_other_tenant = await client.get(
          f"/api/v1/invoices/{public_id}",
          headers={"Authorization": f"Bearer {token_tenant_b_user}"},
      )
      assert resp_other_tenant.status_code == 404
  ```
)

=== Remediación

La remediación integral combina tres capas complementarias: sustitución de claves externas por `UUIDv4` generado con `gen_random_uuid()` en PostgreSQL (manteniendo el entero solo como clave sustituta interna no expuesta para rendimiento de índices B-tree), filtrado obligatorio por `tenant_id` y `owner_id` (o rol `tenant_admin`) en cada consulta del repositorio, y activación de *Row-Level Security* (RLS) en base de datos como red de seguridad ante errores futuros de programación.

#code-block(
  title: "Parche defensivo: alcance multi-inquilino, UUIDv4 y política RLS",
  lang: "diff",
  ```diff
  --- a/app/routers/invoices.py
  +++ b/app/routers/invoices.py
  @@ -1,22 +1,36 @@
  +from uuid import UUID
   from fastapi import APIRouter, Depends, HTTPException
   from sqlalchemy import text
   from app.auth import Principal, get_current_user
   from app.db import get_db
   
   router = APIRouter(prefix="/api/v1/invoices")
   
  -@router.get("/{invoice_id}")
  +@router.get("/{invoice_uuid}")
   async def get_invoice(
  -    invoice_id: int,
  +    invoice_uuid: UUID,
       current_user: Principal = Depends(get_current_user),
       db=Depends(get_db),
   ):
  +    if invoice_uuid.version != 4:
  +        raise HTTPException(status_code=404, detail="Invoice not found")
  +
  +    # Activar contexto de inquilino para politica RLS en la transaccion actual
  +    await db.execute(
  +        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
  +        {"tid": str(current_user.tenant_id)},
  +    )
  +
  +    is_tenant_admin = current_user.role == "tenant_admin"
       row = await db.fetch_one(
  -        text("SELECT id, tenant_id, owner_id, amount_cents, pdf_path "
  -             "FROM invoices WHERE id = :invoice_id"),
  -        {"invoice_id": invoice_id},
  +        text(
  +            "SELECT public_id, amount_cents, currency, status "
  +            "FROM invoices "
  +            "WHERE public_id = :public_id "
  +            "  AND tenant_id = :tenant_id "
  +            "  AND (:is_admin OR owner_id = :owner_id)"
  +        ),
  +        {
  +            "public_id": str(invoice_uuid),
  +            "tenant_id": current_user.tenant_id,
  +            "is_admin": is_tenant_admin,
  +            "owner_id": current_user.user_id,
  +        },
       )
       if row is None:
           raise HTTPException(status_code=404, detail="Invoice not found")
       return dict(row)
  --- a/migrations/004_invoices_uuid_rls.sql
  +++ b/migrations/004_invoices_uuid_rls.sql
  @@ -0,0 +1,11 @@
  +ALTER TABLE invoices
  +  ADD COLUMN public_id UUID NOT NULL DEFAULT gen_random_uuid();
  +CREATE UNIQUE INDEX idx_invoices_public_id ON invoices (public_id);
  +
  +ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
  +ALTER TABLE invoices FORCE ROW LEVEL SECURITY;
  +
  +CREATE POLICY invoices_tenant_isolation ON invoices
  +  USING (tenant_id = current_setting('app.current_tenant_id', true)::uuid)
  +  WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true)::uuid);
  ```
)

#callout(kind: "azul", title: "UUIDv4 es defensa en profundidad, nunca autorización")[
  Reemplazar enteros secuenciales o `UUIDv1` por `UUIDv4` elimina la enumeración determinista y protege metadatos de negocio (volumen de registros y marcas temporales de creación), pero no constituye por sí mismo un control de acceso. Si una ruta omite la verificación de `tenant_id` y `owner_id`, cualquier filtración accidental del `UUIDv4` en logs o cachés compromete de inmediato la confidencialidad del objeto.
]

== Autorización Funcional e Integridad de DTOs

Mientras BOLA afecta a la frontera horizontal entre instancias de un mismo tipo de recurso, la falla de autorización a nivel de función (*Broken Function Level Authorization*, BFLA) compromete la separación vertical entre operaciones estándar y administrativas. De forma paralela, la vulnerabilidad de *Mass Assignment* (asignación masiva) surge cuando un endpoint de creación o actualización enlaza directamente el diccionario recibido del cliente con los atributos persistentes del modelo de dominio, permitiendo sobrescribir campos privilegiados como `role`, `is_verified` o `credit_limit`. El segundo caso de estudio (Node.js/Express + PostgreSQL) analiza ambos defectos en una API de gestión de perfiles y administración de usuarios.

=== Fundamento Teórico

En términos del modelo RBAC, sea $cal(E)$ el conjunto finito de funciones o endpoints expuestos por la API (identificados por el par método HTTP y plantilla de ruta, por ejemplo `("DELETE", "/api/v1/admin/users/:id")`) y sea $cal(K)_"role"$ la jerarquía de roles del sistema (`"user" < "support" < "admin"`). Cada endpoint $e in cal(E)$ debe tener asociado un conjunto explícito de permisos requeridos $"Req"(e) subset.eq cal(P)$. Una petición de un sujeto $s$ sobre la función $e$ es válida si y solo si:

$ f_"BFLA"(s, e) = "allow" <==> "Req"(e) != emptyset and "Req"(e) subset.eq union.big_(k : (s, k) in "UA") "Perm"(k) $

La condición $"Req"(e) != emptyset$ expresa la denegación por defecto: ninguna ruta administrativa puede permanecer accesible por simple omisión de un middleware de autorización.

Para formalizar *Mass Assignment*, sea $cal(A)_"entity"$ el conjunto completo de columnas de la entidad de persistencia (por ejemplo `{"id", "email", "display_name", "bio", "role", "tenant_id", "is_active"}`), y sea $cal(A)_"mutable"(k, e) subset.eq cal(A)_"entity"$ el subconjunto estrictamente permitido de atributos modificables por el rol $k$ en la operación $e$. Dado un objeto JSON de entrada con conjunto de claves $cal(A)_"input"$, una proyección segura $pi_(k, e)$ garantiza que el estado resultante solo altera atributos dentro de la lista blanca explícita:

$ forall a in cal(A)_"entity" without cal(A)_"mutable"(k, e) : "value"_"after"(a) = "value"_"before"(a) $

En ingeniería defensiva se prefiere la semántica estricta de rechazo (*reject unknown keys*): si $cal(A)_"input" without cal(A)_"mutable"(k, e) != emptyset$, la capa de validación rechaza la petición con `400 Bad Request` y emite un evento de auditoría, en lugar de descartar silenciosamente atributos no autorizados.

=== Fronteras de Confianza

En Express, la arquitectura defensiva establece una tubería explícita de tres middlewares antes de invocar la lógica de negocio: (1) verificación de sesión (`requireAuth`), (2) guardián RBAC declarativo por permiso (`requirePermission("users:admin:write")`) registrado sobre el enrutador padre y sobre cada ruta sensible, y (3) validación y deserialización hacia un *Data Transfer Object* (DTO) inmutable validado con esquema estricto (`zod.strictObject`). El controlador nunca recibe `req.body` sin validar ni pasa el objeto de petición directamente a la capa ORM o al constructor de sentencias `UPDATE`.

=== Diagnóstico del Defecto

El código vulnerable analizado ilustra simultáneamente dos antipatrones frecuentes en backends Node.js: el endpoint `PATCH /api/v1/users/me` construye dinámicamente la lista de columnas `SET` a partir de `Object.keys(req.body)` permitiendo mutar el campo `role`, mientras que `DELETE /api/v1/admin/users/:id` solo aplica `requireAuth` sin verificar pertenencia al rol administrativo.

#code-block(
  title: "Antipatrón BFLA y Mass Assignment en Express + PostgreSQL",
  lang: "javascript",
  ```javascript
  import express from "express";
  import { requireAuth } from "../middleware/auth.js";
  import { pool } from "../db/pool.js";

  const router = express.Router();

  // CAUSA RAIZ 1 (Mass Assignment): enlaza directamente claves arbitrarias de req.body
  router.patch("/users/me", requireAuth, async (req, res) => {
    const keys = Object.keys(req.body);
    const values = Object.values(req.body);
    const assignments = keys.map((k, idx) => `${k} = $${idx + 1}`).join(", ");
    values.push(req.user.id);

    const { rows } = await pool.query(
      `UPDATE users SET ${assignments} WHERE id = $${values.length} RETURNING id, email, role`,
      values
    );
    return res.json(rows[0]);
  });

  // CAUSA RAIZ 2 (BFLA): ruta administrativa protegida solo con AuthN, sin RBAC
  router.delete("/admin/users/:id", requireAuth, async (req, res) => {
    await pool.query("DELETE FROM users WHERE id = $1", [req.params.id]);
    return res.status(204).send();
  });

  export default router;
  ```
)

=== Verificación de Invariantes

La verificación defensiva en `vitest` comprueba ambas fronteras de forma sistemática: valida que un usuario estándar no pueda invocar endpoints administrativos (`403 Forbidden`) ni inyectar atributos fuera de la lista blanca (`role`, `is_verified`) en la actualización de su perfil (`400 Bad Request` con persistencia inalterada).

#code-block(
  title: "Pruebas defensivas de RBAC y rechazo estricto de Mass Assignment (vitest)",
  lang: "javascript",
  ```javascript
  import { describe, it, expect } from "vitest";
  import request from "supertest";
  import { app } from "../src/app.js";
  import { getUserById, issueTestToken } from "./helpers.js";

  describe("Controles BFLA y DTO estricto", () => {
    it("rechaza con 403 la invocacion de funciones administrativas por rol user", async () => {
      const userToken = await issueTestToken({ userId: "u-std", role: "user" });
      const res = await request(app)
        .delete("/api/v1/admin/users/u-target")
        .set("Authorization", `Bearer ${userToken}`);

      expect(res.status).toBe(403);
      expect(await getUserById("u-target")).not.toBeNull();
    });

    it("rechaza con 400 atributos privilegiados en PATCH /users/me sin mutar el rol", async () => {
      const userToken = await issueTestToken({ userId: "u-std", role: "user" });
      const res = await request(app)
        .patch("/api/v1/users/me")
        .set("Authorization", `Bearer ${userToken}`)
        .send({ display_name: "Ana Quispe", role: "admin" });

      expect(res.status).toBe(400);
      const stored = await getUserById("u-std");
      expect(stored.role).toBe("user");
    });
  });
  ```
)

=== Remediación

La remediación elimina por completo la construcción dinámica de nombres de columna a partir de la entrada del cliente, introduce un esquema `zod` en modo `.strict()` envuelto en un DTO congelado (`Object.freeze`) y exige un middleware declarativo `requirePermission` respaldado por una matriz de permisos inmutable en servidor.

#code-block(
  title: "Parche defensivo: middleware RBAC y DTO inmutable con lista blanca",
  lang: "diff",
  ```diff
  --- a/src/routes/users.js
  +++ b/src/routes/users.js
  @@ -1,27 +1,46 @@
   import express from "express";
  +import { z } from "zod";
   import { requireAuth } from "../middleware/auth.js";
  +import { requirePermission } from "../middleware/rbac.js";
   import { pool } from "../db/pool.js";
   
   const router = express.Router();
   
  -// CAUSA RAIZ 1 (Mass Assignment): enlaza directamente claves arbitrarias de req.body
  +const ProfileUpdateDtoSchema = z
  +  .object({
  +    display_name: z.string().trim().min(2).max(80).optional(),
  +    bio: z.string().trim().max(240).optional(),
  +  })
  +  .strict();
  +
   router.patch("/users/me", requireAuth, async (req, res) => {
  -  const keys = Object.keys(req.body);
  -  const values = Object.values(req.body);
  -  const assignments = keys.map((k, idx) => `${k} = $${idx + 1}`).join(", ");
  -  values.push(req.user.id);
  +  const parsed = ProfileUpdateDtoSchema.safeParse(req.body);
  +  if (!parsed.success) {
  +    return res.status(400).json({ error: "Unrecognized or invalid profile fields" });
  +  }
  +  const dto = Object.freeze(parsed.data);
   
     const { rows } = await pool.query(
  -    `UPDATE users SET ${assignments} WHERE id = $${values.length} RETURNING id, email, role`,
  -    values
  +    `UPDATE users
  +        SET display_name = COALESCE($1, display_name),
  +            bio          = COALESCE($2, bio),
  +            updated_at   = NOW()
  +      WHERE id = $3
  +      RETURNING id, email, display_name, bio`,
  +    [dto.display_name ?? null, dto.bio ?? null, req.user.id]
     );
     return res.json(rows[0]);
   });
   
  -// CAUSA RAIZ 2 (BFLA): ruta administrativa protegida solo con AuthN, sin RBAC
  -router.delete("/admin/users/:id", requireAuth, async (req, res) => {
  -  await pool.query("DELETE FROM users WHERE id = $1", [req.params.id]);
  -  return res.status(204).send();
  -});
  +router.delete(
  +  "/admin/users/:id",
  +  requireAuth,
  +  requirePermission("users:admin:delete"),
  +  async (req, res) => {
  +    await pool.query("DELETE FROM users WHERE id = $1", [req.params.id]);
  +    return res.status(204).send();
  +  }
  +);
   
   export default router;
  ```
)

#callout(kind: "naranja", title: "Matriz de autorización centralizada y pruebas de regresión de rutas")[
  En aplicaciones Express o FastAPI con decenas de endpoints, el riesgo de BFLA suele reintroducirse durante refactorizaciones cuando un nuevo endpoint administrativo omite el decorador o middleware de rol. Una práctica madura consiste en introspeccionar la tabla de rutas registradas al iniciar la suite de pruebas y exigir que todo prefijo `/admin` o ruta marcada con metadatos privilegiados declare explícitamente una política RBAC no vacía.
]

== Consistencia Transaccional ante Concurrencia

Los sistemas financieros, billeteras digitales y motores promocionales operan bajo alta concurrencia asíncrona. Cuando un servicio asíncrono verifica un saldo o la disponibilidad de un cupón de un solo uso y posteriormente aplica la escritura en sentencias separadas sin serialización, se abre una condición de carrera *Time-of-Check to Time-of-Use* (TOCTOU). El tercer caso de estudio (FastAPI `async` + PostgreSQL) reproduce la pérdida de invariantes en transferencias de saldo y redención de cupones bajo ráfagas concurrentes de peticiones.

=== Fundamento Teórico

Considérese una cuenta con saldo inicial $B_0 gt.eq 0$ y una familia de $k$ transacciones concurrentes $T_1, T_2, dots.c, T_k$, donde cada transacción solicita un débito de monto $m_i > 0$ (o la redención de un cupón con límite de uso $L = 1$). El invariante de integridad contable exige que en todo estado comprometido $S$:

$ I_"saldo"(S) : B(S) gt.eq 0 quad and quad I_"cupon"(S) : "used_count"(S) lt.eq L $

Bajo el nivel de aislamiento por defecto `READ COMMITTED` en PostgreSQL (implementado mediante MVCC), cada sentencia `SELECT` lee la última versión confirmada al inicio de esa sentencia. Si $k$ corrutinas ejecutan `SELECT balance FROM accounts WHERE id = $1` en el intervalo $[t_0, t_0 + Delta t]$ antes de que cualquiera confirme su `UPDATE`, todas leen la misma instantánea $B_0$. Si $m_i lt.eq B_0$ pero $sum_(i=1)^k m_i > B_0$, el sistema sufre una anomalía de *Lost Update* o *Write Skew* y el saldo final infringe $B_"final" < 0$ (o el cupón queda redimido $k > 1$ veces).

Al adquirir un bloqueo pesimista exclusivo de fila mediante `SELECT ... FOR UPDATE` dentro de una transacción explícita `BEGIN ... COMMIT`, PostgreSQL impone un orden total estricto $T_(pi(1)) prec T_(pi(2)) prec dots.c prec T_(pi(k))$ sobre las transacciones que compiten por la misma tupla. La transacción $T_(pi(j))$ queda bloqueada hasta que $T_(pi(j-1))$ ejecuta `COMMIT` o `ROLLBACK`, momento en el cual PostgreSQL reevalúa la tupla actualizada (mecanismo `EvalPlanQual`), garantizando que la verificación $B_(j-1) gt.eq m_(pi(j))$ y la mutación $B_j = B_(j-1) - m_(pi(j))$ formen una sección crítica atómica con ventana efectiva $Delta t = 0$. Para transferencias entre dos cuentas $(a, b)$, el orden determinista de bloqueo por clave primaria (`ORDER BY id ASC FOR UPDATE`) previene además interbloqueos (*deadlocks*) entre transacciones simétricas $T_(a -> b)$ y $T_(b -> a)$.

=== Fronteras de Confianza

En este diseño, el servidor ASGI (`uvicorn` con `asyncio`) despacha múltiples corrutinas concurrentes sobre un *pool* de conexiones `asyncpg` hacia PostgreSQL. La sincronización en memoria del proceso Python (`asyncio.Lock`) resulta insuficiente en despliegues horizontales con múltiples réplicas o *workers*: la frontera autoritativa de serialización debe residir en el motor relacional mediante transacciones ACID, bloqueos `FOR UPDATE`, restricciones `CHECK (balance >= 0)` y claves de idempotencia únicas (`UNIQUE (idempotency_key)`).

#diagram-frame(caption: [Serialización transaccional: múltiples corrutinas concurrentes ordenadas mediante bloqueo de fila `FOR UPDATE` y restricción `CHECK`.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), text(size: 8pt)[*Ráfaga Concurrente*\ Corrutinas $T_1, dots.c, T_k$\ sobre misma cuenta], fill: rgb("#f2f8fa"), stroke: rgb("#155e75"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8pt)[*Pool FastAPI Async*\ `BEGIN` explícito\ `SELECT ... FOR UPDATE`], fill: rgb("#f3f6fb"), stroke: rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8pt)[*Cola de Bloqueo PG*\ $T_(pi(1)) prec T_(pi(2)) prec dots.c$\ Relectura post-commit], fill: rgb("#f3f9f5"), stroke: rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8pt)[*Rechazo Determinista*\ `409 Conflict` / saldo\ o cupón agotado], fill: rgb("#fbf4f6"), stroke: rgb("#881337"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8pt)[*Invariantes DDL*\ `CHECK (balance >= 0)`\ `UNIQUE (coupon, user)`], fill: rgb("#fcf6f3"), stroke: rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", text(size: 7.5pt)[$k$\ peticiones], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", text(size: 7.5pt)[Row Lock], label-side: top, label-sep: 4pt),
    edge((2, 0), (2, 1), "<->", text(size: 7.5pt)[Validación], label-side: right, label-sep: 4pt),
    edge((2, 0), (1, 1), "->", text(size: 7.5pt)[$B < m$], label-side: left, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

En la implementación base analizada, el endpoint de redención de cupones y débito lee el registro sin bloqueo de fila y realiza una pausa de E/S intermedia (registro de auditoría o verificación externa) antes de actualizar el estado. En un servidor `asyncio`, ese punto `await` cede el bucle de eventos a otras corrutinas que observan exactamente el mismo estado previo `redeemed = FALSE`.

#code-block(
  title: "Antipatrón TOCTOU en FastAPI asíncrono: verificación y mutación no atómicas",
  lang: "python",
  ```python
  from fastapi import APIRouter, Depends, HTTPException
  from app.auth import Principal, get_current_user
  from app.db import get_pool

  router = APIRouter(prefix="/api/v1/wallet")

  @router.post("/coupons/{code}/redeem")
  async def redeem_coupon(
      code: str,
      user: Principal = Depends(get_current_user),
      pool=Depends(get_pool),
  ):
      # CAUSA RAIZ: lectura sin transaccion ni bloqueo pesimista FOR UPDATE
      coupon = await pool.fetchrow(
          "SELECT id, amount_cents, redeemed FROM coupons WHERE code = $1",
          code,
      )
      if not coupon or coupon["redeemed"]:
          raise HTTPException(status_code=409, detail="Coupon unavailable")

      # Ventana TOCTOU: varias corrutinas superan la verificacion simultaneamente
      await pool.execute(
          "UPDATE wallets SET balance_cents = balance_cents + $1 WHERE user_id = $2",
          coupon["amount_cents"],
          user.user_id,
      )
      await pool.execute("UPDATE coupons SET redeemed = TRUE WHERE id = $1", coupon["id"])
      return {"credited_cents": coupon["amount_cents"]}
  ```
)

La prueba unitaria de concurrencia con `pytest` y `asyncio.gather` dispara diez peticiones simultáneas contra el mismo cupón de un solo uso y comprueba matemáticamente la conservación de saldo: exactamente una petición retorna `200`, las nueve restantes retornan `409` y el saldo final aumenta una única vez.

#code-block(
  title: "Prueba defensiva de concurrencia TOCTOU con asyncio.gather (pytest)",
  lang: "python",
  ```python
  import asyncio
  import pytest
  from httpx import AsyncClient

  @pytest.mark.asyncio
  async def test_single_use_coupon_is_atomic_under_concurrency(
      client: AsyncClient,
      auth_headers: dict,
      seed_wallet_and_coupon,
  ):
      initial_balance, coupon_code, coupon_value = await seed_wallet_and_coupon(
          balance_cents=1000, coupon_value=500
      )

      async def invoke_redeem():
          return await client.post(
              f"/api/v1/wallet/coupons/{coupon_code}/redeem",
              headers=auth_headers,
          )

      responses = await asyncio.gather(*(invoke_redeem() for _ in range(10)))
      statuses = [r.status_code for r in responses]

      assert statuses.count(200) == 1, f"Se esperaba exactamente 1 exito, obtenido: {statuses}"
      assert statuses.count(409) == 9

      wallet_resp = await client.get("/api/v1/wallet/me", headers=auth_headers)
      assert wallet_resp.json()["balance_cents"] == initial_balance + coupon_value
  ```
)

=== Remediación

El parche envuelve todo el flujo en una transacción PostgreSQL explícita (`async with conn.transaction():`), bloquea las filas involucradas en orden determinista mediante `FOR UPDATE`, inserta un registro de auditoría en `coupon_redemptions` protegido por una restricción `UNIQUE (coupon_id)` y respalda el saldo con `CHECK (balance_cents >= 0)`.

#code-block(
  title: "Parche defensivo: transacción ACID, bloqueo FOR UPDATE y restricciones DDL",
  lang: "diff",
  ```diff
  --- a/app/routers/wallet.py
  +++ b/app/routers/wallet.py
  @@ -8,21 +8,34 @@
       user: Principal = Depends(get_current_user),
       pool=Depends(get_pool),
   ):
  -    # CAUSA RAIZ: lectura sin transaccion ni bloqueo pesimista FOR UPDATE
  -    coupon = await pool.fetchrow(
  -        "SELECT id, amount_cents, redeemed FROM coupons WHERE code = $1",
  -        code,
  -    )
  -    if not coupon or coupon["redeemed"]:
  -        raise HTTPException(status_code=409, detail="Coupon unavailable")
  +    async with pool.acquire() as conn:
  +        async with conn.transaction():
  +            coupon = await conn.fetchrow(
  +                "SELECT id, amount_cents, redeemed "
  +                "FROM coupons WHERE code = $1 FOR UPDATE",
  +                code,
  +            )
  +            if not coupon or coupon["redeemed"]:
  +                raise HTTPException(status_code=409, detail="Coupon unavailable")
   
  -    # Ventana TOCTOU: varias corrutinas superan la verificacion simultaneamente
  -    await pool.execute(
  -        "UPDATE wallets SET balance_cents = balance_cents + $1 WHERE user_id = $2",
  -        coupon["amount_cents"],
  -        user.user_id,
  -    )
  -    await pool.execute("UPDATE coupons SET redeemed = TRUE WHERE id = $1", coupon["id"])
  -    return {"credited_cents": coupon["amount_cents"]}
  +            await conn.execute(
  +                "UPDATE coupons SET redeemed = TRUE, redeemed_by = $2 "
  +                "WHERE id = $1",
  +                coupon["id"],
  +                user.user_id,
  +            )
  +            await conn.execute(
  +                "INSERT INTO coupon_redemptions (coupon_id, user_id) VALUES ($1, $2)",
  +                coupon["id"],
  +                user.user_id,
  +            )
  +            updated = await conn.fetchrow(
  +                "UPDATE wallets SET balance_cents = balance_cents + $1 "
  +                "WHERE user_id = $2 RETURNING balance_cents",
  +                coupon["amount_cents"],
  +                user.user_id,
  +            )
  +            return {
  +                "credited_cents": coupon["amount_cents"],
  +                "balance_cents": updated["balance_cents"],
  +            }
  --- a/migrations/006_wallet_invariants.sql
  +++ b/migrations/006_wallet_invariants.sql
  @@ -0,0 +1,6 @@
  +ALTER TABLE wallets
  +  ADD CONSTRAINT chk_wallets_non_negative CHECK (balance_cents >= 0);
  +
  +CREATE TABLE coupon_redemptions (
  +  coupon_id UUID PRIMARY KEY REFERENCES coupons(id),
  +  user_id   UUID NOT NULL REFERENCES users(id),
  +  redeemed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  +);
  ```
)

#callout(kind: "verde", title: "Prevención de interbloqueos en transferencias bilaterales")[
  Al transferir fondos entre dos cuentas $A$ y $B$, bloquear primero la fila de origen y luego la de destino puede causar un *deadlock* si otra transacción transfiere simultáneamente de $B$ hacia $A$. Ordenar siempre los identificadores (`ids = sorted([src_id, dst_id])`) y ejecutar `SELECT id, balance_cents FROM wallets WHERE id = ANY($1) ORDER BY id ASC FOR UPDATE` garantiza ausencia de ciclos en el grafo de espera.
]

== Delegación Segura con OAuth 2.0

OAuth 2.0 (RFC 6749) y sus mejores prácticas de seguridad vigentes (RFC 9700) definen el marco de autorización delegada mediante el cual un proveedor de identidad (*Authorization Server* / IdP) emite credenciales temporales hacia una aplicación cliente sin exponer las contraseñas del usuario. Sin embargo, implementaciones permisivas en la validación de `redirect_uri`, la omisión del parámetro criptográfico `state` o la ausencia de *Proof Key for Code Exchange* (PKCE, RFC 7636) permiten desviar códigos de autorización, fijar sesiones de terceros o canjear códigos interceptados. El cuarto caso de estudio (Flask IdP + Flask Client) modela un flujo *Authorization Code* completo bajo estas fronteras.

=== Fundamento Teórico

La seguridad del flujo *Authorization Code* depende de tres propiedades formales independientes que vinculan la solicitud inicial del cliente, el navegador del usuario y el intercambio canal-trasero (*back-channel*) del código `code` por un *Access Token*:

1. *Coincidencia exacta de `redirect_uri`:* Sea $cal(U)_"reg"(c)$ el conjunto finito de URIs de retorno pre-registradas para el cliente $c$. El IdP debe evaluar igualdad binaria exacta carácter por carácter (`u_req in U_reg(c)`), prohibiendo prefijos (`startswith`), comodines de subdominio y redirecciones abiertas. Cualquier relajación rompe la propiedad de confinamiento del código `code`.
2. *Vinculación anti-CSRF mediante `state`:* Antes de redirigir al usuario, el cliente genera un nonce $sigma_"state" arrow.l cal(U)({0, 1}^(256))$ desde un CSPRNG, lo vincula criptográficamente a la sesión HTTP (`HttpOnly`, `SameSite=Lax`) y al recibir el retorno exige igualdad en tiempo constante:
   $ "CTEq"(sigma_"state"^"callback", sigma_"state"^"session") = "true" $
   Esto impide que un tercero inyecte su propio código de autorización en la sesión del usuario (*Login CSRF*).
3. *Prueba criptográfica de posesión mediante PKCE (`S256`):* El cliente genera un secreto efímero $v = "code_verifier"$ con entropía mínima de 256 bits ($43 lt.eq |v| lt.eq 128$ caracteres en el alfabeto no reservado RFC 3986) y deriva el desafío unidireccional:
   $ d = "code_challenge" = "Base64Url"("SHA256"(v)) $
   El IdP almacena $(d, "S256")$ asociado al código de un solo uso `code` y, durante el canje `POST /oauth/token`, solo emite el token si se verifica:
   $ "CTEq"("Base64Url"("SHA256"(v_"token")), d) = "true" $
   Gracias a la resistencia a preimagen de `SHA-256`, un observador que intercepte `code` y $d$ en el canal frontal no puede calcular $v$ ni canjear el código.

=== Fronteras de Confianza

En este escenario, la frontera crítica separa el canal frontal (*front-channel*, que transita por el navegador del usuario y está expuesto a historiales, extensiones y cabeceras `Referer`) del canal trasero (*back-channel* servidor-a-servidor autenticado). Tanto el IdP como el cliente deben mantener estado de un solo uso y rechazar cualquier degradación del método PKCE desde `S256` hacia `plain`.

#diagram-frame(caption: [Flujo OAuth 2.0 Authorization Code con PKCE (`S256`), `state` vinculado a sesión y `redirect_uri` exacto.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), text(size: 8pt)[*Flask Client*\ Genera `state` + `v`\ `d = B64Url(SHA256(v))`], fill: rgb("#f2f8fa"), stroke: rgb("#155e75"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8pt)[*Navegador (User-Agent)*\ Canal frontal no confiable\ Cookie `SameSite=Lax`], fill: rgb("#fcf6f3"), stroke: rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8pt)[*Flask IdP (`/authorize`)*\ Match exacto `redirect_uri`\ Guarda `(code, d, c_id)`], fill: rgb("#f3f6fb"), stroke: rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((0, 1), text(size: 8pt)[*Callback Client*\ Verifica `CTEq(state)`\ Borra `state` de sesión], fill: rgb("#f6f4fb"), stroke: rgb("#4c1d95"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8pt)[*Flask IdP (`/token`)*\ Verifica `SHA256(v) == d`\ Invalida `code` (1 uso)], fill: rgb("#f3f9f5"), stroke: rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", text(size: 7.5pt)[`state`, `d`], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", text(size: 7.5pt)[AuthZ Req], label-side: top, label-sep: 4pt),
    edge((2, 0), (0, 1), "->", text(size: 7.5pt)[`code` ,\ `state`], label-side: left, label-sep: 4pt),
    edge((0, 1), (2, 1), "<->", text(size: 7.5pt)[Back-channel\ `code` + `v`], label-side: bottom, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

En el antipatrón analizado, el proveedor de identidad valida `redirect_uri` usando `startswith` sobre el prefijo del dominio registrado —lo que acepta rutas arbitrarias o subdominios manipulados— y no almacena ni exige `code_challenge`. Simultáneamente, el cliente Flask ignora el parámetro `state` en `/callback`.

#code-block(
  title: "Antipatrón OAuth 2.0 en Flask IdP y Client: prefijo permisivo, sin state ni PKCE",
  lang: "python",
  ```python
  # idp/routes.py (fragmento vulnerable)
  @idp_bp.get("/oauth/authorize")
  def authorize():
      client = CLIENTS.get(request.args.get("client_id"))
      redirect_uri = request.args.get("redirect_uri", "")
      # CAUSA RAIZ 1: validacion por prefijo en lugar de coincidencia exacta
      if not client or not redirect_uri.startswith(client["redirect_prefix"]):
          abort(400, "Invalid redirect_uri")
      # CAUSA RAIZ 2: ausencia de PKCE (code_challenge / S256)
      code = secrets.token_urlsafe(24)
      AUTH_CODES[code] = {"client_id": client["id"], "sub": session["user_id"]}
      return redirect(f"{redirect_uri}?code={code}&state={request.args.get('state', '')}")

  # client/routes.py (fragmento vulnerable)
  @client_bp.get("/callback")
  def oauth_callback():
      # CAUSA RAIZ 3: no valida state contra la sesion HTTP del usuario
      code = request.args["code"]
      token_resp = exchange_code_for_token(code=code)
      session["access_token"] = token_resp["access_token"]
      return redirect("/dashboard")
  ```
)

=== Verificación de Invariantes

La batería `pytest` verifica defensivamente los cuatro controles obligatorios de RFC 9700: rechazo de `redirect_uri` no exacto, rechazo de `state` ausente o alterado, exigencia de PKCE `S256` y anulación inmediata del código tras su primer uso.

#code-block(
  title: "Pruebas unitarias defensivas de OAuth 2.0 (redirect_uri exacto, state y PKCE)",
  lang: "python",
  ```python
  import base64, hashlib, secrets

  def test_oauth_enforces_exact_redirect_pkce_and_state(idp_client, rp_client):
      # 1. Rechazo de redirect_uri que solo coincide por prefijo
      r_bad_uri = idp_client.get(
          "/oauth/authorize",
          query_string={
              "client_id": "pukara-app",
              "redirect_uri": "https://app.pukara.local/callback/open-redir",
              "response_type": "code",
              "code_challenge": "abc",
              "code_challenge_method": "S256",
          },
      )
      assert r_bad_uri.status_code == 400

      # 2. Rechazo de callback sin coincidencia criptografica de state
      with rp_client.session_transaction() as sess:
          sess["oauth_state"] = "expected-state-nonce"
      r_bad_state = rp_client.get("/callback?code=validcode&state=forged-state")
      assert r_bad_state.status_code == 403

      # 3. Rechazo de intercambio /oauth/token con code_verifier incorrecto
      verifier = secrets.token_urlsafe(48)
      challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
      code = issue_test_auth_code(client_id="pukara-app", redirect_uri="https://app.pukara.local/callback", challenge=challenge)
      r_bad_pkce = idp_client.post("/oauth/token", data={"code": code, "code_verifier": "wrong", "client_id": "pukara-app", "redirect_uri": "https://app.pukara.local/callback"})
      assert r_bad_pkce.status_code == 400
  ```
)

=== Remediación

El parche implementa coincidencia exacta contra un conjunto inmutable `allowed_redirect_uris`, verificación obligatoria de PKCE `S256` con consumo único del código mediante `AUTH_CODES.pop(code, None)` y comparación en tiempo constante (`hmac.compare_digest`) tanto para `state` como para `code_challenge`.

#code-block(
  title: "Parche defensivo: coincidencia exacta de redirect_uri, PKCE S256 y state",
  lang: "diff",
  ```diff
  --- a/idp/routes.py
  +++ b/idp/routes.py
  @@ -1,12 +1,31 @@
  +import base64, hashlib, hmac, secrets
  +
   @idp_bp.get("/oauth/authorize")
   def authorize():
       client = CLIENTS.get(request.args.get("client_id"))
       redirect_uri = request.args.get("redirect_uri", "")
  -    if not client or not redirect_uri.startswith(client["redirect_prefix"]):
  +    challenge = request.args.get("code_challenge", "")
  +    method = request.args.get("code_challenge_method", "")
  +    if not client or redirect_uri not in client["allowed_redirect_uris"]:
           abort(400, "Invalid redirect_uri")
  +    if method != "S256" or not (43 <= len(challenge) <= 128):
  +        abort(400, "PKCE S256 code_challenge required")
       code = secrets.token_urlsafe(32)
  -    AUTH_CODES[code] = {"client_id": client["id"], "sub": session["user_id"]}
  +    AUTH_CODES[code] = {
  +        "client_id": client["id"],
  +        "redirect_uri": redirect_uri,
  +        "code_challenge": challenge,
  +        "sub": session["user_id"],
  +    }
       return redirect(f"{redirect_uri}?code={code}&state={request.args.get('state', '')}")
  +
  +@idp_bp.post("/oauth/token")
  +def exchange_token():
  +    entry = AUTH_CODES.pop(request.form.get("code", ""), None)
  +    verifier = request.form.get("code_verifier", "")
  +    if not entry or entry["redirect_uri"] != request.form.get("redirect_uri"):
  +        abort(400, "Invalid authorization code")
  +    computed = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
  +    if not hmac.compare_digest(computed, entry["code_challenge"]):
  +        abort(400, "PKCE verification failed")
  +    return issue_signed_tokens(sub=entry["sub"], aud=entry["client_id"])
  --- a/client/routes.py
  +++ b/client/routes.py
  @@ -1,6 +1,11 @@
   @client_bp.get("/callback")
   def oauth_callback():
  -    code = request.args["code"]
  -    token_resp = exchange_code_for_token(code=code)
  +    expected_state = session.pop("oauth_state", None)
  +    received_state = request.args.get("state", "")
  +    verifier = session.pop("pkce_verifier", None)
  +    if not expected_state or not hmac.compare_digest(received_state, expected_state):
  +        abort(403, "Invalid OAuth state")
  +    token_resp = exchange_code_for_token(code=request.args["code"], code_verifier=verifier)
       session["access_token"] = token_resp["access_token"]
       return redirect("/dashboard")
  ```
)

#callout(kind: "cian", title: "Obligatoriedad de PKCE incluso para clientes confidenciales")[
  RFC 9700 establece que PKCE (`S256`) debe aplicarse tanto en clientes públicos (SPA, aplicaciones móviles) como en clientes confidenciales con `client_secret`, ya que mitiga la inyección de códigos de autorización y vincula criptográficamente el inicio y el cierre del flujo por usuario.
]

== Integridad de Flujos de Negocio

Los procesos de negocio compuestos por múltiples pasos —como el flujo de compra (*checkout*), aprobación documental o cambio de correo electrónico— fallan cuando el servidor confía en que el cliente invocará los endpoints en el orden sugerido por la interfaz gráfica. El quinto caso de estudio (Node.js/Express + SQLite) estudia la ruptura de secuencias de compra (*workflow bypass*) cuando un endpoint final no verifica los estados previos persistidos en el servidor.

=== Fundamento Teórico

El ciclo de vida de un pedido se modela como un autómata finito determinista $M = (Q, Sigma, delta, q_0, F)$ con conjunto de estados $Q = {"CART", "SHIPPING_SET", "PAYMENT_VERIFIED", "CONFIRMED", "CANCELLED"}$, estado inicial $q_0 = "CART"$ y estado de aceptación $F = {"CONFIRMED"}$. La función de transición parcial $delta : Q times Sigma -> Q union {bot}$ admite exclusivamente las aristas dirigidas declaradas en el grafo de negocio:

$ delta("CART", "set_shipping") = "SHIPPING_SET", quad delta("SHIPPING_SET", "verify_payment") = "PAYMENT_VERIFIED" $
$ delta("PAYMENT_VERIFIED", "confirm_order") = "CONFIRMED" $

Cualquier invocación fuera de dominio —por ejemplo intentar ejecutar `"confirm_order"` desde `"CART"` o `"SHIPPING_SET"`— evalúa a $delta(q, sigma) = bot$ y debe ser rechazada con `409 Conflict`. Además, el monto a cobrar $P(o)$ y el estado actual $q(o)$ constituyen atributos *server-authoritative*: se recalculan y persisten en la base de datos del servidor y jamás se leen desde campos ocultos del formulario, cookies sin firma o el cuerpo JSON enviado por el cliente.

=== Fronteras de Confianza

En esta arquitectura, la tabla `orders` en SQLite almacena el estado actual y una marca de versión (`version INTEGER`) para actualizaciones atómicas con guarda de estado (`WHERE id = ? AND status = ?`). El controlador Express delega todas las transiciones en un motor de máquina de estados centralizado que impide saltos de etapa y re-ejecuciones de etapas ya concluidas.

#diagram-frame(caption: [Autómata finito determinista del flujo de compra: transiciones legales validadas exclusivamente en servidor.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), text(size: 8pt)[*`CART`*\ Recálculo servidor\ de ítems y subtotal], fill: rgb("#f2f8fa"), stroke: rgb("#155e75"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8pt)[*`SHIPPING_SET`*\ Dirección validada\ Costo envío fijado], fill: rgb("#f3f6fb"), stroke: rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8pt)[*`PAYMENT_VERIFIED`*\ Recibo pasarela\ `amount == total`], fill: rgb("#f6f4fb"), stroke: rgb("#4c1d95"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8pt)[*Rechazo `409`*\ `delta(q, sigma) = bot`], fill: rgb("#fbf4f6"), stroke: rgb("#881337"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8pt)[*`CONFIRMED`*\ Estado final $F$\ Orden inmutable], fill: rgb("#f3f9f5"), stroke: rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", text(size: 7.5pt)[`set_shipping`], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", text(size: 7.5pt)[`verify_payment`], label-side: top, label-sep: 4pt),
    edge((2, 0), (2, 1), "->", text(size: 7.5pt)[`confirm_order`], label-side: right, label-sep: 4pt),
    edge((0, 0), (1, 1), "->", text(size: 7.5pt)[Salto\ directo], label-side: left, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El antipatrón analizado permite confirmar una orden invocando directamente `POST /api/v1/orders/:id/confirm` sin comprobar que el estado previo en SQLite sea `PAYMENT_VERIFIED`, y confía en el indicador booleano `req.body.paymentConfirmed` proporcionado por el cliente.

#code-block(
  title: "Antipatrón de salto de estado en Express + SQLite",
  lang: "javascript",
  ```javascript
  // CAUSA RAIZ: confia en bandera del cliente y no valida el estado previo persistido
  router.post("/orders/:id/confirm", requireAuth, (req, res) => {
    const order = db.prepare("SELECT * FROM orders WHERE id = ? AND user_id = ?")
      .get(req.params.id, req.user.id);
    if (!order) return res.status(404).json({ error: "Order not found" });

    if (req.body.paymentConfirmed === true) {
      db.prepare("UPDATE orders SET status = 'CONFIRMED' WHERE id = ?").run(order.id);
      return res.json({ id: order.id, status: "CONFIRMED" });
    }
    return res.status(400).json({ error: "Payment required" });
  });
  ```
)

=== Verificación de Invariantes

La suite defensiva en `vitest` comprueba que toda transición ilegal —como confirmar una orden desde `CART` o `SHIPPING_SET` aun enviando indicadores manipulados— es rechazada con `409 Conflict`, y que solo la secuencia íntegra alcanza `CONFIRMED`.

#code-block(
  title: "Prueba defensiva de transiciones del autómata de pedidos (vitest)",
  lang: "javascript",
  ```javascript
  import { describe, it, expect } from "vitest";
  import request from "supertest";
  import { app } from "../src/app.js";

  describe("Integridad de maquina de estados en pedidos", () => {
    it("rechaza con 409 el salto directo de CART a CONFIRMED", async () => {
      const { token, orderId } = await createOrderInCartState();
      const res = await request(app)
        .post(`/api/v1/orders/${orderId}/confirm`)
        .set("Authorization", `Bearer ${token}`)
        .send({ paymentConfirmed: true });

      expect(res.status).toBe(409);
      expect(getOrderStatus(orderId)).toBe("CART");
    });

    it("permite confirmacion unicamente desde estado PAYMENT_VERIFIED", async () => {
      const { token, orderId } = await createOrderInPaymentVerifiedState();
      const res = await request(app)
        .post(`/api/v1/orders/${orderId}/confirm`)
        .set("Authorization", `Bearer ${token}`);

      expect(res.status).toBe(200);
      expect(res.body.status).toBe("CONFIRMED");
    });
  });
  ```
)

=== Remediación

La remediación define una tabla inmutable de transiciones legales `ALLOWED_TRANSITIONS` y ejecuta el cambio mediante un `UPDATE` atómico con guarda de estado (`WHERE id = ? AND user_id = ? AND status = ?`) respaldado por una verificación `changes === 1` y un registro de pago verificado criptográficamente en servidor.

#code-block(
  title: "Parche defensivo: transición atómica validada en servidor",
  lang: "diff",
  ```diff
  --- a/src/routes/orders.js
  +++ b/src/routes/orders.js
  @@ -1,12 +1,27 @@
  +const ALLOWED_TRANSITIONS = Object.freeze({
  +  CART: new Set(["SHIPPING_SET", "CANCELLED"]),
  +  SHIPPING_SET: new Set(["PAYMENT_VERIFIED", "CANCELLED"]),
  +  PAYMENT_VERIFIED: new Set(["CONFIRMED"]),
  +  CONFIRMED: new Set(),
  +});
  +
   router.post("/orders/:id/confirm", requireAuth, (req, res) => {
  -  const order = db.prepare("SELECT * FROM orders WHERE id = ? AND user_id = ?")
  -    .get(req.params.id, req.user.id);
  +  const order = db
  +    .prepare("SELECT id, status, payment_receipt_id, total_cents FROM orders WHERE id = ? AND user_id = ?")
  +    .get(req.params.id, req.user.id);
     if (!order) return res.status(404).json({ error: "Order not found" });
   
  -  if (req.body.paymentConfirmed === true) {
  -    db.prepare("UPDATE orders SET status = 'CONFIRMED' WHERE id = ?").run(order.id);
  -    return res.json({ id: order.id, status: "CONFIRMED" });
  +  if (!ALLOWED_TRANSITIONS[order.status]?.has("CONFIRMED") || !order.payment_receipt_id) {
  +    return res.status(409).json({ error: "Invalid state transition" });
     }
  -  return res.status(400).json({ error: "Payment required" });
  +
  +  const result = db
  +    .prepare("UPDATE orders SET status = 'CONFIRMED', confirmed_at = CURRENT_TIMESTAMP WHERE id = ? AND user_id = ? AND status = 'PAYMENT_VERIFIED'")
  +    .run(order.id, req.user.id);
  +  if (result.changes !== 1) {
  +    return res.status(409).json({ error: "Concurrent state transition conflict" });
  +  }
  +  return res.json({ id: order.id, status: "CONFIRMED" });
   });
  ```
)

#callout(kind: "morado", title: "Invariantes de negocio declarados como máquina de estados explícita")[
  Centralizar las transiciones legales en una tabla de estados y combinarlas con `UPDATE ... WHERE status = :expected_state` transforma reglas implícitas del flujo de interfaz en invariantes verificables por pruebas unitarias y resistentes a saltos de etapa y repetición concurrente.
]

== Federación SAML y Consultas de Directorio

En ecosistemas corporativos con inicio de sesión único (*Single Sign-On*), la federación SAML 2.0 y las consultas a directorios OpenLDAP constituyen fronteras críticas donde la ambigüedad sintáctica puede subvertir la identidad verificada. El sexto caso de estudio (FastAPI + OpenLDAP) examina dos fallos estructurales: *XML Signature Wrapping* (XSW) en el procesamiento de aserciones SAML y la inyección de filtros LDAP por ausencia de escape conforme a RFC 4515.

=== Fundamento Teórico

Un documento SAML 2.0 es un árbol ordenado $T$ que contiene una firma XML-DSig (`<Signature>`) cuya referencia `<Reference URI="#id">` firma la forma canónica exclusiva (`exc-c14n`) de un subárbol concreto $T_"signed" subset.eq T$. La vulnerabilidad XSW ocurre cuando el validador criptográfico comprueba que la firma sobre $T_"signed"$ es auténtica, pero la capa de aplicación extrae el atributo de identidad (`<NameID>`) recorriendo el árbol completo mediante consultas XPath relativas o laxas (`//Assertion`) que alcanzan un subárbol distinto $T_"app" != T_"signed"$ no cubierto por la firma. El invariante de integridad de aserciones exige identidad estricta de referencia junto con validación temporal y de audiencia:

$ T_"app" = T_"signed" quad and quad "ValidSig"(T_"signed", K_"IdP") = "true" quad and quad "NotBefore" lt.eq t_"now" < "NotOnOrAfter" $

De manera análoga, un filtro de búsqueda LDAP (RFC 4515) pertenece a una gramática libre de contexto cuyos delimitadores son `(`, `)`, `&`, `|`, `!` y el comodín `*`. Si una cadena de entrada $u$ se interpola sin escape en `(uid=u)`, cualquier carácter reservado modifica el árbol de sintaxis abstracta (AST) del filtro. La función biyectiva de escape $E_"4515"(u)$ sustituye cada byte reservado del conjunto `{\, *, (, ), NUL}` por `\` seguido de su codificación hexadecimal (`\5c`, `\2a`, `\28`, `\29`, `\00`), garantizando que $E_"4515"(u)$ permanezca siempre como un único nodo hoja literal dentro del AST del filtro LDAP.

=== Fronteras de Confianza

En este diseño, el *Service Provider* (FastAPI) debe tratar la respuesta SAML POST como entrada no confiable, rechazar entidades externas XML (XXE) mediante `defusedxml`, validar la firma con `signxml` operando exclusivamente sobre el nodo `verified.signed_xml` devuelto por el verificador, y sanear con `escape_filter_chars` cualquier atributo antes de consultar OpenLDAP.

#diagram-frame(caption: [Frontera SAML 2.0 y OpenLDAP: extracción vinculada al subárbol firmado `signed_xml` y saneamiento RFC 4515.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), text(size: 8pt)[*SAML `<Response>`*\ XML no confiable\ (posible XSW)], fill: rgb("#fcf6f3"), stroke: rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8pt)[*Verificador `signxml`*\ `defusedxml` + `exc-c14n`\ Devuelve `signed_xml`], fill: rgb("#f3f6fb"), stroke: rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8pt)[*Extractor SP*\ Lee `<NameID>` solo de\ `signed_xml` + `Audience`], fill: rgb("#f6f4fb"), stroke: rgb("#4c1d95"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8pt)[*Escape RFC 4515*\ `escape_filter_chars`\ Preserva AST], fill: rgb("#f2f8fa"), stroke: rgb("#155e75"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8pt)[*OpenLDAP*\ Filtro parametrizado\ `(uid=E_4515(u))`], fill: rgb("#f3f9f5"), stroke: rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", text(size: 7.5pt)[Base64], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", text(size: 7.5pt)[$T_"signed"$], label-side: top, label-sep: 4pt),
    edge((2, 0), (1, 1), "->", text(size: 7.5pt)[`uid`], label-side: left, label-sep: 4pt),
    edge((1, 1), (2, 1), "<->", text(size: 7.5pt)[LDAPS], label-side: bottom, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El antipatrón analizado valida la firma sobre el XML completo pero ignora el subárbol devuelto por `XMLVerifier`, leyendo el primer `<NameID>` hallado en el documento raíz; luego concatena dicho valor sin escape en un filtro LDAP.

#code-block(
  title: "Antipatrón XSW en SAML e inyección de filtros LDAP en FastAPI",
  lang: "python",
  ```python
  from lxml import etree
  from signxml import XMLVerifier

  def process_saml_and_lookup_ldap(xml_bytes: bytes, idp_cert_pem: str, ldap_conn):
      root = etree.fromstring(xml_bytes)
      # CAUSA RAIZ 1 (XSW): verifica firma pero descarta el subarbol signed_xml
      XMLVerifier().verify(root, x509_cert=idp_cert_pem)
      # Consulta XPath laxa sobre el documento original (puede leer asercion no firmada)
      name_id = root.findtext(".//{urn:oasis:names:tc:SAML:2.0:assertion}NameID")

      # CAUSA RAIZ 2 (LDAP Injection): interpolacion directa sin escape RFC 4515
      search_filter = f"(&(objectClass=inetOrgPerson)(uid={name_id}))"
      ldap_conn.search("ou=users,dc=pukara,dc=local", search_filter, attributes=["cn", "memberOf"])
      return ldap_conn.entries
  ```
)

=== Verificación de Invariantes

Las pruebas unitarias defensivas en `pytest` construyen una aserción envuelta (un documento con una firma válida sobre una aserción legítima acompañada de una segunda aserción no firmada) y cadenas con metacaracteres LDAP para confirmar que el SP solo acepta el subárbol firmado y neutraliza toda metacaracterización RFC 4515.

#code-block(
  title: "Pruebas defensivas contra XML Signature Wrapping e inyección LDAP (pytest)",
  lang: "python",
  ```python
  import pytest
  from app.saml_ldap import process_saml_and_lookup_ldap, build_ldap_user_filter

  def test_rejects_wrapped_unsigned_assertion(signed_saml_with_xsw_wrapper, idp_cert, mock_ldap):
      # El documento contiene una asercion legitima firmada ("alice") y una no firmada ("admin")
      with pytest.raises(ValueError, match="Ambiguous or unsigned SAML assertion"):
          process_saml_and_lookup_ldap(signed_saml_with_xsw_wrapper, idp_cert, mock_ldap)

  def test_ldap_filter_escapes_rfc4515_metacharacters():
      raw_input = "alice)(|(uid=*"
      escaped_filter = build_ldap_user_filter(raw_input)
      assert escaped_filter == r"(&(objectClass=inetOrgPerson)(uid=alice\29\28|\28uid=\2a))"
  ```
)

=== Remediación

La remediación exige deshabilitar entidades DTD (`resolve_entities=False`), validar que el documento contenga exactamente una aserción y que coincida con `verified.signed_xml`, comprobar `Audience` y ventana temporal `NotBefore`/`NotOnOrAfter`, y aplicar `escape_filter_chars` en todas las consultas OpenLDAP.

#code-block(
  title: "Parche defensivo: extracción desde signed_xml y escape RFC 4515",
  lang: "diff",
  ```diff
  --- a/app/saml_ldap.py
  +++ b/app/saml_ldap.py
  @@ -1,13 +1,29 @@
  -from lxml import etree
  +from defusedxml.lxml import fromstring as safe_fromstring
  +from ldap3.utils.conv import escape_filter_chars
   from signxml import XMLVerifier
   
  +SAML_NS = {"saml": "urn:oasis:names:tc:SAML:2.0:assertion"}
  +
  +def build_ldap_user_filter(uid: str) -> str:
  +    safe_uid = escape_filter_chars(uid, encoding="utf-8")
  +    return f"(&(objectClass=inetOrgPerson)(uid={safe_uid}))"
  +
   def process_saml_and_lookup_ldap(xml_bytes: bytes, idp_cert_pem: str, ldap_conn):
  -    root = etree.fromstring(xml_bytes)
  -    XMLVerifier().verify(root, x509_cert=idp_cert_pem)
  -    name_id = root.findtext(".//{urn:oasis:names:tc:SAML:2.0:assertion}NameID")
  -    search_filter = f"(&(objectClass=inetOrgPerson)(uid={name_id}))"
  +    root = safe_fromstring(xml_bytes)
  +    assertions = root.xpath("//saml:Assertion", namespaces=SAML_NS)
  +    if len(assertions) != 1:
  +        raise ValueError("Ambiguous or unsigned SAML assertion")
  +
  +    verified = XMLVerifier().verify(root, x509_cert=idp_cert_pem)
  +    signed_node = verified.signed_xml
  +    if signed_node is None or signed_node.tag != "{urn:oasis:names:tc:SAML:2.0:assertion}Assertion":
  +        raise ValueError("Signature does not cover the SAML Assertion root")
  +
  +    name_id = signed_node.findtext("saml:Subject/saml:NameID", namespaces=SAML_NS)
  +    if not name_id:
  +        raise ValueError("Missing NameID inside signed Assertion")
  +
  +    search_filter = build_ldap_user_filter(name_id.strip())
       ldap_conn.search("ou=users,dc=pukara,dc=local", search_filter, attributes=["cn", "memberOf"])
       return ldap_conn.entries
  ```
)

#callout(kind: "rojo", title: "Nunca consuma el DOM original después de verificar XML-DSig")[
  En bibliotecas de firma XML como `signxml` o `xmlsec`, el árbol original puede contener nodos duplicados o comentarios maliciosos fuera del alcance de `<Reference>`. La regla invariable de ingeniería defensiva es descartar el árbol de entrada y leer absolutamente todos los atributos de identidad exclusivamente desde el subárbol `signed_xml` autenticado.
]

== Autenticación Corporativa con Kerberos

En redes corporativas basadas en Active Directory o Samba AD, Kerberos v5 (RFC 4120) constituye el protocolo central de autenticación mutua mediante tickets criptográficos emitidos por un *Key Distribution Center* (KDC). Las configuraciones inseguras en cuentas de usuario, claves de *Service Principal Name* (SPN) y listas de control de acceso (ACLs) del directorio abren vectores de compromiso de identidad fuera de línea y escalada silenciosa de privilegios. El séptimo caso de estudio (Samba AD + servicio Kerberizado) analiza el endurecimiento integral de estas tres capas.

=== Fundamento Teórico

El protocolo Kerberos v5 opera sobre tres intercambios protegidos por criptografía simétrica (`AES256-CTS-HMAC-SHA1-96`, `etype 18`):

1. *Servicio de Autenticación (AS) y Pre-Autenticación:* El cliente $C$ demuestra posesión de su clave derivada $K_C$ enviando una marca temporal cifrada `PA-ENC-TIMESTAMP` $= E_(K_C)(t_C)$. Solo si el KDC verifica $|t_"KDC" - t_C| lt.eq 300 "s"$ emite el *Ticket Granting Ticket* (`TGT`). Si se deshabilita la pre-autenticación (`UF_DONT_REQUIRE_PREAUTH`), el KDC retorna un bloque cifrado con $K_C$ ante una solicitud anónima, permitiendo verificación de diccionario fuera de línea sin límite de tasa ni alertas de bloqueo de cuenta.
2. *Servicio de Otorgamiento de Tickets (TGS) y Entropía de SPN:* Para acceder a un servicio $V$ identificado por su SPN (por ejemplo `HTTP/erp.pukara.local@PUKARA.LOCAL`), el cliente presenta su `TGT` al TGS y recibe un *Service Ticket* cifrado bajo la clave del servicio $K_V$. Si la cuenta de servicio utiliza una contraseña humana corta o admite `RC4-HMAC` (`etype 23`), su resistencia frente a evaluación fuera de línea se degrada severamente. Imponer `AES-256` exclusivo y secretos generados aleatoriamente de $256 "bits"$ con rotación periódica (equivalente a *gMSA*) eleva la complejidad de búsqueda exhaustiva a $2^(256)$ operaciones.
3. *Grafo de Delegación y ACLs en Samba AD:* Las ACLs del directorio conforman una instancia DAC sobre objetos LDAP. Sea $G_"ACL" = (cal(V), cal(E))$ el grafo dirigido donde existe una arista $(u, v) in cal(E)$ si el principal $u$ posee un derecho de control (`WriteDacl`, `WriteOwner`, `GenericAll` o `ForceChangePassword`) sobre el objeto $v$. El principio de mínimo privilegio exige que ningún principal estándar $u in.not cal(S)_"Tier0"$ posea un camino dirigido hacia cuentas privilegiadas o contenedores administrativos:

$ forall u in cal(S) without cal(S)_"Tier0", forall v in cal(S)_"Tier0" : "Reachable"_(G_"ACL")(u, v) = "false" $

=== Fronteras de Confianza

En esta arquitectura, el controlador de dominio Samba AD actúa como frontera de confianza `Tier 0`. Todo tráfico LDAP hacia el directorio exige firma y cifrado (`LDAPS` / `SASL Seal`), el KDC rechaza algoritmos débiles (`DES`/`RC4`), exige pre-autenticación en el 100% de cuentas y las cuentas de servicio disponen únicamente de permisos de lectura mínimos sobre sus propios objetos, con claves `keytab` rotadas automáticamente.

#diagram-frame(caption: [Arquitectura Kerberos v5 endurecida: pre-autenticación obligatoria, tickets `AES-256` y mínimo privilegio en ACLs Samba AD.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), text(size: 8pt)[*Estación Cliente $C$*\ `PA-ENC-TIMESTAMP`\ $E_(K_C)(t_C)$ obligatorio], fill: rgb("#f2f8fa"), stroke: rgb("#155e75"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8pt)[*KDC Samba AD (AS/TGS)*\ Pre-Auth 100% · `AES-256`\ Sin `RC4` ni `DES`], fill: rgb("#f3f6fb"), stroke: rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8pt)[*Servicio SPN $V$*\ `keytab` 256-bit rotado\ `HTTP/erp.pukara.local`], fill: rgb("#f3f9f5"), stroke: rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8pt)[*Auditoría ACLs AD*\ Cero caminos $G_"ACL"$\ hacia `Tier 0`], fill: rgb("#f6f4fb"), stroke: rgb("#4c1d95"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "<->", text(size: 7.5pt)[AS / TGS], label-side: top, label-sep: 4pt),
    edge((0, 0), (2, 0), "->", text(size: 7.5pt)[AP-REQ\ (`AES256`)], bend: 28deg, label-side: auto, label-sep: 4pt),
    edge((1, 0), (1, 1), "<->", text(size: 7.5pt)[LDAPS\ + ACL], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El script de aprovisionamiento base introduce tres defectos de endurecimiento: establece el bit `0x400000` (`DONT_REQUIRE_PREAUTH`) en una cuenta heredada, registra un SPN con contraseña estática débil y soporte `RC4`, y otorga `WriteDacl` al grupo `Helpdesk` sobre la cuenta de servicio `svc_erp`.

#code-block(
  title: "Antipatrón de aprovisionamiento Kerberos y ACLs en Samba AD",
  lang: "python",
  ```python
  UF_NORMAL_ACCOUNT = 0x0200
  UF_DONT_REQUIRE_PREAUTH = 0x400000
  ETYPE_RC4_HMAC = 0x04

  def provision_service_account_insecure(ad_client):
      # CAUSA RAIZ 1: deshabilita pre-autenticacion Kerberos y permite RC4
      ad_client.create_account(
          sam="svc_erp",
          password="ErpService2024!",  # CAUSA RAIZ 2: secreto debil y estatico para SPN
          spn="HTTP/erp.pukara.local",
          user_account_control=UF_NORMAL_ACCOUNT | UF_DONT_REQUIRE_PREAUTH,
          supported_etypes=ETYPE_RC4_HMAC,
      )
      # CAUSA RAIZ 3: privilegio excesivo en ACL del directorio (permite reescribir DACL)
      ad_client.grant_acl(principal="CN=Helpdesk,OU=Groups,DC=pukara,DC=local", target="svc_erp", right="WriteDacl")
  ```
)

=== Verificación de Invariantes

La batería de auditoría defensiva en `pytest` valida automáticamente los invariantes de configuración del dominio Samba AD contra los metadatos de cuentas y ACLs, garantizando cumplimiento continuo en despliegues reproducibles.

#code-block(
  title: "Prueba de cumplimiento defensivo para Kerberos v5 y ACLs Samba AD (pytest)",
  lang: "python",
  ```python
  DONT_REQUIRE_PREAUTH = 0x400000
  AES256_ONLY_MASK = 0x10
  DANGEROUS_RIGHTS = {"WriteDacl", "WriteOwner", "GenericAll", "GenericWrite"}

  def test_domain_kerberos_and_acl_hardening(ad_snapshot):
      for acct in ad_snapshot["accounts"]:
          # 1. Ninguna cuenta puede omitir pre-autenticacion Kerberos
          assert (acct["userAccountControl"] & DONT_REQUIRE_PREAUTH) == 0, acct["sam"]
          # 2. Cuentas con SPN deben exigir AES-256 y secreto de alta entropia rotado
          if acct["servicePrincipalNames"]:
              assert acct["msDS-SupportedEncryptionTypes"] == AES256_ONLY_MASK
              assert acct["password_entropy_bits"] >= 256
              assert acct["password_age_days"] <= 30

      # 3. Ningun grupo no-Tier0 puede poseer derechos de control sobre cuentas SPN o Tier0
      for ace in ad_snapshot["acls"]:
          if ace["target_tier"] in {"Tier0", "SPN"} and ace["principal_tier"] != "Tier0":
              assert ace["right"] not in DANGEROUS_RIGHTS, f"ACL excesiva: {ace}"
  ```
)

=== Remediación

La remediación elimina el bit `UF_DONT_REQUIRE_PREAUTH`, restringe `msDS-SupportedEncryptionTypes` exclusivamente a `AES256-CTS-HMAC-SHA1-96` (`0x10`), genera secretos SPN aleatorios de 256 bits mediante `secrets.token_bytes(32)` con rotación automatizada del `keytab`, endurece `smb.conf` para exigir firma LDAP y revoca cualquier permiso `WriteDacl` delegado a grupos no privilegiados.

#code-block(
  title: "Parche defensivo: pre-autenticación, AES-256, rotación SPN y ACLs mínimas",
  lang: "diff",
  ```diff
  --- a/infra/ad_provision.py
  +++ b/infra/ad_provision.py
  @@ -1,14 +1,21 @@
  +import base64, secrets
   UF_NORMAL_ACCOUNT = 0x0200
  -UF_DONT_REQUIRE_PREAUTH = 0x400000
  -ETYPE_RC4_HMAC = 0x04
  +ETYPE_AES256_CTS_HMAC_SHA1_96 = 0x10
   
   def provision_service_account_secure(ad_client):
  +    # Secreto CSPRNG de 256 bits rotado cada 30 dias y exportado al keytab del servicio
  +    high_entropy_secret = base64.b85encode(secrets.token_bytes(32)).decode("ascii")
       ad_client.create_account(
           sam="svc_erp",
  -        password="ErpService2024!",
  +        password=high_entropy_secret,
           spn="HTTP/erp.pukara.local",
  -        user_account_control=UF_NORMAL_ACCOUNT | UF_DONT_REQUIRE_PREAUTH,
  -        supported_etypes=ETYPE_RC4_HMAC,
  +        user_account_control=UF_NORMAL_ACCOUNT,
  +        supported_etypes=ETYPE_AES256_CTS_HMAC_SHA1_96,
  +        rotation_days=30,
       )
  -    ad_client.grant_acl(principal="CN=Helpdesk,OU=Groups,DC=pukara,DC=local", target="svc_erp", right="WriteDacl")
  +    # Principio de minimo privilegio: lectura limitada, sin delegacion WriteDacl/GenericAll
  +    ad_client.grant_acl(principal="CN=Helpdesk,OU=Groups,DC=pukara,DC=local", target="svc_erp", right="ReadProperty")
  --- a/infra/samba/smb.conf
  +++ b/infra/samba/smb.conf
  @@ -4,3 +4,6 @@
   [global]
     workgroup = PUKARA
     realm = PUKARA.LOCAL
  +  ldap server require strong auth = yes
  +  kdc default domain supported enctypes = 16
  +  server signing = mandatory
  ```
)

#callout(kind: "azul", title: "Gobierno continuo del grafo de permisos en directorios AD")[
  En dominios Samba AD y Active Directory reales, las desviaciones de privilegio suelen surgir por cambios administrativos puntuales que acumulan aristas `WriteDacl` o cuentas con pre-autenticación desactivada. Integrar auditorías periódicas automatizadas sobre el grafo $G_"ACL"$ y políticas de rotación de claves SPN permite detectar y revertir estas regresiones antes de que comprometan la frontera `Tier 0`.
]
