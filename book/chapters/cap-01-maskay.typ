#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "I",
  quechua: "Mask'ay",
  quechua-meaning: "Indagación y reconocimiento del perímetro",
  title: "Superficie de Exposición",
  summary: "Formalización matemática y arquitectónica de la superficie de exposición en sistemas distribuidos modernos. Se establecen modelos cuantitativos de visibilidad en red, enrutamiento HTTP, empaquetado cliente, contratos de API, resolución DNS e historiales de control de versiones, junto con invariantes verificables y remediaciones estructurales.",
  accent: rgb("#155e75"),
)

== Teoría de la Superficie de Exposición

En ingeniería de software seguro, la visibilidad externa de una plataforma no es un atributo accidental, sino una propiedad emergente de las decisiones de diseño en cada capa de abstracción: enlace de sockets, resolución de nombres, enrutamiento inverso, compilación de activos estáticos, serialización de contratos y gestión de código fuente. El vocablo quechua _Mask'ay_ (buscar, indagar con método) sintetiza el principio rector de este capítulo: antes de proteger un perímetro o endurecer un componente, el equipo de arquitectura debe formalizar qué artefactos son observables desde fronteras de confianza inferiores y demostrar, mediante invariantes reproducibles, que dicha superficie coincide exactamente con la especificación funcional aprobada.

=== Modelo Conjuntista de la Superficie de Exposición

Sea una organización que opera un sistema distribuido accesible desde una red no confiable. Definimos la *superficie de exposición externa* $S$ como un subconjunto del producto cartesiano de cuatro espacios discretos de direccionamiento e interacción:

$ S subset.eq cal(P)_"net" times cal(H)_"vhost" times cal(R)_"uri" times cal(I)_"params" $

donde cada conjunto representa una dimensión estructural del sistema:

- $cal(P)_"net" = {(a, p, pi) : a in cal(A)_"IP", p in {1, dots, 65535}, pi in {"TCP", "UDP"}}$ denota las tuplas de dirección de red, puerto de transporte y protocolo en estado de escucha activa.
- $cal(H)_"vhost"$ es el conjunto finito de nombres de dominio totalmente cualificados (FQDN) y encabezados `Host` reconocidos por la capa de resolución DNS y los servidores de borde.
- $cal(R)_"uri"$ representa el conjunto de rutas de recursos (endpoints de API, archivos estáticos, vistas y artefactos residuales) resolubles bajo un host determinado.
- $cal(I)_"params"$ agrupa el espacio de parámetros de entrada, cabeceras HTTP interpretadas, esquemas de cuerpo y metadatos devueltos en las respuestas.

Desde una perspectiva defensiva, todo sistema posee dos superficies diferenciadas: la *superficie especificada* $S_"spec"$, derivada del diseño arquitectónico autorizado, y la *superficie observable real* $S_"obs"$, medida empíricamente sobre el entorno desplegado. La *deriva de exposición* (o superficie sombra) queda definida por la diferencia de conjuntos:

$ Delta S = S_"obs" without S_"spec" $

El objetivo primario de la arquitectura defensiva en la fase de inventario es garantizar la condición de mínima exposición $Delta S = emptyset$ y minimizar la cardinalidad $|S_"spec"|$ al conjunto estrictamente indispensable para la operación del negocio. Cuando un sistema expone servicios de gestión en `0.0.0.0`, copias de respaldo `.env.bak`, mapas de código `.js.map` o atributos internos en respuestas JSON, la cardinalidad $|Delta S|$ crece de forma silenciosa, ampliando el espacio de estados alcanzables por un actor externo.

=== Distribución de Cola Larga y Ley de Zipf en Artefactos Expuestos

El análisis empírico de aplicaciones web empresariales demuestra que las frecuencias de uso y descubrimiento de rutas en $cal(R)_"uri"$ y subdominios en $cal(H)_"vhost"$ no siguen una distribución uniforme, sino una ley de potencias gobernada por la *Ley de Zipf*. Si ordenamos los recursos observables por su rango de prevalencia $r in {1, 2, dots, N}$, la frecuencia relativa $f(r)$ satisface:

$ f(r) prop r^(-s), quad "con" quad f(r) = (r^(-s)) / (sum_(k=1)^(N) k^(-s)) $

donde el exponente característico $s > 0$ (típicamente $s approx 1.0$ en vocabularios de rutas HTTP y nomenclatura de subdominios) determina la concentración de la masa de probabilidad. En el límite asintótico, la función zeta de Riemann $zeta(s) = sum_(r=1)^(infinity) r^(-s)$ converge solo para $s > 1$, lo que explica por qué las colas de rutas poco frecuentes en sistemas heredados retienen una probabilidad acumulada significativa.

Para el arquitecto de software, esta propiedad tiene una implicación directa: proteger únicamente el núcleo de rutas de rango bajo (por ejemplo, `/login`, `/api/v1/users` o `www`) resulta insuficiente si la cola larga ($r >> 1$) contiene artefactos residuales de compilación, entornos de preproducción olvidados o respaldos de configuración. La defensa estructural no puede depender de la oscuridad estadística de un nombre de archivo, sino de *políticas de denegación por defecto* que eliminen por construcción toda respuesta fuera de $S_"spec"$.

=== Concurrencia, Latencia y Equilibrio de Observabilidad

La interacción entre un cliente externo y la superficie de exposición está acotada por las leyes de teoría de colas. Mediante la Ley de Little aplicada a un canal de solicitudes con grado de concurrencia $W$ (peticiones en vuelo) y tiempo medio de ida y vuelta $overline("RTT")$, la tasa efectiva de procesamiento $lambda$ satisface:

$ lambda = W / overline("RTT") $

El tiempo $overline("RTT")$ descompone los costos acumulativos de negociación de transporte, resolución criptográfica y procesamiento en aplicación:

$ overline("RTT") = tau_"prop" + tau_"TLS" + tau_"app" + tau_"queue" $

En un diseño arquitectónico sin controles de admisión, la uniformidad de $tau_"app"$ entre rutas válidas e inválidas y las respuestas detalladas ante errores de enrutamiento reducen la incertidumbre de un observador externo. Al contrario, la introducción de cuotas de concurrencia por origen, tiempos de respuesta acotados y códigos de rechazo homogéneos (como el cierre silencioso de conexión en capa proxy para cabeceras `Host` no autorizadas) actúa como una barrera formal sobre la tasa de extracción de información por unidad de tiempo.

=== Proyección por Capas de Protocolo y Mapeo VLQ de Source Maps

Cada capa del modelo de red introduce un canal específico de fuga de metadatos estructurales:

1. *Capa de Transporte (TCP)*: la máquina de estados del enlace de tres vías (`SYN`, `SYN-ACK`, `ACK`) diferencia puertos abiertos, cerrados y filtrados. Una vez establecida la sesión, los banners iniciales revelan implementaciones, ramas de compilación y sistemas operativos.
2. *Capa de Resolución (DNS)*: las zonas autoritativas organizan la topología corporativa en un grafo dirigido de registros (`A`, `AAAA`, `CNAME`, `TXT`, `SRV`). Una transferencia de zona sin autenticación (`AXFR`) expone el grafo completo, mientras que un `CNAME` apuntando a un servicio externo liberado crea un estado de delegación huérfana.
3. *Capa de Aplicación (HTTP y APIs)*: el multiplexado por cabecera `Host`, los encabezados de diagnóstico (`Server`, `X-Powered-By`) y las especificaciones OpenAPI sin control de acceso revelan el mapa exacto de controladores y esquemas internos.
4. *Capa de Presentación (Frontend y Source Maps)*: durante el empaquetado de JavaScript moderno, los archivos `.js.map` almacenan cadenas codificadas en Base64 con enteros de longitud variable (*Variable-Length Quantity*, VLQ). Formalmente, un Source Map define una función parcial de reconstrucción:

$ phi_"VLQ" : (ell_"min", c_"min") -> (f_"src", ell_"orig", c_"orig", n_"sym") $

que proyecta cada coordenada de línea y columna minificada $(ell_"min", c_"min")$ hacia el archivo fuente original $f_"src"$, su posición exacta $(ell_"orig", c_"orig")$ y el identificador simbólico original $n_"sym"$. Si además se incluye el campo `sourcesContent`, la transformación se vuelve completamente invertible, exponiendo la lógica fuente completa al navegador.

#diagram-frame(caption: [Modelo en capas de la superficie de exposición $S$ y puntos de control defensivo entre la frontera externa y los recursos internos.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Frontera Externa* \ Espacio observable $S_"obs"$], stroke: 0.9pt + rgb("#b91c1c"), fill: rgb("#fef2f2"), corner-radius: 4pt, inset: 7pt),
    node((1, 0), [*Plano de Borde* \ DNS, TLS y Proxy Inverso], stroke: 0.9pt + rgb("#1d4ed8"), fill: rgb("#eff6ff"), corner-radius: 4pt, inset: 7pt),
    node((2, 0), [*Plano Interno* \ Sockets, APIs y Datos], stroke: 0.9pt + rgb("#15803d"), fill: rgb("#f0fdf4"), corner-radius: 4pt, inset: 7pt),
    node((0, 1), [*Resolución y Red* \ $cal(P)_"net" times cal(H)_"vhost"$], stroke: 0.7pt + rgb("#64748b"), fill: rgb("#f8fafc"), corner-radius: 4pt, inset: 6pt),
    node((1, 1), [*Controles de Admisión* \ ACL, `Host`, TSIG, Banners], stroke: 0.7pt + rgb("#0369a1"), fill: rgb("#f0f9ff"), corner-radius: 4pt, inset: 6pt),
    node((2, 1), [*Invariantes de Datos* \ Loopback, DTO, BFF], stroke: 0.7pt + rgb("#047857"), fill: rgb("#ecfdf5"), corner-radius: 4pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[Tráfico\ externo], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[Solo\ $S_"spec"$], label-side: top, label-sep: 4pt),
    edge((0, 1), (0, 0), "--"),
    edge((1, 1), (1, 0), "->"),
    edge((2, 1), (2, 0), "->"),
  )
]

#table(
  columns: (auto, 1fr, 1.3fr, 1.4fr),
  inset: 6pt,
  align: left,
  [*Capa*], [*Conjunto Formal*], [*Vector Principal de Deriva ($Delta S$)*], [*Invariante Defensiva Clave*],
  [Transporte TCP], [$cal(P)_"net"$], [Enlace en `0.0.0.0` de bases de datos y banners con versión exacta.], [Enlace estricto en `127.0.0.1` y supresión de tokens de versión.],
  [Virtual Hosts], [$cal(H)_"vhost" times cal(R)_"uri"$], [Rutas administrativas sin aislar y copias `.env.bak` o `.git` accesibles.], [Rechazo por defecto (`444`) y despliegue de artefactos inmutables.],
  [Frontend SPA], [$cal(R)_"uri" times "VLQ"$], [Publicación de `.js.map` y secretos incrustados con prefijo `VITE_`.], [Exclusión de mapas en CDN y patrón Backend-for-Frontend.],
  [Contratos API], [$cal(I)_"params"$], [Serialización directa de modelos ORM (OWASP API3) y OpenAPI abierto.], [Esquemas DTO explícitos con proyección mínima en base de datos.],
  [DNS y Git], [$cal(H)_"vhost" times "DAG"$], [Transferencias `AXFR` abiertas, `CNAME` huérfanos y secretos en commits.], [Restricción TSIG, auditoría de zonas y rotación con ganchos pre-commit.],
)

#callout(kind: "azul", title: "Principio de Observabilidad Mínima Determinista")[
  Un sistema bien diseñado nunca confía en que un artefacto no será encontrado. Toda frontera entre capas debe declarar de manera explícita su inventario autorizado $S_"spec"$ y verificar automáticamente en la canalización de integración continua (CI) que ningún cambio de infraestructura, configuración o empaquetado introduce elementos en $Delta S = S_"obs" without S_"spec"$.
]

== Aislamiento de Servicios de Transporte

El primer plano de contacto entre una arquitectura distribuida y el exterior corresponde a la capa de transporte. En implementaciones contemporáneas basadas en contenedores o servidores dedicados, un error recurrente consiste en exponer sockets auxiliares (bases de datos PostgreSQL, servicios internos en Python, colas de mensajería) sobre todas las interfaces de red, al tiempo que el proxy inverso divulga metadatos exactos de software en sus encabezados de respuesta. Este patrón se analiza en el primer caso de estudio sobre aislamiento de transporte.

=== Fundamento Teórico

Cada proceso que invoca la llamada al sistema `bind()` selecciona una dirección de interfaz $a in cal(A)_"IP"$ y un puerto $p$. Cuando un servicio interno utiliza la dirección comodín `0.0.0.0` (equivalente a `INADDR_ANY`), queda enlazado a la totalidad de interfaces del nodo, incluyendo la interfaz orientada a redes públicas o no confiables:

$ cal(P)_"obs" = {(a, p, "TCP") : a in cal(A)_"ext", "state"(a, p) = "LISTEN"} $

El principio de aislamiento de sockets exige que todo servicio que no sea el punto de terminación de borde (proxy inverso o balanceador) quede estrictamente confinado al espacio de direcciones locales `127.0.0.1` o a una red interna no enrutable desde el exterior, reduciendo la cardinalidad expuesta a $|cal(P)_"obs"| = |cal(P)_"borde"|$.

Adicionalmente, el problema de divulgación de banners puede modelarse mediante teoría de la información. Sea $V$ la variable aleatoria discreta que representa la versión exacta del servidor y sus dependencias, y sea $B$ el conjunto de banners y cabeceras HTTP (`Server`, `X-Powered-By`) emitidos por el servicio. La reducción de incertidumbre lograda por un observador externo corresponde a la información mutua:

$ I(V; B) = H(V) - H(V | B) $

Cuando un servidor Nginx incluye `Server: nginx/1.24.0 (Ubuntu)` en cada respuesta, la entropía condicional $H(V | B)$ colapsa hacia cero, haciendo determinista la correlación entre la instancia desplegada y los avisos de vulnerabilidades conocidos (CVE). Minimizar los banners persigue aproximar $I(V; B) -> 0$ sin degradar la interoperabilidad del protocolo HTTP.

=== Fronteras de Confianza

En una topología de tres niveles con proxy inverso Nginx, servicio de aplicación en Python y motor relacional PostgreSQL, debe trazarse una frontera estricta entre la interfaz pública y el dominio de bucle local (`loopback`) o red privada aislada. Únicamente Nginx debe escuchar en los puertos públicos `80` y `443`, actuando como terminador TLS y normalizador de cabeceras; el servicio Python y PostgreSQL solo deben aceptar conexiones provenientes de `127.0.0.1` (o un socket de dominio Unix con permisos restringidos `0660`).

#diagram-frame(caption: [Frontera de red defensiva: aislamiento de sockets internos tras el proxy inverso Nginx y restricción a interfaz de bucle local.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Cliente Externo* \ Red no confiable], stroke: 0.9pt + rgb("#b91c1c"), fill: rgb("#fef2f2"), corner-radius: 4pt, inset: 7pt),
    node((1, 0), [*Proxy Inverso Nginx* \ `0.0.0.0:443` \ `server_tokens off`], stroke: 0.9pt + rgb("#1d4ed8"), fill: rgb("#eff6ff"), corner-radius: 4pt, inset: 7pt),
    node((2, 0), [*Servicio Python* \ `127.0.0.1:8000` \ Socket aislado], stroke: 0.9pt + rgb("#15803d"), fill: rgb("#f0fdf4"), corner-radius: 4pt, inset: 7pt),
    node((2, 1), [*PostgreSQL* \ `127.0.0.1:5432` \ `listen_addresses`], stroke: 0.9pt + rgb("#047857"), fill: rgb("#ecfdf5"), corner-radius: 4pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[TLS 1.3], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[Loopback], label-side: top, label-sep: 4pt),
    edge((2, 0), (2, 1), "<->", label: text(size: 7pt)[SQL local], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

La causa raíz más frecuente en la exposición de servicios internos radica en el uso de valores predeterminados permisivos durante el desarrollo local que se promueven sin auditoría a producción. En el antipatrón analizado, el archivo `nginx.conf` mantiene activa la directiva `server_tokens on` y reenvía cabeceras de diagnóstico del servidor de aplicación (`X-Powered-By`), mientras que el servicio auxiliar en Python y el motor PostgreSQL enlazan sus sockets a todas las interfaces disponibles (`0.0.0.0` y `*`).

#code-block(
  title: "Antipatrón de configuración: enlaces comodín y banners verbosos",
  lang: "nginx",
  ```nginx
  # nginx.conf (configuración vulnerable)
  http {
      server_tokens on;

      server {
          listen 80;
          server_name api.pukara.local;

          location / {
              proxy_pass http://127.0.0.1:8000;
              # No elimina X-Powered-By ni Server del backend
          }
      }
  }
  ```
)

#code-block(
  title: "Antipatrón en servicio Python y PostgreSQL: exposición sobre INADDR_ANY",
  lang: "python",
  ```python
  # internal_metrics_socket.py (antipatrón vulnerable)
  import socket

  def start_telemetry_daemon() -> socket.socket:
      srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
      # Error estructural: enlaza a 0.0.0.0 y emite banner con versión exacta
      srv.bind(("0.0.0.0", 9100))
      srv.listen(16)
      return srv

  BANNER = b"Pukara-Telemetry/2.4.1 Python/3.12.2 PostgreSQL/16.1\r\n"
  ```
)

Para prevenir regresiones de exposición antes del despliegue, la ingeniería defensiva traduce estas propiedades en pruebas unitarias de configuración que se ejecutan en cada confirmación de código. La siguiente batería en `pytest` verifica de forma determinista tres invariantes: supresión de tokens de versión en Nginx, restricción exclusiva a `127.0.0.1` en la configuración del socket Python y de PostgreSQL, y ausencia de versiones de plataforma en las cabeceras de respuesta simuladas.

#code-block(
  title: "Pruebas unitarias defensivas de aislamiento de sockets y banners (pytest)",
  lang: "python",
  ```python
  # tests/test_network_invariants.py
  import re
  from pathlib import Path

  def test_nginx_disables_version_tokens_and_hides_backend_headers():
      cfg = Path("infra/nginx/nginx.conf").read_text(encoding="utf-8")
      assert "server_tokens off;" in cfg
      assert "server_tokens on;" not in cfg
      assert "proxy_hide_header X-Powered-By;" in cfg

  def test_postgresql_binds_only_to_loopback():
      pg_cfg = Path("infra/postgres/postgresql.conf").read_text(encoding="utf-8")
      matches = re.findall(r"^\s*listen_addresses\s*=\s*'([^']+)'", pg_cfg, re.M)
      assert matches == ["127.0.0.1"], f"Interfaz no autorizada: {matches}"

  def test_python_internal_service_never_binds_wildcard():
      src = Path("services/internal_metrics_socket.py").read_text(encoding="utf-8")
      assert '("0.0.0.0"' not in src
      assert '("127.0.0.1"' in src
      assert "Python/" not in src and "PostgreSQL/" not in src
  ```
)

=== Remediación

La corrección estructural combina la minimización de cabeceras en la capa de borde con el confinamiento de todos los sockets internos a la interfaz `127.0.0.1` y la eliminación de banners informativos. En PostgreSQL, además de fijar `listen_addresses = '127.0.0.1'`, conviene reforzar `pg_hba.conf` para exigir autenticación `scram-sha-256` exclusivamente desde direcciones locales.

#code-block(
  title: "Parche arquitectónico: confinamiento loopback y supresión de banners",
  lang: "diff",
  ```diff
  --- a/infra/nginx/nginx.conf
  +++ b/infra/nginx/nginx.conf
  @@ -1,10 +1,13 @@
   http {
  -    server_tokens on;
  +    server_tokens off;
  +    proxy_hide_header X-Powered-By;
  +    proxy_hide_header Server;

       server {
           listen 80;
           server_name api.pukara.local;
  --- a/services/internal_metrics_socket.py
  +++ b/services/internal_metrics_socket.py
  @@ -4,7 +4,7 @@
   def start_telemetry_daemon() -> socket.socket:
       srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
       srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  -    srv.bind(("0.0.0.0", 9100))
  +    srv.bind(("127.0.0.1", 9100))
       srv.listen(16)
       return srv

  -BANNER = b"Pukara-Telemetry/2.4.1 Python/3.12.2 PostgreSQL/16.1\r\n"
  +BANNER = b"OK\r\n"
  --- a/infra/postgres/postgresql.conf
  +++ b/infra/postgres/postgresql.conf
  @@ -1,2 +1,2 @@
  -listen_addresses = '*'
  +listen_addresses = '127.0.0.1'
   port = 5432
  ```
)

#callout(kind: "verde", title: "Principio de Mínimo Enlace de Interfaz")[
  Todo socket de servicio interno debe declararse explícitamente en `127.0.0.1` (o mediante un socket de dominio Unix dentro de un directorio con permisos restringidos). Tratar el cortafuegos perimetral como único control mientras los procesos escuchan en `0.0.0.0` viola la defensa en profundidad: cualquier error en una regla de red o migración de contenedor expone de inmediato el servicio interno.
]

== Confinamiento de Anfitriones Virtuales

Una vez acotada la capa de transporte, la segunda fuente crítica de deriva en la superficie de exposición surge en el multiplexado HTTP basado en nombres y en la higiene del sistema de archivos servido al público. En el segundo caso de estudio, un mismo servidor Nginx despacha múltiples aplicaciones mediante bloques `server`, mientras la raíz web conserva residuos de despliegue (`.env.bak`, directorio `.git`) y una aplicación Flask expone rutas administrativas en el mismo plano de red que los usuarios finales.

=== Fundamento Teórico

En HTTP/1.1 y versiones posteriores, el servidor web implementa una función determinista de despacho $delta$ que mapea cada par formado por la cabecera `Host` $h in cal(H)_"vhost"$ y la ruta solicitada $r in cal(R)_"uri"$ hacia un manejador interno $m in cal(M)$ o hacia una acción de rechazo $bot$:

$ delta : cal(H)_"vhost" times cal(R)_"uri" -> cal(M) union {bot} $

El error de diseño clásico ocurre cuando el servidor carece de un bloque `default_server` de rechazo explícito. Ante cualquier cabecera `Host` no reconocida $h' in.not cal(H)_"spec"$, el motor Nginx recurre al primer bloque `server` declarado en su configuración, produciendo una fuga silenciosa de aplicaciones internas o entornos de pruebas (`staging.pukara.local`, `admin.pukara.local`).

En paralelo, el espacio de rutas $cal(R)_"uri"$ sufre contaminación cuando el proceso de despliegue copia el repositorio completo o permite que editores y respaldos generen archivos en el directorio raíz público (`DocumentRoot`). Sea $cal(F)_"fs"$ el conjunto de ficheros presentes en la raíz web y $cal(F)_"pub" subset.eq cal(F)_"fs"$ el subconjunto de activos destinados al cliente. Todo elemento en $cal(F)_"fs" without cal(F)_"pub"$ (como `.git/config`, `.git/HEAD`, `.env.bak`, `config.yml.swp`) constituye exposición directa de secretos o código fuente. Bajo la distribución de Zipf introducida en la sección inicial, estos nombres de archivo ocupan rangos de alta predictibilidad en cualquier auditoría de configuración.

=== Fronteras de Confianza

Una arquitectura resiliente impone dos separaciones ortogonales:

1. *Separación de Virtual Hosts con rechazo por defecto*: se declara un bloque `default_server` que cierra la conexión de forma inmediata (`return 444;`) para cualquier `Host` ausente de la lista blanca explícita.
2. *Separación de planos de control y de datos*: las rutas administrativas de Flask (por ejemplo, `/admin/diagnostics` o `/admin/users`) no deben convivir en el mismo dominio ni listener que la interfaz pública; deben desplegarse como un servicio independiente accesible únicamente a través de una red de gestión autenticada con mTLS o túnel privado.

#diagram-frame(caption: [Arquitectura defensiva de anfitriones virtuales: despacho estricto por `Host` con bloqueo por defecto `444` y desacople del plano administrativo.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Solicitud HTTP* \ Cabecera `Host` + URI], stroke: 0.9pt + rgb("#b91c1c"), fill: rgb("#fef2f2"), corner-radius: 4pt, inset: 7pt),
    node((1, 0), [*Nginx `default_server`* \ `Host` desconocido $->$ `444`], stroke: 0.9pt + rgb("#1d4ed8"), fill: rgb("#eff6ff"), corner-radius: 4pt, inset: 7pt),
    node((2, 0), [*App Pública Flask* \ Solo rutas $cal(R)_"pub"$], stroke: 0.9pt + rgb("#15803d"), fill: rgb("#f0fdf4"), corner-radius: 4pt, inset: 7pt),
    node((1, 1), [*Filtro de Rutas* \ Bloquea `/.` y `.bak`], stroke: 0.7pt + rgb("#0369a1"), fill: rgb("#f0f9ff"), corner-radius: 4pt, inset: 6pt),
    node((2, 1), [*Plano Admin Aislado* \ Red interna + mTLS], stroke: 0.7pt + rgb("#7c3aed"), fill: rgb("#f5f3ff"), corner-radius: 4pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[Despacho], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[`Host`\ válido], label-side: top, label-sep: 4pt),
    edge((1, 1), (1, 0), "->"),
    edge((2, 0), (2, 1), "--", label: text(size: 7pt)[Sin enlace], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

En el escenario vulnerable, concurren dos fallas estructurales. Primero, el servidor Nginx sirve directamente un directorio estático poblado mediante una copia sin depurar del repositorio, carece de reglas que bloqueen archivos ocultos o respaldos y omite un bloque `default_server` de rechazo. Segundo, la aplicación Flask registra el plano administrativo en el mismo objeto `Flask` que atiende al público general, confiando en que la ruta no figura en la navegación principal.

#code-block(
  title: "Antipatrón: Virtual Host permisivo y ruta administrativa acoplada",
  lang: "nginx",
  ```nginx
  # sites-enabled/pukara.conf (configuración vulnerable)
  server {
      listen 80;
      server_name portal.pukara.local;
      root /var/www/pukara;

      # Error: sin bloqueo de /.git ni archivos *.bak / *.env
      location / {
          try_files $uri $uri/ @flask_app;
      }

      location @flask_app {
          proxy_pass http://127.0.0.1:5000;
      }
  }
  ```
)

#code-block(
  title: "Antipatrón en Flask: blueprint administrativo montado en la instancia pública",
  lang: "python",
  ```python
  # app.py (antipatrón vulnerable)
  from flask import Flask, jsonify

  app = Flask(__name__)

  @app.get("/health")
  def health():
      return jsonify({"status": "ok"})

  # Error estructural: panel administrativo expuesto en el mismo listener público
  @app.get("/admin/diagnostics")
  def admin_diagnostics():
      return jsonify({"env": "production", "db_pool": "active", "debug_flags": True})
  ```
)

=== Verificación de Invariantes

La verificación defensiva automatizada valida tanto las reglas estáticas de Nginx como el inventario de rutas registradas en el árbol de reglas `app.url_map` de Flask. De este modo, si un desarrollador registra por error una ruta bajo el prefijo `/admin` en el perfil de ejecución público, la suite de pruebas falla inmediatamente en CI.

#code-block(
  title: "Pruebas unitarias defensivas de Virtual Hosts, artefactos y plano admin (pytest)",
  lang: "python",
  ```python
  # tests/test_vhost_and_routes.py
  from pathlib import Path
  from app import create_app

  def test_nginx_enforces_default_server_drop_and_blocks_dotfiles():
      cfg = Path("infra/nginx/sites-enabled/pukara.conf").read_text(encoding="utf-8")
      assert "default_server" in cfg
      assert "return 444;" in cfg
      assert r"location ~ /\." in cfg
      assert r"\.(bak|env|old|swp|sql)$" in cfg

  def test_public_webroot_contains_no_residual_artifacts():
      webroot = Path("build/webroot")
      forbidden = {".git", ".env", ".env.bak", ".DS_Store"}
      present = {p.name for p in webroot.rglob("*")} if webroot.exists() else set()
      assert forbidden.isdisjoint(present), f"Artefactos residuales detectados: {forbidden & present}"

  def test_public_flask_app_excludes_admin_routes():
      app = create_app(role="public")
      public_rules = [rule.rule for rule in app.url_map.iter_rules()]
      assert not any(r.startswith("/admin") for r in public_rules)
  ```
)

=== Remediación

La remediación combina endurecimiento en capa proxy, empaquetado limpio de artefactos estáticos (copiando únicamente el directorio de compilación aprobado y nunca el árbol `.git` ni archivos `.env`) y separación estricta de la factoría de aplicación en Flask mediante un parámetro de rol de despliegue (`public` frente a `admin`).

#code-block(
  title: "Parche arquitectónico: rechazo por defecto y desacople de planos",
  lang: "diff",
  ```diff
  --- a/infra/nginx/sites-enabled/pukara.conf
  +++ b/infra/nginx/sites-enabled/pukara.conf
  @@ -1,10 +1,22 @@
  +server {
  +    listen 80 default_server;
  +    server_name _;
  +    return 444;
  +}
  +
   server {
       listen 80;
       server_name portal.pukara.local;
  -    root /var/www/pukara;
  +    root /var/www/pukara/dist;
  +
  +    location ~ /\. {
  +        deny all;
  +        return 404;
  +    }
  +
  +    location ~* \.(bak|env|old|swp|sql)$ {
  +        deny all;
  +        return 404;
  +    }

       location / {
           try_files $uri $uri/ @flask_app;
  --- a/app.py
  +++ b/app.py
  @@ -1,13 +1,18 @@
   from flask import Flask, jsonify

  -app = Flask(__name__)
  +def create_app(role: str = "public") -> Flask:
  +    app = Flask(__name__)

  -@app.get("/health")
  -def health():
  -    return jsonify({"status": "ok"})
  +    @app.get("/health")
  +    def health():
  +        return jsonify({"status": "ok"})

  -@app.get("/admin/diagnostics")
  -def admin_diagnostics():
  -    return jsonify({"env": "production", "db_pool": "active", "debug_flags": True})
  +    if role == "admin":
  +        @app.get("/admin/diagnostics")
  +        def admin_diagnostics():
  +            return jsonify({"status": "isolated-admin-plane"})
  +
  +    return app
  ```
)

#callout(kind: "naranja", title: "Higiene de Despliegue Inmutable")[
  Nunca despliegue servidores web ejecutando `git pull` dentro del directorio raíz servido por Nginx. La canalización de entrega debe construir un artefacto inmutable (por ejemplo, una imagen de contenedor multietapa) que copie exclusivamente los archivos compilados en `dist/` y descarte `.git`, `.env*`, pruebas y copias de respaldo antes de generar la capa final.
]

== Empaquetado Seguro en Aplicaciones Cliente

En aplicaciones de página única (SPA) construidas con React y empaquetadores modernos como Vite, la frontera de confianza entre servidor y cliente suele malinterpretarse. Todo recurso JavaScript, CSS o JSON entregado al navegador abandona definitivamente el perímetro controlado por la organización. En este caso de estudio, examinamos dos vectores frecuentes de sobreexposición en la fase de compilación: la inyección estática de secretos mediante variables de entorno prefijadas con `VITE_` y la publicación inadvertida de archivos Source Map (`.js.map`) en producción.

=== Fundamento Teórico

Durante la fase de construcción (_build time_), Vite ejecuta un reemplazo estático sobre el árbol de sintaxis abstracta (AST) para cada referencia `import.meta.env.VITE_*`. Sea $E_"build"$ el conjunto de variables presentes en el entorno de compilación y $E_"pub" = {k in E_"build" : "prefix"(k) = "VITE_"}$. La función de empaquetado $beta$ proyecta el código fuente $C_"src"$ y $E_"pub"$ en el paquete estático $B_"dist"$:

$ beta(C_"src", E_"pub") -> B_"dist" $

Cualquier secreto $sigma$ etiquetado erróneamente dentro de $E_"pub"$ queda incrustado como literal en texto plano dentro de $B_"dist"$, pasando a pertenecer de forma irrevocable al espacio observable $S_"obs"$.

En segundo lugar, los Source Maps (especificación ECMA-426) adjuntan metadatos que revierten la minificación mediante secuencias codificadas en Base64 VLQ. Cada segmento de la cadena `mappings` almacena desplazamientos diferenciales relativos de hasta cinco campos enteros: columna generada, índice de archivo fuente, línea original, columna original e índice en la tabla `names`. Si el empaquetador emite `.js.map` públicamente junto al comentario `sourceMappingURL`, proporciona la transformación inversa:

$ phi_"VLQ" : (ell_"min", c_"min") -> (f_"src", ell_"orig", c_"orig", n_"sym") $

Cuando el campo `sourcesContent` está habilitado por defecto, el archivo `.js.map` contiene literalmente el texto completo de los módulos TypeScript o JSX originales, incluyendo comentarios internos, lógica de validación del lado cliente, rutas de API no documentadas y estructuras de autorización.

=== Fronteras de Confianza

La arquitectura segura distingue tres zonas disjuntas: el entorno de compilación CI/CD, la red de entrega pública (CDN o Nginx estático) y el plano de observabilidad privada junto al patrón *Backend-for-Frontend* (BFF). Los secretos de integración con terceros residen exclusivamente en el servidor BFF; el cliente solo conoce el punto de entrada del BFF y parámetros públicos no sensibles. Si el equipo requiere trazas de pila legibles para diagnóstico de errores en producción, Vite debe generar Source Maps con el modo `"hidden"`, subir los `.js.map` a un servicio interno autenticado de telemetría de errores y eliminarlos antes de publicar el directorio `dist/` en la CDN.

#diagram-frame(caption: [Pipeline de empaquetado seguro: separación entre activos públicos en CDN, secretos en el BFF y Source Maps en bóveda privada.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Pipeline CI/CD* \ `vite build` \ `sourcemap: "hidden"`], stroke: 0.9pt + rgb("#1d4ed8"), fill: rgb("#eff6ff"), corner-radius: 4pt, inset: 7pt),
    node((1, 0), [*CDN / Nginx Público* \ Solo `.js` / `.css` \ Sin `.map` ni secretos], stroke: 0.9pt + rgb("#15803d"), fill: rgb("#f0fdf4"), corner-radius: 4pt, inset: 7pt),
    node((2, 0), [*Navegador Cliente* \ Zona no confiable \ Variables públicas], stroke: 0.9pt + rgb("#b91c1c"), fill: rgb("#fef2f2"), corner-radius: 4pt, inset: 7pt),
    node((1, 1), [*Bóveda de Símbolos* \ `.js.map` privado \ Acceso interno], stroke: 0.7pt + rgb("#7c3aed"), fill: rgb("#f5f3ff"), corner-radius: 4pt, inset: 6pt),
    node((2, 1), [*Servidor BFF* \ Custodia API Keys \ Proxy autenticado], stroke: 0.7pt + rgb("#047857"), fill: rgb("#ecfdf5"), corner-radius: 4pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[Activos\ limpios], label-side: top, label-sep: 4pt),
    edge((0, 0), (1, 1), "->", label: text(size: 7pt)[Carga\ privada], label-side: left, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[Entrega\ HTTPS], label-side: top, label-sep: 4pt),
    edge((2, 0), (2, 1), "<->", label: text(size: 7pt)[Sesión BFF], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

En el antipatrón analizado, la configuración de Vite activa `sourcemap: true` de forma global sin distinguir entornos y el código cliente referencia una clave privilegiada de integración mediante el prefijo `VITE_`. Como consecuencia, el paquete final incluye tanto el secreto en texto plano como los archivos `.js.map` con las fuentes íntegras de la aplicación.

#code-block(
  title: "Antipatrón: Source Maps públicos y secreto incrustado en Vite/React",
  lang: "javascript",
  ```javascript
  // vite.config.js (configuración vulnerable)
  import { defineConfig } from "vite";
  import react from "@vitejs/plugin-react";

  export default defineConfig({
    plugins: [react()],
    build: {
      sourcemap: true, // Error: publica .js.map y directiva sourceMappingURL en dist/
    },
  });

  // src/services/billingClient.js (antipatrón vulnerable)
  const INTERNAL_KEY = import.meta.env.VITE_BILLING_SECRET_KEY;

  export async function fetchInvoices(accountId) {
    return fetch(`https://billing.internal.pukara.local/v1/accounts/${accountId}`, {
      headers: { "X-Internal-Key": INTERNAL_KEY },
    });
  }
  ```
)

=== Verificación de Invariantes

La verificación defensiva debe operar directamente sobre el artefacto compilado `dist/` y sobre la definición de variables públicas en el repositorio, actuando como compuerta obligatoria (_quality gate_) antes de publicar en la CDN.

#code-block(
  title: "Pruebas unitarias defensivas de higiene de empaquetado Frontend (pytest)",
  lang: "python",
  ```python
  # tests/test_frontend_hygiene.py
  import re
  from pathlib import Path

  FORBIDDEN_ENV_PATTERNS = re.compile(
      r"VITE_[A-Z0-9_]*(SECRET|TOKEN|PRIVATE|PASSWORD|ADMIN_KEY)", re.IGNORECASE
  )

  def test_dist_contains_no_sourcemaps_or_mapping_directives():
      dist = Path("frontend/dist")
      assert dist.exists(), "Debe ejecutarse sobre el artefacto compilado dist/"
      map_files = list(dist.rglob("*.map"))
      assert map_files == [], f"Source maps expuestos en dist/: {map_files}"

      for js_file in dist.rglob("*.js"):
          content = js_file.read_text(encoding="utf-8", errors="ignore")
          assert "sourceMappingURL=" not in content, f"Directiva presente en {js_file}"

  def test_frontend_sources_declare_no_secret_vite_variables():
      src_dir = Path("frontend/src")
      for file_path in src_dir.rglob("*.js*"):
          text = file_path.read_text(encoding="utf-8")
          matches = FORBIDDEN_ENV_PATTERNS.findall(text)
          assert not matches, f"Variable sensible con prefijo VITE_ en {file_path}"
  ```
)

=== Remediación

La remediación sustituye `sourcemap: true` por `sourcemap: "hidden"` (acompañado de un paso en CI que traslada los `.map` a la bóveda privada y los purga de `dist/`) y elimina por completo la credencial del cliente, redirigiendo la llamada hacia un endpoint autenticado en el servidor BFF (`/api/bff/invoices`) que custodia la clave en memoria del lado servidor.

#code-block(
  title: "Parche arquitectónico: exclusión de Source Maps y patrón BFF",
  lang: "diff",
  ```diff
  --- a/frontend/vite.config.js
  +++ b/frontend/vite.config.js
  @@ -4,6 +4,7 @@
   export default defineConfig({
     plugins: [react()],
     build: {
  -    sourcemap: true,
  +    // Genera mapas sin comentario sourceMappingURL para subirlos a bóveda privada y purgarlos de dist/
  +    sourcemap: process.env.NODE_ENV === "production" ? "hidden" : true,
     },
   });
  --- a/frontend/src/services/billingClient.js
  +++ b/frontend/src/services/billingClient.js
  @@ -1,9 +1,7 @@
  -const INTERNAL_KEY = import.meta.env.VITE_BILLING_SECRET_KEY;
  -
   export async function fetchInvoices(accountId) {
  -  return fetch(`https://billing.internal.pukara.local/v1/accounts/${accountId}`, {
  -    headers: { "X-Internal-Key": INTERNAL_KEY },
  +  // Delegación al servidor Backend-for-Frontend con cookie de sesión HttpOnly
  +  return fetch(`/api/bff/accounts/${encodeURIComponent(accountId)}/invoices`, {
  +    credentials: "include",
     });
   }
  ```
)

#callout(kind: "rojo", title: "Axioma de la Frontera del Navegador")[
  Todo byte entregado a una aplicación cliente (JavaScript, WebAssembly, Source Maps o configuración JSON) debe considerarse información pública. Ningún secreto criptográfico, clave de API privilegiada ni política exclusiva de autorización puede depender de código que se ejecuta en el dispositivo del usuario.
]

== Proyección Mínima en Contratos de API

En arquitecturas orientadas a microservicios y APIs REST, la superficie de exposición $cal(I)_"params"$ abarca tanto los esquemas de entrada como la totalidad de atributos serializados en cada respuesta. Este caso de estudio aborda dos fallas acopladas en FastAPI y PostgreSQL: la publicación sin restricciones del contrato OpenAPI/Swagger en producción y la vulnerabilidad *Excessive Data Exposure* (enmarcada en *OWASP API3:2023 — Broken Object Property Level Authorization*), donde el servidor serializa directamente entidades completas de base de datos esperando que el cliente descarte visualmente los campos internos.

=== Fundamento Teórico

Sea $R(a_1, a_2, dots, a_m)$ una relación en PostgreSQL cuyo conjunto de atributos $A_R = {a_1, dots, a_m}$ se particiona en atributos públicos $A_"pub"$ y atributos sensibles o internos $A_"sens"$ (tales como `password_hash`, `mfa_secret`, `internal_notes` o `role_flags`), cumpliendo $A_"pub" union A_"sens" = A_R$ y $A_"pub" inter A_"sens" = emptyset$.

En álgebra relacional, una respuesta segura debe aplicar la proyección explícita $pi_(A_"pub")(R)$ tanto en la consulta SQL como en la capa de transferencia de datos (*Data Transfer Object*, DTO). Definimos la invariante de no fuga de esquema para el conjunto de claves JSON $K_"DTO"$ serializadas por un endpoint:

$ K_"DTO" subset.eq A_"pub" quad <==> quad K_"DTO" inter A_"sens" = emptyset $

Cuando un controlador retorna el objeto ORM directamente sin un esquema DTO estricto, o utiliza `SELECT *` acoplado a un serializador permisivo, cualquier columna añadida en futuras migraciones de base de datos ($a_(m+1) in A_"sens"$) se propaga de forma automática hacia la respuesta HTTP, violando silenciosamente la invariante anterior.

De manera complementaria, la especificación OpenAPI (`/openapi.json`, `/docs`, `/redoc`) constituye una descripción formal completa de $cal(R)_"uri" times cal(I)_"params"$. Si bien resulta invaluable en entornos de desarrollo y para socios integradores autorizados, exponerla sin autenticación en producción elimina el esfuerzo de descubrimiento estructural y revela rutas administrativas, enumeraciones internas y modelos en borrador.

=== Fronteras de Confianza

El diseño seguro impone una frontera de traducción explícita entre el *modelo de persistencia* (SQLAlchemy/PostgreSQL) y el *contrato de transporte* (modelos Pydantic con validación estricta). Además, la documentación interactiva OpenAPI se gobierna mediante variables de configuración de entorno, deshabilitándose en despliegues públicos o restringiéndose a un portal interno autenticado.

#table(
  columns: (1.1fr, 1.3fr, 1.3fr, 1.1fr),
  inset: 6pt,
  align: left,
  [*Capa del Sistema*], [*Campos Permitidos*], [*Campos Prohibidos*], [*Control Estructural*],
  [Tabla PostgreSQL (`users`)], [`id`, `username`, `email`, `password_hash`, `mfa_secret`, `internal_notes`], [Ninguno (almacén completo cifrado en reposo)], [Esquema relacional y privilegios mínimos SQL],
  [Consulta Proyectada], [`id`, `username`, `display_name`], [`password_hash`, `mfa_secret`, `internal_notes`], [Selección explícita de columnas en SQLAlchemy],
  [DTO Público (`UserPublicDTO`)], [`id`, `username`, `display_name`], [Todo campo adicional no declarado], [Pydantic `response_model` y `extra = "forbid"`],
  [Contrato OpenAPI], [Solo rutas de $cal(R)_"pub"$ en entorno controlado], [Rutas internas, borradores y esquemas ORM], [`docs_url=None`, `openapi_url=None` en producción],
)

=== Diagnóstico del Defecto

En el antipatrón analizado, la instancia de FastAPI mantiene habilitados `/docs`, `/redoc` y `/openapi.json` en todos los entornos, mientras el endpoint `/api/v1/users/{user_id}` ejecuta una consulta de entidad completa y serializa el modelo ORM sin imponer un `response_model` restrictivo.

#code-block(
  title: "Antipatrón: serialización directa de ORM y OpenAPI abierto",
  lang: "python",
  ```python
  # api/main.py (antipatrón vulnerable)
  from fastapi import FastAPI, Depends, HTTPException
  from sqlalchemy.orm import Session
  from db.models import UserORM
  from db.session import get_db

  # Error 1: documentación OpenAPI expuesta incondicionalmente en producción
  app = FastAPI(title="Pukara User API")

  # Error 2: sin response_model ni proyección SQL (OWASP API3: Excessive Data Exposure)
  @app.get("/api/v1/users/{user_id}")
  def get_user_profile(user_id: int, db: Session = Depends(get_db)):
      user = db.query(UserORM).filter(UserORM.id == user_id).first()
      if not user:
          raise HTTPException(status_code=404, detail="Usuario no encontrado")
      return user.__dict__
  ```
)

=== Verificación de Invariantes

Para verificar de forma automática que la API nunca filtra columnas internas ni expone la especificación OpenAPI en modo producción, se define una suite en `pytest` con `TestClient` que comprueba la igualdad exacta del conjunto de claves devueltas y el estado `404` sobre las rutas de documentación.

#code-block(
  title: "Pruebas unitarias defensivas de contratos DTO y OpenAPI (pytest)",
  lang: "python",
  ```python
  # tests/test_api_contracts.py
  from fastapi.testclient import TestClient
  from api.main import create_api

  SENSITIVE_FIELDS = {"password_hash", "mfa_secret", "internal_notes", "role_flags"}
  EXPECTED_PUBLIC_KEYS = {"id", "username", "display_name"}

  def test_user_endpoint_enforces_strict_public_dto(seeded_db_override):
      app = create_api(app_env="production", db_override=seeded_db_override)
      client = TestClient(app)
      resp = client.get("/api/v1/users/1")
      assert resp.status_code == 200
      payload_keys = set(resp.json().keys())
      assert payload_keys == EXPECTED_PUBLIC_KEYS
      assert payload_keys.isdisjoint(SENSITIVE_FIELDS)

  def test_openapi_endpoints_disabled_in_production():
      app = create_api(app_env="production")
      client = TestClient(app)
      for path in ("/openapi.json", "/docs", "/redoc"):
          assert client.get(path).status_code == 404
  ```
)

=== Remediación

La solución combina tres defensas ortogonales: deshabilitación condicional de los endpoints OpenAPI cuando `app_env == "production"`, proyección explícita de columnas en la consulta SQLAlchemy para no cargar secretos en memoria innecesariamente, y un contrato Pydantic `UserPublicDTO` con `extra = "forbid"` vinculado como `response_model`.

#code-block(
  title: "Parche arquitectónico: DTO estricto, proyección SQL y OpenAPI condicional",
  lang: "diff",
  ```diff
  --- a/api/main.py
  +++ b/api/main.py
  @@ -1,14 +1,33 @@
   from fastapi import FastAPI, Depends, HTTPException
  +from pydantic import BaseModel, ConfigDict
   from sqlalchemy.orm import Session
   from db.models import UserORM
   from db.session import get_db

  -app = FastAPI(title="Pukara User API")
  +class UserPublicDTO(BaseModel):
  +    model_config = ConfigDict(from_attributes=True, extra="forbid")
  +    id: int
  +    username: str
  +    display_name: str

  -@app.get("/api/v1/users/{user_id}")
  -def get_user_profile(user_id: int, db: Session = Depends(get_db)):
  -    user = db.query(UserORM).filter(UserORM.id == user_id).first()
  -    if not user:
  -        raise HTTPException(status_code=404, detail="Usuario no encontrado")
  -    return user.__dict__
  +def create_api(app_env: str = "production") -> FastAPI:
  +    is_dev = app_env == "development"
  +    app = FastAPI(
  +        title="Pukara User API",
  +        docs_url="/docs" if is_dev else None,
  +        redoc_url="/redoc" if is_dev else None,
  +        openapi_url="/openapi.json" if is_dev else None,
  +    )
  +
  +    @app.get("/api/v1/users/{user_id}", response_model=UserPublicDTO)
  +    def get_user_profile(user_id: int, db: Session = Depends(get_db)):
  +        row = (
  +            db.query(UserORM.id, UserORM.username, UserORM.display_name)
  +            .filter(UserORM.id == user_id)
  +            .first()
  +        )
  +        if not row:
  +            raise HTTPException(status_code=404, detail="Usuario no encontrado")
  +        return UserPublicDTO.model_validate(row)
  +
  +    return app
  ```
)

#callout(kind: "morado", title: "Contratos Explícitos Frente a Fugas de Esquema")[
  La seguridad de datos en APIs nunca debe delegarse al filtrado visual en el cliente. Separar estrictamente los modelos de persistencia de los DTOs de respuesta y aplicar proyecciones mínimas en SQL garantiza que futuras migraciones de base de datos no amplíen de forma accidental el espacio expuesto $cal(I)_"params"$.
]

== Gobernanza de Zonas DNS e Historiales

El último bloque del inventario de exposición trasciende los servidores de aplicación individuales para examinar dos fuentes persistentes de metadatos organizacionales y credenciales: la infraestructura de nombres de dominio (DNS) y el historial inmutable de los repositorios de control de versiones Git. En este último escenario, se formalizan las vulnerabilidades derivadas de transferencias de zona `AXFR` sin autenticación, registros `CNAME` huérfanos y credenciales confirmadas por error en commits históricos.

=== Fundamento Teórico

La topología DNS autoritativa de una organización puede representarse como un grafo dirigido etiquetado $G_"DNS" = (V_"DNS", E_"DNS")$, donde los vértices $V_"DNS"$ son nombres de dominio y objetivos externos, y las aristas $E_"DNS"$ representan registros (`A`, `AAAA`, `CNAME`, `TXT`, `MX`). Una configuración permisiva de transferencia de zona (`AXFR`) permite que un cliente no autorizado descargue el grafo $G_"DNS"$ completo en una sola transacción TCP, eliminando la incertidumbre de descubrimiento sobre subdominios internos y topologías de red privada.

Por otro lado, una arista de alias $(u, v) in E_"CNAME"$ vincula un subdominio corporativo $u$ a un destino externo $v$ (por ejemplo, un servicio de almacenamiento o plataforma SaaS). Cuando el recurso en la nube asociado a $v$ se da de baja sin eliminar previamente el registro DNS, surge una *delegación huérfana* formalizada como:

$ exists (u, v) in E_"CNAME" : "owner"(u) = "org" and "status"(v) = "unclaimed" $

En ese estado, cualquier tercero capaz de aprovisionar el identificador $v$ en el proveedor externo adquiere control efectivo sobre el contenido servido bajo el subdominio legítimo $u$, rompiendo el aislamiento de origen (_Same-Origin Policy_) y la confianza de cookies con alcance de dominio padre.

En el plano del control de versiones, Git almacena la evolución del código como un grafo acíclico dirigido (DAG) inmutable autenticado criptográficamente. Cada confirmación $c_i$ queda identificada por un resumen criptográfico:

$ h_i = H(m_i, t_i, h_(i-1)) $

donde $m_i$ son los metadatos del commit, $t_i$ es la raíz del árbol de objetos (_blobs_ y directorios) y $h_(i-1)$ es el identificador del commit padre. Esta propiedad explica por qué eliminar una credencial mediante un commit posterior `git rm` no sanea el repositorio: el secreto permanece íntegro en el objeto referenciado por $t_i$ dentro del historial alcanzable, exigiendo tanto la *rotación inmediata* de la credencial comprometida como la reescritura controlada del historial y la instauración de controles preventivos antes del commit.

=== Fronteras de Confianza

El endurecimiento estructural exige dos políticas verificables en infraestructura como código (IaC):

1. *Replicación DNS autenticada y ciclo de vida de registros*: las transferencias `AXFR` se deniegan por defecto (`allow-transfer { none; };`) en la configuración global y se autorizan únicamente hacia servidores secundarios explícitos mediante firmas simétricas TSIG (`Transaction Signature`, RFC 8945). Todo proceso de baja de recursos externos debe eliminar primero el registro `CNAME` antes de liberar el recurso en el proveedor.
2. *Prevención de secretos en el ciclo de vida Git*: el repositorio combina reglas `.gitignore` para archivos de entorno, ganchos `pre-commit` de inspección local y escaneo obligatorio en CI antes de aceptar fusiones en ramas protegidas.

#diagram-frame(caption: [Arquitectura defensiva de DNS y Git: replicación DNS firmada con TSIG y compuertas de prevención de secretos en el flujo Git.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*DNS Primario BIND9* \ `allow-transfer` TSIG \ Sin `CNAME` huérfanos], stroke: 0.9pt + rgb("#1d4ed8"), fill: rgb("#eff6ff"), corner-radius: 4pt, inset: 7pt),
    node((1, 0), [*DNS Secundario* \ Autenticado TSIG \ IP autorizada], stroke: 0.9pt + rgb("#15803d"), fill: rgb("#f0fdf4"), corner-radius: 4pt, inset: 7pt),
    node((2, 0), [*Resolutores Públicos* \ Solo consultas `A`/`AAAA` \ Sin `AXFR`], stroke: 0.9pt + rgb("#64748b"), fill: rgb("#f8fafc"), corner-radius: 4pt, inset: 7pt),
    node((0, 1), [*Estación de Desarrollo* \ `.gitignore` + `pre-commit`], stroke: 0.7pt + rgb("#0369a1"), fill: rgb("#f0f9ff"), corner-radius: 4pt, inset: 6pt),
    node((1, 1), [*Compuerta CI Git* \ Escaneo de secretos \ Bloqueo de `push`], stroke: 0.7pt + rgb("#7c3aed"), fill: rgb("#f5f3ff"), corner-radius: 4pt, inset: 6pt),
    node((2, 1), [*Bóveda de Secretos* \ Rotación automática \ Inyección en runtime], stroke: 0.7pt + rgb("#047857"), fill: rgb("#ecfdf5"), corner-radius: 4pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[`AXFR`\ + TSIG], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[Consultas], label-side: top, label-sep: 4pt),
    edge((0, 1), (1, 1), "->", label: text(size: 7pt)[Commit\ limpio], label-side: bottom, label-sep: 4pt),
    edge((1, 1), (2, 1), "--", label: text(size: 7pt)[Referencia], label-side: bottom, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

En el antipatrón analizado, el servidor BIND9 habilita transferencias de zona sin restricción de origen ni autenticación criptográfica, la zona conserva un registro `CNAME` dirigido a un servicio retirado y el repositorio carece de reglas de exclusión para ficheros `.env`.

#code-block(
  title: "Antipatrón: zona BIND9 con AXFR abierto y CNAME huérfano",
  lang: "nginx",
  ```nginx
  # infra/dns/named.conf (configuración vulnerable)
  zone "pukara.local" {
      type master;
      file "/etc/bind/zones/db.pukara.local";
      allow-transfer { any; }; # Error: permite volcado completo AXFR a cualquier origen
  };

  # infra/dns/zones/db.pukara.local (fragmento vulnerable)
  # Error: servicio SaaS dado de baja en 2025, pero el alias CNAME permanece activo
  legacy-docs.pukara.local.   300 IN CNAME retired-bucket.cloud-provider.example.
  ```
)

=== Verificación de Invariantes

Las pruebas defensivas en `pytest` auditan de manera estática los descriptores DNS y los archivos versionados en el repositorio, garantizando que ninguna modificación en infraestructura o código reintroduzca transferencias abiertas, objetivos `CNAME` retirados ni patrones de secretos en texto plano.

#code-block(
  title: "Pruebas unitarias defensivas de zonas DNS e invariantes Git (pytest)",
  lang: "python",
  ```python
  # tests/test_dns_and_git_hygiene.py
  import re
  from pathlib import Path

  SECRET_REGEX = re.compile(
      r"(AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY-----|ghp_[A-Za-z0-9]{36})"
  )

  def test_bind_config_denies_open_axfr_and_requires_tsig():
      named_cfg = Path("infra/dns/named.conf").read_text(encoding="utf-8")
      assert "allow-transfer { any; };" not in named_cfg
      assert 'key "tsig-pukara-xfer"' in named_cfg

  def test_dns_zone_contains_no_retired_cname_targets():
      zone_txt = Path("infra/dns/zones/db.pukara.local").read_text(encoding="utf-8")
      retired_inventory = {"retired-bucket.cloud-provider.example."}
      for target in retired_inventory:
          assert target not in zone_txt, f"Registro CNAME huérfano detectado: {target}"

  def test_repository_working_tree_contains_no_hardcoded_secrets():
      gitignore = Path(".gitignore").read_text(encoding="utf-8")
      assert ".env" in gitignore
      for src in Path("src").rglob("*"):
          if src.is_file():
              text = src.read_text(encoding="utf-8", errors="ignore")
              assert not SECRET_REGEX.search(text), f"Posible secreto en {src}"
  ```
)

=== Remediación

La remediación restringe `allow-transfer` a la clave TSIG compartida exclusivamente con el servidor secundario autorizado, elimina el `CNAME` huérfano de la zona y refuerza el repositorio con `.gitignore` y detección automatizada en `pre-commit`. Ante cualquier secreto que ya hubiera alcanzado el historial DAG, el procedimiento operativo obligatorio consiste en *revocar y rotar la credencial primero*, y posteriormente purgar el blob histórico mediante herramientas auditadas de reescritura de historial (`git filter-repo`) con invalidación de cachés remotas.

#code-block(
  title: "Parche arquitectónico: TSIG en BIND9, limpieza DNS e higiene Git",
  lang: "diff",
  ```diff
  --- a/infra/dns/named.conf
  +++ b/infra/dns/named.conf
  @@ -1,5 +1,11 @@
  +options {
  +    allow-transfer { none; };
  +};
  +
  +include "/etc/bind/keys/tsig-pukara-xfer.key";
  +
   zone "pukara.local" {
       type master;
       file "/etc/bind/zones/db.pukara.local";
  -    allow-transfer { any; };
  +    allow-transfer { key "tsig-pukara-xfer"; };
   };
  --- a/infra/dns/zones/db.pukara.local
  +++ b/infra/dns/zones/db.pukara.local
  @@ -1,2 +1,1 @@
  -legacy-docs.pukara.local.   300 IN CNAME retired-bucket.cloud-provider.example.
  +; Registro legacy-docs retirado de forma sincronizada con la baja del recurso externo
  --- a/.gitignore
  +++ b/.gitignore
  @@ -1,2 +1,6 @@
   __pycache__/
   *.pyc
  +.env
  +.env.*
  +*.pem
  +*.key
  ```
)

#callout(kind: "cian", title: "Síntesis Arquitectónica del Capítulo I")[
  La reducción sistemática de la superficie de exposición $S = cal(P)_"net" times cal(H)_"vhost" times cal(R)_"uri" times cal(I)_"params"$ transforma el reconocimiento de un problema reactivo en una disciplina verificable de ingeniería de software. Al codificar cada frontera de confianza —enlaces `127.0.0.1`, bloques `default_server`, exclusión de `.js.map`, DTOs estrictos, firmas TSIG y compuertas de secretos— como pruebas unitarias automatizadas en CI, la organización garantiza que $Delta S = S_"obs" without S_"spec"$ permanezca acotada a lo largo de toda la evolución del sistema.
]
