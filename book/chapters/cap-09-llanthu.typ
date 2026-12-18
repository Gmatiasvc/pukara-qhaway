#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "IX",
  quechua: "Llanthu",
  quechua-meaning: "Cobertura y confinamiento entre orígenes",
  title: "Aislamiento en el Navegador",
  summary: "Arquitectura de aislamiento del navegador web, fronteras de confianza basadas en la Same-Origin Policy, contextos de parseo HTML y DOM, diseño de Content Security Policy con nonces criptográficos, mecánica defensiva de cookies y anti-CSRF, negociación estricta de CORS e integridad de prototipos en ECMAScript.",
  accent: rgb("#9a3412"),
)

En quechua, _llanthu_ designa la sombra protectora que resguarda del entorno expuesto. En ingeniería de seguridad web, esa función corresponde al modelo de aislamiento del navegador moderno: un sistema operativo ligero que ejecuta simultáneamente código no confiable proveniente de múltiples orígenes distintos sobre la misma estación del usuario. A diferencia de los sistemas clásicos donde un proceso pertenece a un único principal de seguridad, el navegador cohabita sesiones bancarias, paneles administrativos corporativos y documentos públicos en pestañas y marcos adyacentes.

Cuando se diseñan o auditan aplicaciones web, la seguridad del lado del cliente no constituye un mero complemento cosmético del servidor. Una falla en las fronteras del navegador permite que código o peticiones originadas en un dominio externo lean datos autenticados, ejecuten mutaciones de estado en nombre del usuario o subviertan la lógica de ejecución del intérprete de JavaScript. Este capítulo establece los fundamentos formales de dicho aislamiento y analiza, mediante auditorías diagnósticas reproducibles en un entorno controlado local (`192.168.1.50`) y parches defensivos completos, las cinco clases estructurales de vulnerabilidades del cliente.

== Arquitectura de Aislamiento del Navegador

El núcleo de la arquitectura de seguridad del navegador es la _Same-Origin Policy_ (SOP), especificada normativamente por RFC 6454 y el estándar HTML de WHATWG. Antes de analizar mecanismos de relajación controlada como CORS o barreras de contención como CSP, resulta imprescindible formalizar qué constituye un origen web y qué operaciones quedan confinadas dentro de su frontera.

=== Formalización Matemática de la Tupla de Origen y Equivalencia SOP

Todo recurso accesible mediante una URI estructurada queda asociado a un *origen de tupla* (_tuple origin_) definido como un elemento del producto cartesiano de tres componentes normalizados: el esquema de protocolo, el nombre de host (o dirección IP) y el puerto TCP efectivo:

$ O = (s, h, p) in cal(S)_"scheme" times cal(H)_"host" times cal(P)_"port" $

donde $s in {"http", "https", "ws", "wss", dots.h}$ se normaliza en minúsculas, $h$ corresponde al dominio en representación ASCII (Punycode tras procesamiento IDNA) y $p in {1, 2, dots.h, 65535}$ adopta el puerto implícito del esquema si se omite en la URI (`80` para `http`, `443` para `https`). Cuando un documento se carga desde un contexto sin identidad de red comparable —por ejemplo, esquemas `data:`, marcos `<iframe>` con atributo `sandbox` sin `allow-same-origin` o redirecciones sintéticas— el navegador le asigna un *origen opaco* (_opaque origin_) denotado $bot_"opaque"$, cuya serialización textual en cabeceras HTTP es `"null"`.

La relación de equivalencia de la *Same-Origin Policy*, denotada $tilde.op_"SOP"$, entre dos orígenes $O_1 = (s_1, h_1, p_1)$ y $O_2 = (s_2, h_2, p_2)$ se define formalmente como:

$ O_1 tilde.op_"SOP" O_2 <==> (O_1 != bot_"opaque") and (O_2 != bot_"opaque") and (s_1 = s_2) and (h_1 = h_2) and (p_1 = p_2) $

Una propiedad crítica que suele pasarse por alto en auditorías es que el origen opaco *no es reflexivo* bajo serialización: dos documentos distintos con origen opaco $bot_"opaque"^((1))$ y $bot_"opaque"^((2))$ serializan ambos como `"null"`, pero $bot_"opaque"^((1)) tilde.op_"SOP" bot_"opaque"^((2))$ es falso. Por ello, aceptar `"Origin: null"` en políticas de control de acceso rompe la semántica matemática del aislamiento.

Bajo SOP, el navegador modela las interacciones entre un origen emisor $O_"src"$ y un origen destino $O_"dst"$ mediante tres clases de primitivas con permisos asimétricos:

1. *Escrituras entre orígenes* (_cross-origin writes_): navegaciones, redirecciones y envíos de formularios HTML clásicos (`<form>`) suelen estar permitidos por compatibilidad histórica de la Web, lo cual explica la necesidad de defensas explícitas contra CSRF.
2. *Incrustaciones entre orígenes* (_cross-origin embedding_): carga de hojas de estilo, scripts (`<script>`), imágenes (`<img>`) y medios. Aunque el recurso se integra en el documento, el acceso programático a sus bytes internos (por ejemplo, leer píxeles de un `<canvas>` contaminado o el texto fuente de una respuesta) queda restringido.
3. *Lecturas entre orígenes* (_cross-origin reads_): leer el cuerpo de una respuesta vía `fetch()` o `XMLHttpRequest`, o inspeccionar el árbol DOM de una ventana/marco externo, está estrictamente denegado salvo que $O_"src" tilde.op_"SOP" O_"dst"$ o que el servidor destino emita una autorización CORS válida.

Podemos expresar la función de decisión de lectura $Phi_"read"$ del navegador como:

$ Phi_"read"(O_"src", O_"dst", R_"cors") = cases(
  1 & "si" O_"src" tilde.op_"SOP" O_"dst",
  1 & "si" R_"cors" = "allow"(O_"src", "cred"),
  0 & "en otro caso"
) $

donde $R_"cors"$ representa la evaluación conjunta de las cabeceras `Access-Control-Allow-Origin` y `Access-Control-Allow-Credentials` emitidas por $O_"dst"$.

=== Contextos de Parseo HTML, Flujo de Contaminación y Límites del DOM

La SOP protege fronteras *entre* orígenes, pero no protege a un origen contra la ejecución de código no autorizado *dentro* de su propio contexto. Cuando una aplicación concatena datos controlados por el usuario con marcado HTML o código JavaScript, los analizadores del navegador (HTML5, CSS, URL y JS) actúan en cascada y pueden reinterpretar datos como instrucciones ejecutables.

Modelamos el documento renderizado como un autómata de parseo con un conjunto finito de contextos sintácticos:

$ cal(C)_"ctx" = {"HTML", "Attr", "URL", "JS", "CSS"} $

Cada transición entre contextos está gobernada por delimitadores específicos (como `<`, `>`, `"`, `'`, `:`, `;` o secuencias de escape). Si un flujo de datos conecta una fuente no confiable $u in cal(S)_"source"$ (por ejemplo, parámetros HTTP, columnas persistidas en SQLite o propiedades de `window.location`) con un sumidero de interpretación activa $v in cal(K)_"sink"$ (como plantillas SSR sin escape, `innerHTML`, `outerHTML`, `insertAdjacentHTML` o `eval`) sin atravesar una función de codificación contextualmente válida $epsilon_c$ asociada al contexto exacto $c in cal(C)_"ctx"$ del sumidero, existe una trayectoria de contaminación ejecutable:

$ exists rho = (u -> v) : (u in cal(S)_"source") and (v in cal(K)_"sink"^(c)) and (epsilon_c in.not "guards"(rho)) $

Esta formulación demuestra por qué la sanitización universal previa al almacenamiento o basada en expresiones regulares falla sistemáticamente: el conjunto de caracteres peligrosos depende del contexto $c$ en el instante exacto de la salida, no de la entrada.

=== Entropía Criptográfica en Nonces CSP y Tokens Anti-CSRF

Tanto las políticas *Content Security Policy* modernas (`nonce-<valor>`) como los mecanismos *Synchronizer Token Pattern* contra CSRF fundamentan su seguridad en la impredecibilidad de un secreto efímero generado por el servidor mediante un CSPRNG (_Cryptographically Secure Pseudo-Random Number Generator_).

Si un token o nonce $T$ se extrae uniformemente de un espacio de $k$ bits de entropía (codificado habitualmente en Base64 o hexadecimal), su min-entropía de Rényi es:

$ H_infinity(T) = -log_2(max_(t in {0, 1}^k) bb(P)[T = t]) = k "bits" $

Para un adversario que intenta adivinar un nonce CSP válido dentro de una única respuesta HTML o forjar un token anti-CSRF mediante $q$ intentos en línea sobre la sesión activa, la probabilidad de acierto queda acotada superiormente por:

$ bb(P)_"guess"(q, k) <= frac(q, 2^k) $

La especificación W3C CSP Level 3 exige un mínimo de $k >= 128$ bits de entropía para todo nonce (`"nonce"`), generado de forma única en cada respuesta HTTP (nunca reutilizado entre peticiones ni almacenado en cachés compartidas). Con $k = 128$ bits y un presupuesto agresivo de $q = 10^9$ intentos en red, la probabilidad de éxito permanece por debajo de $2^(-98) approx 3.1 times 10^(-30)$. Asimismo, si un sistema emite $n$ tokens concurrentes en una ventana operativa, la cota de colisión por la paradoja del cumpleaños cumple:

$ p_"col"(n, k) approx 1 - exp(-frac(n(n - 1), 2 dot 2^k)) $

Con $k = 128$ bits para `"nonce"` y $k = 256$ bits para tokens `"csrf"` enlazados mediante HMAC a la identidad de sesión, el riesgo de colisión o adivinación resulta criptográficamente despreciable.

=== Grafos de Herencia por Prototipos en ECMAScript

En los motores ECMAScript (como V8 en Chromium y Node.js), los objetos no heredan mediante tablas de clases estáticas cerradas, sino mediante una cadena enlazada de referencias internas `[[Prototype]]`. Formalizamos el espacio de objetos en memoria como un grafo dirigido $G_"proto" = (cal(V), cal(E))$, donde cada objeto $x in cal(V)$ posee a lo sumo una arista saliente $pi(x) = y$ que apunta a su prototipo inmediato, terminando en el nodo sumidero `null`:

$ x -> pi(x) -> pi^2(x) -> dots.h -> "Object.prototype" -> "null" $

La operación de lectura de una propiedad $a$ sobre un objeto $x$, denotada `Get(x, a)`, recorre recursivamente esta cadena hasta hallar la primera definición propia (`ownKeys(y)`):

$ "Get"(x, a) = cases(
  x[a] & "si" a in "ownKeys"(x),
  "Get"(pi(x), a) & "si" a in.not "ownKeys"(x) and pi(x) != "null",
  "undefined" & "si" pi(x) = "null"
) $

El núcleo de la vulnerabilidad de *Prototype Pollution* reside en que `"Object.prototype"` es un nodo ancestral compartido por prácticamente todos los objetos literales `{}` del entorno de ejecución. Si una rutina recursiva de fusión o asignación permite escribir una propiedad arbitraria $a^*$ sobre $pi(x) = "Object.prototype"$ mediante rutas controladas como `__proto__` o `constructor.prototype`, entonces *todo* objeto $z in cal(V)$ que no defina $a^*$ como propiedad propia comenzará a evaluar $"Get"(z, a^*) != "undefined"$. Esta mutación global altera el flujo de control de bibliotecas de validación, plantillas DOM y políticas de autorización tanto en el navegador como en servidores Node.js.

#diagram-frame(caption: [Arquitectura de aislamiento del navegador y fronteras de confianza entre orígenes y contextos de ejecución.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), text(size: 8pt)[*Origen Externo*\ `O_ext = (https, ext, 443)`], fill: rgb("#fbf4f6"), stroke: 0.7pt + rgb("#881337"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8pt)[*Motor del Navegador*\ SOP · CORS · SameSite], fill: rgb("#f3f6fb"), stroke: 0.7pt + rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8pt)[*Origen Local*\ `192.168.1.50`], fill: rgb("#f3f9f5"), stroke: 0.7pt + rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    node((0, 1), text(size: 8pt)[*Entrada No Confiable*\ Query · Hash · JSON], fill: rgb("#fcf6f3"), stroke: 0.7pt + rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8pt)[*Parsers y Runtime*\ HTML5 · DOM · CSP · V8], fill: rgb("#f2f8fa"), stroke: 0.7pt + rgb("#155e75"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8pt)[*Estado de Sesión*\ Cookies · Storage · API], fill: rgb("#f6f4fb"), stroke: 0.7pt + rgb("#4c1d95"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", text(size: 7.5pt)[Cross-Origin], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", text(size: 7.5pt)[CORS /\ Cookies], label-side: top, label-sep: 4pt),
    edge((0, 1), (1, 1), "->", text(size: 7.5pt)[Flujo\ Taint], label-side: bottom, label-sep: 4pt),
    edge((1, 1), (2, 1), "->", text(size: 7.5pt)[Acceso\ DOM/JS], label-side: bottom, label-sep: 4pt),
    edge((1, 0), (1, 1), "--", text(size: 7.5pt)[Aislamiento], label-side: right, label-sep: 4pt),
  )
]

La tabla siguiente resume las capas de defensa complementarias del lado del cliente que serán auditadas y endurecidas a lo largo de este capítulo.

#table(
  columns: (1.1fr, 1.4fr, 1.7fr),
  inset: 6pt,
  stroke: 0.5pt + rgb("#cbd5e1"),
  fill: (_, y) => if y == 0 { rgb("#f1f5f9") } else { none },
  table.header(
    [*Mecanismo*],
    [*Frontera Protegida*],
    [*Vector Mitigado Principal*],
  ),
  [Codificación contextual], [Datos vs. marcado HTML/JS], [XSS reflejado y almacenado en SSR],
  [CSP estricta + DOM seguro], [Ejecución de scripts en origen], [DOM XSS y gadgets JSONP/script],
  [`SameSite` + Token CSRF], [Escrituras entre orígenes], [Mutación de estado no autorizada],
  [Allowlist CORS + `Vary`], [Lecturas entre orígenes], [Exfiltración autenticada de APIs],
  [Aislamiento de prototipos], [Cadena `[[Prototype]]` de V8], [Contaminación en cliente y Node.js],
)

#callout(kind: "azul", title: "Principio de Defensa en Profundidad en el Navegador")[
  Ningún control del cliente reemplaza a otro: `HttpOnly` impide que JavaScript lea la cookie de sesión vía `document.cookie`, pero no impide que un script ejecutado mediante XSS realice peticiones autenticadas contra el mismo origen usando `fetch()`. De forma análoga, `SameSite=Lax` mitiga formularios POST entre orígenes, pero no protege contra endpoints mutadores expuestos erróneamente vía GET ni contra fallos de configuración CORS. Cada mecanismo cierra una superficie ortogonal de la matriz de aislamiento.
]


== Codificación Contextual en Renderizado

El primer bloque defensivo examina el renderizado del lado del servidor (_Server-Side Rendering_, SSR) en Node.js con Express y SQLite. Cuando una aplicación interpola valores provenientes de parámetros HTTP o registros persistidos directamente en cadenas HTML, el analizador del navegador pierde la separación estructural entre datos y código. En paralelo, si la cookie de sesión carece del atributo `HttpOnly`, cualquier fallo de integridad en el documento expone de inmediato las credenciales de sesión a la interfaz JavaScript `document.cookie`.

=== Fundamento Teórico

Sea $Sigma$ el alfabeto Unicode y sea $cal(D)_c subset.eq Sigma$ el conjunto de caracteres delimitadores capaces de provocar una transición de estado en el autómata del analizador HTML5 dentro del contexto $c in {"HTML", "Attr", "JS", "URL"}$. Para el contexto de texto entre etiquetas (`"HTML"`), los delimitadores críticos son `<`, `>`, `&`; para el contexto de atributo entrecomillado (`"Attr"`), se añaden las comillas `"` y `'`, además de exigir que el valor esté siempre delimitado por comillas explícitas.

Definimos la función de codificación contextual $epsilon_c : Sigma^* -> Sigma^*$ como un morfismo libre de contexto carácter a carácter tal que para toda cadena arbitraria $x in Sigma^*$:

$ forall x in Sigma^*, quad "tokens"_c (epsilon_c (x)) = {"DATA"} and "transiciones"_c (epsilon_c (x)) = emptyset $

donde $"tokens"_c (dot)$ denota la secuencia de estados emitida por el tokenizador HTML5 (WHATWG §13.2.5) al consumir la salida en el contexto $c$. La propiedad de seguridad exige que $epsilon_c (x)$ nunca cierre el nodo o atributo contenedor ni inicie un nuevo estado de etiqueta o evento. En particular, para texto HTML y atributos entrecomillados se emplea la aplicación inyectiva:

$ epsilon_"HTML"(x) = "sustituir"(x, {"&" |-> "&amp;", "<" |-> "&lt;", ">" |-> "&gt;", "\"" |-> "&quot;", "'" |-> "&#x27;"}) $

Nótese la asimetría fundamental con la validación de entrada: una función de filtrado en entrada desconoce en qué contextos $c_1, c_2, dots.h$ se renderizará el dato posteriormente (por ejemplo, en HTML, en un atributo, en una exportación CSV o en un documento JSON). Por el contrario, aplicar $epsilon_c$ en el borde exacto de serialización garantiza la invariante contextual sin corromper la fidelidad de los datos almacenados en SQLite.

De manera ortogonal, modelamos la superficie de exposición de una cookie de sesión $K = ("sid", v, A)$ con conjunto de atributos $A subset.eq {"HttpOnly", "Secure", "SameSite=Lax", "SameSite=Strict"}$. Sea $cal(O)_"access"$ el conjunto de canales capaces de leer el valor $v$:

$ "leer"(K, "canal") = cases(
  1 & "si" "canal" = "HTTP" and ("Secure" in.not A or s = "https"),
  1 & "si" "canal" = "DOM" and "HttpOnly" in.not A,
  0 & "en otro caso"
) $

Incorporar `"HttpOnly" in A` anula la visibilidad de $v$ desde el canal `"DOM"` (`document.cookie`), restringiendo su circulación exclusivamente a la capa de transporte HTTP gestionada por el agente de usuario.

=== Fronteras de Confianza

En el servicio de notas y perfiles analizado, los datos ingresan mediante formularios HTTP, se persisten en tablas SQLite y se recuperan para componer vistas HTML en Express. Existen dos fronteras de confianza críticas: la transición desde almacenamiento SQLite y parámetros de consulta hacia el flujo de bytes HTML emitido por el servidor, y la frontera entre la pila de red del navegador y el motor JavaScript para la cookie de sesión.

#diagram-frame(caption: [Fronteras de confianza en renderizado SSR con Express, codificación contextual y aislamiento de cookies `HttpOnly`.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), text(size: 8pt)[*SQLite y Query HTTP*\ Datos no confiables $x$], fill: rgb("#fcf6f3"), stroke: 0.7pt + rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8pt)[*Capa SSR Express*\ Motor $epsilon_"HTML"$ · $epsilon_"Attr"$], fill: rgb("#f3f6fb"), stroke: 0.7pt + rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8pt)[*Parser HTML5*\ Nodos de texto inertes], fill: rgb("#f3f9f5"), stroke: 0.7pt + rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8pt)[*Emisor de Sesión*\ `HttpOnly` · `SameSite`], fill: rgb("#f6f4fb"), stroke: 0.7pt + rgb("#4c1d95"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8pt)[*Almacén de Cookies*\ Oculto a `document.cookie`], fill: rgb("#f2f8fa"), stroke: 0.7pt + rgb("#155e75"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", text(size: 7.5pt)[Cadena\ cruda], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", text(size: 7.5pt)[HTML\ codificado], label-side: top, label-sep: 4pt),
    edge((1, 1), (2, 1), "->", text(size: 7.5pt)[`Set-Cookie`], label-side: bottom, label-sep: 4pt),
    edge((2, 0), (2, 1), "--", text(size: 7.5pt)[Bloqueado], label-side: right, label-sep: 4pt),
  )
]

#callout(kind: "naranja", title: "Fallo Clásico de Sanitización en Entrada y Atributos Sin Comillas")[
  Intentar bloquear etiquetas mediante expresiones regulares sobre `req.body` antes de guardar en SQLite resulta insuficiente porque los analizadores HTML admiten atributos sin comillas, entidades numéricas y contextos heterogéneos. Asimismo, incluso con escape de `<` y `>`, un atributo renderizado sin comillas como `title=${valor}` permite romper el contexto con un espacio en blanco. Toda interpolación en atributos debe llevar comillas dobles explícitas y pasar por codificación contextual.
]

=== Diagnóstico del Defecto

El siguiente fragmento representa el antipatrón de causa raíz en la versión vulnerable: el controlador concatena el parámetro `q` y la columna `bio` almacenada en SQLite mediante literales de plantilla JavaScript sin codificación contextual, omite el parámetro `charset=utf-8` explícito y emite la cookie `sid` sin `httpOnly`, `sameSite` ni `secure`.

#code-block(title: "Antipatrón SSR sin codificación contextual y cookie expuesta (Express + SQLite)", lang: "javascript", ```javascript
// server-vulnerable.js (análisis de causa raíz)
app.get("/perfil", (req, res) => {
  const filtro = String(req.query.q || "");
  const fila = db.prepare("SELECT nombre, bio FROM usuarios WHERE id = ?").get(req.sessionUserId);

  // Defecto 1: cookie de sesión accesible desde document.cookie y sin SameSite
  res.cookie("sid", req.sessionToken, { path: "/" });

  // Defecto 2: interpolación cruda en contexto HTML y atributo sin escape
  res.send(`<!doctype html>
  <html lang="es">
    <body>
      <h1>Resultados para: ${filtro}</h1>
      <div class="perfil" data-usuario=${fila.nombre}>
        <p>${fila.bio}</p>
      </div>
    </body>
  </html>`);
});
```)

=== Verificación de Invariantes

Para verificar de forma determinista el cumplimiento de las invariantes defensivas sin recurrir a secuencias de ataque ejecutables, diseñamos una suite unitaria con `vitest` que inspecciona la codificación de los cinco metacaracteres HTML en ambos contextos (cuerpo de texto y atributo entrecomillado), la cabecera `Content-Type` y los atributos de seguridad de `Set-Cookie`.

#code-block(title: "Pruebas unitarias defensivas de codificación contextual y atributos de cookie (Vitest)", lang: "javascript", ```javascript
import { describe, it, expect } from "vitest";
import request from "supertest";
import { createApp, escapeHtml } from "../src/app.js";

describe("Codificación contextual SSR y cookies HttpOnly", () => {
  it("codifica los cinco delimitadores críticos HTML y de atributos", () => {
    const entrada = `A & B <etiqueta attr="doble" alt='simple'>`;
    expect(escapeHtml(entrada)).toBe(
      "A &amp; B &lt;etiqueta attr=&quot;doble&quot; alt=&#x27;simple&#x27;&gt;"
    );
  });

  it("renderiza datos persistidos y de consulta como texto inerte con UTF-8", async () => {
    const app = createApp({
      usuarioMock: { nombre: `ana"prueba`, bio: `<b>nota & detalle</b>` },
    });
    const res = await request(app).get("/perfil").query({ q: "<busqueda>" });

    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toContain("text/html; charset=utf-8");
    expect(res.text).toContain("Resultados para: &lt;busqueda&gt;");
    expect(res.text).toContain(`data-usuario="ana&quot;prueba"`);
    expect(res.text).toContain("<p>&lt;b&gt;nota &amp; detalle&lt;/b&gt;</p>");
  });

  it("emite cookie de sesión con HttpOnly, SameSite=Lax y Secure en producción", async () => {
    const app = createApp({ isProd: true });
    const res = await request(app).get("/perfil");
    const setCookie = (res.headers["set-cookie"] || []).join("; ");

    expect(setCookie).toMatch(/HttpOnly/i);
    expect(setCookie).toMatch(/SameSite=Lax/i);
    expect(setCookie).toMatch(/Secure/i);
  });
});
```)

=== Remediación

La remediación introduce una función dedicada `escapeHtml` aplicada sistemáticamente en cada frontera de salida, impone comillas dobles en todos los atributos dinámicos, fija `Content-Type: text/html; charset=utf-8` (evitando detección ambigua de codificación heredada como UTF-7) y configura `httpOnly: true`, `sameSite: "lax"` y `secure` condicional al entorno TLS. En aplicaciones de mayor escala se recomienda además delegar el renderizado a motores con autoescape contextual estricto activado por defecto.

#code-block(title: "Parche defensivo de codificación contextual y endurecimiento de cookie", lang: "diff", ```diff
--- a/src/server.js
+++ b/src/server.js
@@ -1,19 +1,42 @@
+const HTML_ESCAPE_MAP = Object.freeze({
+  "&": "&amp;",
+  "<": "&lt;",
+  ">": "&gt;",
+  '"': "&quot;",
+  "'": "&#x27;",
+});
+
+export function escapeHtml(value) {
+  return String(value ?? "").replace(/[&<>"']/g, (ch) => HTML_ESCAPE_MAP[ch]);
+}
+
 app.get("/perfil", (req, res) => {
   const filtro = String(req.query.q || "");
   const fila = db.prepare("SELECT nombre, bio FROM usuarios WHERE id = ?").get(req.sessionUserId);
 
-  res.cookie("sid", req.sessionToken, { path: "/" });
+  res.cookie("sid", req.sessionToken, {
+    path: "/",
+    httpOnly: true,
+    sameSite: "lax",
+    secure: process.env.NODE_ENV === "production",
+    maxAge: 3600 * 1000,
+  });
 
-  res.send(`<!doctype html>
+  res.setHeader("Content-Type", "text/html; charset=utf-8");
+  res.setHeader("X-Content-Type-Options", "nosniff");
+
+  const filtroSeguro = escapeHtml(filtro);
+  const nombreSeguro = escapeHtml(fila?.nombre ?? "");
+  const bioSegura = escapeHtml(fila?.bio ?? "");
+
+  res.send(`<!doctype html>
   <html lang="es">
+    <head><meta charset="utf-8"></head>
     <body>
-      <h1>Resultados para: ${filtro}</h1>
-      <div class="perfil" data-usuario=${fila.nombre}>
-        <p>${fila.bio}</p>
+      <h1>Resultados para: ${filtroSeguro}</h1>
+      <div class="perfil" data-usuario="${nombreSeguro}">
+        <p>${bioSegura}</p>
       </div>
     </body>
   </html>`);
 });
```)

#callout(kind: "verde", title: "Invariantes Verificadas en Renderizado SSR")[
  Tras el parche, toda entrada proveniente de HTTP o SQLite queda confinada al estado `DATA` del analizador HTML5, los atributos están protegidos por comillas explícitas más escape de entidades y la cookie `sid` queda excluida de `document.cookie`. La cabecera `X-Content-Type-Options: nosniff` complementa la defensa evitando reinterpretaciones MIME no deseadas.
]


== Confinamiento del DOM mediante CSP

El segundo bloque defensivo aborda la seguridad en aplicaciones donde la interfaz se construye dinámicamente en el navegador con JavaScript estándar (_Vanilla JS_) respaldado por un servidor Python FastAPI. Incluso cuando el servidor codifica correctamente sus plantillas, la manipulación directa del árbol DOM en el cliente mediante sumideros de parseo activo (`innerHTML`, `outerHTML`, `insertAdjacentHTML`) reintroduce ejecución de código no autorizado. La defensa moderna combina dos mecanismos complementarios: el reemplazo sistemático por APIs inertes y *Trusted Types* en el cliente, y una política *Content Security Policy* (CSP) estricta basada en nonces criptográficos efímeros con `'strict-dynamic'`.

=== Fundamento Teórico

Clasificamos las operaciones de escritura sobre un nodo DOM $n$ en un retículo de dos niveles de privilegio: sumideros textuales $cal(K)_"text" = {"textContent", "createTextNode"}$ y sumideros de parseo HTML $cal(K)_"parse" = {"innerHTML", "outerHTML", "insertAdjacentHTML"}$. Toda asignación sobre $k in cal(K)_"text"$ garantiza que el subárbol resultante contiene únicamente un nodo de tipo `TEXT_NODE`, sin invocar al analizador HTML5 ni crear nodos `ELEMENT_NODE`.

Cuando el diseño requiere inevitablemente emitir marcado estructurado, la especificación W3C *Trusted Types* introduce un sistema de tipos en tiempo de ejecución que restringe el dominio de los sumideros $k in cal(K)_"parse"$:

$ "asignar"(k, x) = cases(
  "permitido" & "si" k in cal(K)_"text",
  "permitido" & "si" k in cal(K)_"parse" and x in cal(T)_"TrustedHTML",
  "TypeError" & "si" k in cal(K)_"parse" and x in "string"
) $

donde un valor de tipo `TrustedHTML` solo puede construirse mediante una política auditada $P : "string" -> cal(T)_"TrustedHTML"$ registrada explícitamente con `trustedTypes.createPolicy`. De este modo, el problema global de revisar miles de líneas de código cliente se reduce a auditar un conjunto mínimo y centralizado de políticas $P$.

Como segunda barrera de contención frente a la ejecución de scripts no autorizados, una política CSP estricta elimina las listas blancas de dominios (frecuentemente eludibles mediante endpoints JSONP o bibliotecas antiguas alojadas en CDNs compartidas) y sustituye la confianza por una prueba criptográfica por petición. Para cada respuesta HTTP $r$, el servidor genera un nonce $nu_r$ mediante un CSPRNG con min-entropía $H_infinity(nu_r) >= 128$ bits. El predicado de autorización de ejecución de un elemento `<script>` $e$ en el documento $r$ bajo `script-src 'nonce-<nu_r>' 'strict-dynamic'` queda definido recursivamente como:

$ Psi_"csp"(e, nu_r) <==> ("attrNonce"(e) = nu_r) or (exists e' : Psi_"csp"(e', nu_r) and "creadoPor"(e', e)) $

Esta relación inductiva expresa el principio de `'strict-dynamic'`: únicamente los scripts portadores del nonce efímero $nu_r$ —y los módulos cargados dinámicamente por ellos mediante APIs no basadas en analizador— reciben autorización de ejecución, bloqueando scripts en línea, manejadores de eventos en atributos y evaluaciones dinámicas (`eval`).

=== Fronteras de Confianza

En este patrón, un middleware ASGI de FastAPI genera un nonce único por respuesta, lo inyecta en la cabecera `Content-Security-Policy` y lo expone en `request.state.csp_nonce` para firmar exclusivamente la etiqueta `<script>` legítima del documento. Asimismo, el servidor añade `Cache-Control: no-store` a respuestas HTML con nonces para evitar que una caché intermediaria reutilice un mismo $nu_r$ entre distintos usuarios.

#diagram-frame(caption: [Arquitectura defensiva de CSP con nonces efímeros en FastAPI y aislamiento DOM mediante `textContent` y *Trusted Types*.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), text(size: 8pt)[*Middleware FastAPI*\ CSPRNG `secrets.token_urlsafe`], fill: rgb("#f3f6fb"), stroke: 0.7pt + rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8pt)[*Respuesta HTTP*\ CSP `nonce` + `no-store`], fill: rgb("#f6f4fb"), stroke: 0.7pt + rgb("#4c1d95"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8pt)[*Motor CSP del Navegador*\ Verifica $Psi_"csp"(e, nu_r)$], fill: rgb("#f3f9f5"), stroke: 0.7pt + rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8pt)[*Datos de URL / API*\ Cadena cruda no confiable], fill: rgb("#fcf6f3"), stroke: 0.7pt + rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8pt)[*Capa DOM Segura*\ `textContent` · `TrustedHTML`], fill: rgb("#f2f8fa"), stroke: 0.7pt + rgb("#155e75"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", text(size: 7.5pt)[Inyecta\ $nu_r$], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", text(size: 7.5pt)[Cabecera\ + HTML], label-side: top, label-sep: 4pt),
    edge((1, 1), (2, 1), "->", text(size: 7.5pt)[Renderizado], label-side: bottom, label-sep: 4pt),
    edge((2, 0), (2, 1), "--", text(size: 7.5pt)[Exige\ Trusted Types], label-side: right, label-sep: 4pt),
  )
]

#callout(kind: "cian", title: "Directivas Auxiliares Obligatorias en CSP Estricta")[
  Una política basada en nonces resulta incompleta si omite `object-src 'none'` (que impide la carga de complementos heredados) y `base-uri 'none'` (que impide inyectar una etiqueta `<base>` capaz de redirigir rutas relativas de scripts confiables hacia un host externo). La directiva `require-trusted-types-for 'script'` refuerza además la frontera del DOM en navegadores compatibles.
]

=== Diagnóstico del Defecto

En el antipatrón siguiente, el backend FastAPI declara una política CSP permisiva con `'unsafe-inline'` y sin `base-uri`, mientras el script del navegador inserta directamente un parámetro leído de `URLSearchParams` en el sumidero `innerHTML`, delegando la interpretación al analizador HTML5 del cliente.

#code-block(title: "Antipatrón de CSP permisiva en FastAPI y sumidero innerHTML en Vanilla JS", lang: "python", ```python
# app_vulnerable.py (FastAPI - análisis de causa raíz)
from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI()

@app.get("/panel", response_class=HTMLResponse)
async def panel():
    html = """<!doctype html>
    <html lang="es"><body>
      <div id="saludo"></div>
      <script>
        const params = new URLSearchParams(window.location.search);
        const usuario = params.get("usuario") || "invitado";
        // Defecto: sumidero de parseo HTML alimentado con entrada no confiable
        document.getElementById("saludo").innerHTML = "Bienvenido, " + usuario;
      </script>
    </body></html>"""
    return HTMLResponse(
        content=html,
        # Defecto: unsafe-inline anula la protección contra ejecución de scripts
        headers={"Content-Security-Policy": "default-src 'self' 'unsafe-inline'"},
    )
```)

Verificamos el comportamiento defensivo mediante `pytest` sobre la aplicación FastAPI (comprobando la unicidad criptográfica de los nonces, las directivas estrictas y la desactivación de caché) y mediante una prueba unitaria en `vitest` que confirma que la función de renderizado DOM no genera nodos HTML adicionales al recibir marcas angulares.

#code-block(title: "Pruebas defensivas de cabeceras CSP estrictas y unicidad de nonce (Pytest)", lang: "python", ```python
import re
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def extract_nonce(csp_header: str) -> str:
    match = re.search(r"'nonce-([A-Za-z0-9_-]{22,})'", csp_header)
    assert match is not None, "La cabecera CSP debe incluir un nonce >= 128 bits"
    return match.group(1)

def test_csp_estricta_y_nonces_efimeros():
    r1 = client.get("/panel")
    r2 = client.get("/panel")

    assert r1.status_code == 200
    csp1 = r1.headers["content-security-policy"]
    csp2 = r2.headers["content-security-policy"]

    n1 = extract_nonce(csp1)
    n2 = extract_nonce(csp2)
    assert n1 != n2, "El nonce CSP no debe reutilizarse entre peticiones"

    for directiva in (
        "'strict-dynamic'",
        "object-src 'none'",
        "base-uri 'none'",
        "require-trusted-types-for 'script'",
    ):
        assert directiva in csp1

    assert "'unsafe-inline'" not in csp1
    assert "no-store" in r1.headers.get("cache-control", "")
    assert f'<script nonce="{n1}"' in r1.text
```)

#code-block(title: "Prueba unitaria defensiva de renderizado inerte en DOM (Vitest + JSDOM)", lang: "javascript", ```javascript
// @vitest-environment jsdom
import { describe, it, expect } from "vitest";
import { renderSaludoSeguro } from "../static/panel.js";

describe("Renderizado DOM mediante textContent", () => {
  it("mantiene cualquier etiqueta HTML como texto plano sin crear elementos hijos", () => {
    const contenedor = document.createElement("div");
    renderSaludoSeguro(contenedor, "<em>usuario_prueba</em>");

    expect(contenedor.children.length).toBe(0);
    expect(contenedor.textContent).toBe("Bienvenido, <em>usuario_prueba</em>");
  });
});
```)

=== Remediación

El parche defensivo separa la lógica JavaScript en un módulo estático cargado con `nonce`, sustituye `innerHTML` por `textContent` (acompañado de una política *Trusted Types* explícita cuando se requiere renderizado controlado), y añade un middleware en FastAPI que genera nonces de 128 bits (`secrets.token_urlsafe(16)`) con `Cache-Control: no-store`.

#code-block(title: "Parche defensivo de CSP con nonces efímeros y APIs seguras del DOM", lang: "diff", ```diff
--- a/app/main.py
+++ b/app/main.py
@@ -1,22 +1,45 @@
-from fastapi import FastAPI
+import secrets
+from fastapi import FastAPI, Request
 from fastapi.responses import HTMLResponse
+from fastapi.staticfiles import StaticFiles
 
 app = FastAPI()
+app.mount("/static", StaticFiles(directory="static"), name="static")
+
+@app.middleware("http")
+async def csp_nonce_middleware(request: Request, call_next):
+    nonce = secrets.token_urlsafe(16)  # 128 bits de entropía CSPRNG
+    request.state.csp_nonce = nonce
+    response = await call_next(request)
+    if response.headers.get("content-type", "").startswith("text/html"):
+        response.headers["Content-Security-Policy"] = (
+            f"script-src 'nonce-{nonce}' 'strict-dynamic'; "
+            "object-src 'none'; "
+            "base-uri 'none'; "
+            "frame-ancestors 'none'; "
+            "require-trusted-types-for 'script'"
+        )
+        response.headers["Cache-Control"] = "no-store"
+    return response
 
 @app.get("/panel", response_class=HTMLResponse)
-async def panel():
-    html = """<!doctype html>
+async def panel(request: Request):
+    nonce = request.state.csp_nonce
+    html = f"""<!doctype html>
     <html lang="es"><body>
       <div id="saludo"></div>
-      <script>
-        const params = new URLSearchParams(window.location.search);
-        const usuario = params.get("usuario") || "invitado";
-        document.getElementById("saludo").innerHTML = "Bienvenido, " + usuario;
-      </script>
+      <script nonce="{nonce}" type="module" src="/static/panel.js"></script>
     </body></html>"""
-    return HTMLResponse(
-        content=html,
-        headers={"Content-Security-Policy": "default-src 'self' 'unsafe-inline'"},
-    )
+    return HTMLResponse(content=html)
--- a/static/panel.js
+++ b/static/panel.js
@@ -1,3 +1,19 @@
-const params = new URLSearchParams(window.location.search);
-const usuario = params.get("usuario") || "invitado";
-document.getElementById("saludo").innerHTML = "Bienvenido, " + usuario;
+export function renderSaludoSeguro(elemento, usuario) {
+  elemento.textContent = `Bienvenido, ${String(usuario || "invitado")}`;
+}
+
+export const politicaHtml = window.trustedTypes
+  ? window.trustedTypes.createPolicy("pukara-safe-html", {
+      createHTML: (texto) =>
+        String(texto).replace(/[&<>"']/g, (c) => ({
+          "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;",
+        }[c])),
+    })
+  : null;
+
+if (typeof document !== "undefined") {
+  const contenedor = document.getElementById("saludo");
+  const params = new URLSearchParams(window.location.search);
+  if (contenedor) {
+    renderSaludoSeguro(contenedor, params.get("usuario"));
+  }
+}
```)

#callout(kind: "verde", title: "Sinergia entre textContent, Trusted Types y CSP")[
  Al reemplazar `innerHTML` por `textContent`, se elimina la causa raíz del DOM XSS. Al activar `require-trusted-types-for 'script'`, cualquier futura regresión que intente asignar una cadena sin tipar a un sumidero peligroso lanza una excepción inmediata en el navegador. Finalmente, la CSP con nonces de 128 bits y `'strict-dynamic'` provee contención criptográfica frente a scripts no firmados.
]


== Integridad de Peticiones entre Sitios

El tercer bloque defensivo estudia la integridad de las operaciones que modifican el estado del servidor en aplicaciones Python Flask con autenticación basada en cookies. Dado que el modelo estándar del navegador adjunta automáticamente las cookies de sesión como credencial ambiental (_ambient authority_) en peticiones originadas desde documentos externos, una operación mutadora protegida únicamente por cookies no distingue si la intención provino de la interfaz propia de la aplicación o de una navegación externa. La arquitectura defensiva combina el patrón *Synchronizer Token* enlazado criptográficamente a la sesión con la restricción de envío de cookies mediante el atributo `SameSite`.

=== Fundamento Teórico

Según RFC 9110 (§9.2.1), los métodos HTTP se particionan en métodos seguros sin efectos secundarios sobre el estado del servidor, $cal(M)_"safe" = {"GET", "HEAD", "OPTIONS"}$, y métodos mutadores de estado, $cal(M)_"mut" = {"POST", "PUT", "PATCH", "DELETE"}$. La primera invariante arquitectónica consiste en garantizar que ningún recurso accesible vía $m in cal(M)_"safe"$ realice escrituras en base de datos ni cambios de configuración.

Para toda petición con método $m in cal(M)_"mut"$, el servidor exige dos evidencias independientes: la cookie de sesión autenticada $C_"sid"$ y un token sincronizador explícito $T_"csrf"$ transmitido en el cuerpo del formulario o en una cabecera HTTP personalizada (por ejemplo, `X-CSRF-Token`). El token se construye vinculando un valor aleatorio $r$ de $k = 256$ bits generado por un CSPRNG con el identificador de sesión `"sid"` mediante HMAC-SHA256 bajo una clave secreta del servidor $K_"srv"$:

$ T_"csrf"("sid", r) = (r, quad mu), quad "con" quad mu = "HMAC"_"SHA256"(K_"srv", ("sid", r)) $

Cuando llega una petición mutadora con sesión activa `"sid"` y par recibido $(r', mu')$, el verificador calcula la etiqueta esperada y realiza una comparación en tiempo constante (`hmac.compare_digest`) para descartar canales laterales de temporización:

$ "verificar"(r', mu', "sid") <==> "eq"_"ct"(mu', "HMAC"_"SHA256"(K_"srv", ("sid", r'))) $

Un origen externo $O_"ext"$ con $O_"ext" tilde.op_"SOP" O_"app"$ falso carece de acceso de lectura al DOM y a las respuestas de $O_"app"$, por lo que no puede observar $T_"csrf"$. Su probabilidad de acierto tras $q$ intentos queda acotada por $q / 2^(256)$.

De forma complementaria, el atributo `SameSite` (RFC 6265bis) controla cuándo el navegador incluye la cookie $C_"sid"$ en una petición cuyo sitio de origen difiere del sitio destino (_cross-site_). Definimos la función de inclusión $Phi_"cookie"(a, "ctx", m)$ según el valor del atributo $a in {"Strict", "Lax", "None"}$:

$ Phi_"cookie"(a, "ctx", m) = cases(
  1 & "si" "ctx" = "same-site",
  0 & "si" "ctx" = "cross-site" and a = "Strict",
  1 & "si" "ctx" = "cross-site" and a = "Lax" and "topLevelNav" and m in cal(M)_"safe",
  0 & "si" "ctx" = "cross-site" and a = "Lax" and (m in cal(M)_"mut" or "subrecurso"),
  1 & "si" a = "None" and "Secure" in A
) $

Esta función muestra por qué `SameSite=Lax` protege formularios `POST` entre sitios manteniendo una experiencia de navegación fluida en enlaces externos `GET`, mientras que el patrón *Synchronizer Token* cubre navegaciones dentro del mismo sitio registrable (_same-site, cross-origin_) y navegadores antiguos.

=== Fronteras de Confianza

En el servicio Flask analizado, la frontera crítica separa la recepción de cookies ambientales en el navegador de la validación explícita de intención en los endpoints mutadores. Al emitir el formulario `<form>`, Flask inyecta el token `csrf_token` en un campo oculto `<input>` (o cabecera para clientes `fetch()`), y un decorador de servidor intercepta cada solicitud mutadora antes de invocar la lógica de negocio.

#diagram-frame(caption: [Doble barrera anti-CSRF en Flask mediante atributo `SameSite` y *Synchronizer Token* con enlace HMAC a la sesión.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), text(size: 8pt)[*Navegador del Usuario*\ Cookie `SameSite=Lax`\ + Token en `<form>`], fill: rgb("#f3f6fb"), stroke: 0.7pt + rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8pt)[*Decorador Flask CSRF*\ Valida `HMAC` + `compare_digest`], fill: rgb("#f6f4fb"), stroke: 0.7pt + rgb("#4c1d95"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8pt)[*Controlador Mutador*\ Solo métodos `POST`/`PUT`], fill: rgb("#f3f9f5"), stroke: 0.7pt + rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    node((0, 1), text(size: 8pt)[*Petición Externa*\ Sin lectura SOP del token], fill: rgb("#fbf4f6"), stroke: 0.7pt + rgb("#881337"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8pt)[*Rechazo Determinista*\ HTTP `403 Forbidden`], fill: rgb("#fcf6f3"), stroke: 0.7pt + rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", text(size: 7.5pt)[Cookie\ + Token], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", text(size: 7.5pt)[Autorizado], label-side: top, label-sep: 4pt),
    edge((0, 1), (1, 0), "->", text(size: 7.5pt)[Sin token\ válido], label-side: left, label-sep: 4pt),
    edge((1, 0), (1, 1), "->", text(size: 7.5pt)[Fallo HMAC], label-side: right, label-sep: 4pt),
  )
]

#callout(kind: "morado", title: "Restricciones de Exposición del Token Sincronizador")[
  El token anti-CSRF nunca debe transmitirse como parámetro de consulta en una URL (`?csrf=...`), ya que quedaría registrado en el historial del navegador, en los registros de acceso de proxies inversos y en la cabecera `Referer`. Debe enviarse exclusivamente en el cuerpo `POST` o en una cabecera HTTP dedicada y regenerarse al rotar el identificador de sesión tras iniciar sesión.
]

=== Diagnóstico del Defecto

En el antipatrón inicial, la ruta de actualización de correo electrónico acepta tanto `GET` como `POST`, confía exclusivamente en la presencia de `session["user_id"]` y no establece `SESSION_COOKIE_SAMESITE` ni `SESSION_COOKIE_HTTPONLY`.

#code-block(title: "Antipatrón de endpoint mutador sin token CSRF ni restricciones de cookie (Flask)", lang: "python", ```python
# app_vulnerable.py (Flask - análisis de causa raíz)
from flask import Flask, request, session, jsonify

app = Flask(__name__)
app.config["SECRET_KEY"] = "clave-demo-local"
# Defecto 1: faltan SESSION_COOKIE_HTTPONLY, SESSION_COOKIE_SAMESITE y SECURE

@app.route("/cuenta/correo", methods=["GET", "POST"])
def actualizar_correo():
    # Defecto 2: permite mutar estado mediante método seguro GET
    if "user_id" not in session:
        return jsonify({"error": "no autenticado"}), 401

    nuevo_correo = request.values.get("correo", "").strip()
    # Defecto 3: ausencia de verificación de Synchronizer Token vinculado a sesión
    guardar_correo(session["user_id"], nuevo_correo)
    return jsonify({"estado": "actualizado", "correo": nuevo_correo}), 200
```)

=== Verificación de Invariantes

La verificación defensiva con `pytest` comprueba las cuatro propiedades fundamentales: rechazo `405` ante métodos seguros sobre la ruta mutadora, rechazo `403` ante ausencia o alteración del token, aceptación con un token válido vinculado a la sesión actual y emisión de atributos de endurecimiento en `Set-Cookie`.

#code-block(title: "Suite de pruebas defensivas anti-CSRF y atributos de cookie (Pytest)", lang: "python", ```python
import pytest
from app import create_app

@pytest.fixture
def client():
    app = create_app({"TESTING": True, "SECRET_KEY": "clave-pruebas-segura"})
    with app.test_client() as c:
        with c.session_transaction() as sess:
            sess["user_id"] = "u-101"
            sess["sid"] = "sesion-abc-999"
        yield c

def test_rechaza_metodo_get_en_mutacion(client):
    res = client.get("/cuenta/correo?correo=nuevo@ejemplo.test")
    assert res.status_code == 405

def test_rechaza_post_sin_token_o_con_token_invalido(client):
    res_sin = client.post("/cuenta/correo", data={"correo": "nuevo@ejemplo.test"})
    assert res_sin.status_code == 403

    res_inv = client.post(
        "/cuenta/correo",
        data={"correo": "nuevo@ejemplo.test", "csrf_token": "nonce:firma_invalida"},
    )
    assert res_inv.status_code == 403

def test_acepta_post_con_token_enlazado_a_sesion_y_cookies_seguras(client):
    tok_res = client.get("/cuenta/csrf-token")
    assert tok_res.status_code == 200
    token = tok_res.get_json()["csrf_token"]

    res = client.post(
        "/cuenta/correo",
        data={"correo": "validado@ejemplo.test", "csrf_token": token},
    )
    assert res.status_code == 200
    assert res.get_json()["correo"] == "validado@ejemplo.test"

    set_cookie = " ".join(res.headers.getlist("Set-Cookie"))
    if set_cookie:
        assert "HttpOnly" in set_cookie
        assert "SameSite=Lax" in set_cookie
```)

=== Remediación

El parche defensivo implementa generación de tokens HMAC-SHA256 vinculados al identificador de sesión `sid`, validación en tiempo constante mediante el decorador `require_csrf`, restricción estricta a `methods=["POST"]` y configuración segura de cookies en Flask.

#code-block(title: "Parche defensivo con Synchronizer Token HMAC y SameSite en Flask", lang: "diff", ```diff
--- a/app.py
+++ b/app.py
@@ -1,16 +1,62 @@
-from flask import Flask, request, session, jsonify
+import hashlib
+import hmac
+import secrets
+from functools import wraps
+from flask import Flask, current_app, request, session, jsonify
 
-app = Flask(__name__)
-app.config["SECRET_KEY"] = "clave-demo-local"
+def generate_csrf_token(sid: str) -> str:
+    nonce = secrets.token_hex(32)  # 256 bits CSPRNG
+    key = current_app.config["SECRET_KEY"].encode("utf-8")
+    msg = f"{sid}:{nonce}".encode("utf-8")
+    mac = hmac.new(key, msg, hashlib.sha256).hexdigest()
+    return f"{nonce}:{mac}"
 
-@app.route("/cuenta/correo", methods=["GET", "POST"])
-def actualizar_correo():
-    if "user_id" not in session:
-        return jsonify({"error": "no autenticado"}), 401
+def verify_csrf_token(token: str, sid: str) -> bool:
+    if not token or ":" not in token or not sid:
+        return False
+    nonce, provided_mac = token.split(":", 1)
+    key = current_app.config["SECRET_KEY"].encode("utf-8")
+    expected_mac = hmac.new(key, f"{sid}:{nonce}".encode("utf-8"), hashlib.sha256).hexdigest()
+    return hmac.compare_digest(provided_mac, expected_mac)
 
-    nuevo_correo = request.values.get("correo", "").strip()
-    guardar_correo(session["user_id"], nuevo_correo)
-    return jsonify({"estado": "actualizado", "correo": nuevo_correo}), 200
+def require_csrf(fn):
+    @wraps(fn)
+    def wrapper(*args, **kwargs):
+        sid = session.get("sid")
+        token = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
+        if not verify_csrf_token(token, sid):
+            return jsonify({"error": "token csrf invalido o ausente"}), 403
+        return fn(*args, **kwargs)
+    return wrapper
+
+def create_app(config_override=None):
+    app = Flask(__name__)
+    app.config.update(
+        SESSION_COOKIE_HTTPONLY=True,
+        SESSION_COOKIE_SAMESITE="Lax",
+        SESSION_COOKIE_SECURE=True,
+    )
+    if config_override:
+        app.config.update(config_override)
+
+    @app.get("/cuenta/csrf-token")
+    def emitir_token():
+        if "user_id" not in session or "sid" not in session:
+            return jsonify({"error": "no autenticado"}), 401
+        return jsonify({"csrf_token": generate_csrf_token(session["sid"])}), 200
+
+    @app.post("/cuenta/correo")
+    @require_csrf
+    def actualizar_correo():
+        if "user_id" not in session:
+            return jsonify({"error": "no autenticado"}), 401
+        nuevo_correo = request.form.get("correo", "").strip()
+        guardar_correo(session["user_id"], nuevo_correo)
+        return jsonify({"estado": "actualizado", "correo": nuevo_correo}), 200
+
+    return app
```)

#callout(kind: "verde", title: "Garantías Logradas contra CSRF")[
  La combinación de `SESSION_COOKIE_SAMESITE="Lax"`, restricción de método HTTP (`@app.post`) y verificación HMAC-SHA256 en tiempo constante vinculada a la sesión asegura que toda operación mutadora exija prueba criptográfica de origen y descarte solicitudes ambientales provenientes de sitios externos.
]


== Gobierno de Políticas CORS

El cuarto bloque defensivo examina la negociación *Cross-Origin Resource Sharing* (CORS) en servicios REST construidos con Python FastAPI. CORS no constituye un mecanismo de autenticación ni un sustituto de los controles anti-CSRF, sino una relajación controlada y explícita de la restricción de lectura entre orígenes impuesta por la *Same-Origin Policy*. Una implementación defectuosa que refleje dinámicamente la cabecera `Origin`, emplee coincidencias parciales de cadenas o acepte el origen opaco `"null"` junto con `Access-Control-Allow-Credentials: true` concede permisos de lectura autenticada a dominios no autorizados.

=== Fundamento Teórico

Definimos la lista blanca estática del servidor como un conjunto finito de tuplas de origen canónicas, excluyendo explícitamente todo origen opaco:

$ cal(A)_"allow" subset.eq (cal(S)_"scheme" times cal(H)_"host" times cal(P)_"port") without {bot_"opaque"} $

Ante una petición entrante portadora de la cabecera `Origin` con valor normalizado $O_"req"$, la política de autorización de lectura autenticada del servidor FastAPI debe evaluarse exclusivamente mediante pertenencia exacta al conjunto:

$ "autorizarCORS"(O_"req") <==> (O_"req" != bot_"opaque") and (O_"req" in cal(A)_"allow") $

Esta definición revela tres errores clásicos demostrables formalmente:

1. *Reflexión incondicional de `Origin`*: devolver `Access-Control-Allow-Origin:` igual a $O_"req"$ con `Access-Control-Allow-Credentials: true` convierte $cal(A)_"allow"$ en el universo completo de orígenes web, anulando el aislamiento SOP de lectura.
2. *Emparejamiento por prefijo, sufijo o expresión regular sin anclas*: validar mediante `origin.startswith("https://app.ejemplo")` o expresiones regulares sin delimitación estricta de inicio y fin permite que un dominio ajeno que contenga esa subcadena satisfaga erróneamente la comprobación aunque $O_"req" in.not cal(A)_"allow"$.
3. *Aceptación de `"null"`*: debido a la no reflexividad del origen opaco ($bot_"opaque"^((1)) tilde.op_"SOP" bot_"opaque"^((2))$ es falso), incluir `"null"` en $cal(A)_"allow"$ otorga confianza a documentos aislados en `<iframe>` con atributo `sandbox` o esquemas `data:` generados desde cualquier sitio.

Además, el estándar Fetch prohíbe combinar el comodín `Access-Control-Allow-Origin: *` con `Access-Control-Allow-Credentials: true`, obligando al servidor a emitir un único origen específico por respuesta. Como consecuencia directa, la representación HTTP depende del valor de la cabecera de petición `Origin`. En presencia de proxies inversos o CDNs, si el servidor omite `Vary: Origin`, la clave de caché compartida se reduce a la URI $k_"cache" = "URI"$ en lugar de $k_"cache" = ("URI", O_"req")$, provocando incoherencias o entrega de cabeceras CORS de un origen hacia respuestas servidas a otro origen.

=== Fronteras de Confianza

En este escenario, una API FastAPI expone datos de sesión a una aplicación web de un subdominio confiable dentro del entorno controlado, con una capa intermedia de proxy caché. El middleware CORS evalúa tanto las solicitudes simples como las verificaciones previas (_preflight_ `OPTIONS`), emitiendo `Vary: Origin` en todas las respuestas para garantizar el particionamiento correcto en cachés compartidas.

#diagram-frame(caption: [Negociación CORS estricta con lista blanca exacta y particionamiento de caché `Vary: Origin` en FastAPI.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), text(size: 8pt)[*Motor Fetch del Navegador*\ Envía `Origin` y `OPTIONS`], fill: rgb("#f3f6fb"), stroke: 0.7pt + rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8pt)[*Proxy / Caché HTTP*\ Clave `("URI", Origin)`], fill: rgb("#f2f8fa"), stroke: 0.7pt + rgb("#155e75"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8pt)[*Middleware FastAPI*\ Valida $O_"req" in cal(A)_"allow"$], fill: rgb("#f3f9f5"), stroke: 0.7pt + rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    node((0, 1), text(size: 8pt)[*Origen No Autorizado*\ o `"Origin: null"`], fill: rgb("#fbf4f6"), stroke: 0.7pt + rgb("#881337"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8pt)[*Respuesta Sin ACAO*\ + `Vary: Origin`], fill: rgb("#fcf6f3"), stroke: 0.7pt + rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "<->", text(size: 7.5pt)[Cabeceras\ CORS], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", text(size: 7.5pt)[`Vary: Origin`], label-side: top, label-sep: 4pt),
    edge((0, 1), (2, 0), "->", text(size: 7.5pt)[`Origin`\ externo], label-side: left, label-sep: 4pt),
    edge((2, 0), (2, 1), "->", text(size: 7.5pt)[Sin\ permiso], label-side: right, label-sep: 4pt),
  )
]

#callout(kind: "azul", title: "Separación Conceptual entre CORS y Anti-CSRF")[
  CORS restringe qué orígenes pueden *leer* el cuerpo de una respuesta vía JavaScript (`fetch` o `XMLHttpRequest`), pero no detiene por sí solo una petición simple `POST` de formulario HTML cuyo cuerpo se envía sin verificación previa `OPTIONS`. Por ello, las APIs autenticadas por cookies requieren tanto una lista blanca CORS exacta como protección anti-CSRF en mutaciones de estado.
]

=== Diagnóstico del Defecto

El siguiente antipatrón muestra una implementación manual defectuosa en FastAPI que refleja dinámicamente cualquier cabecera `Origin` que contenga un prefijo esperado o sea igual a `"null"`, habilita credenciales y omite `Vary: Origin`.

#code-block(title: "Antipatrón de reflexión insegura de Origin y ausencia de Vary en FastAPI", lang: "python", ```python
# api_vulnerable.py (FastAPI - análisis de causa raíz)
from fastapi import FastAPI, Request

app = FastAPI()

@app.middleware("http")
async def cors_inseguro(request: Request, call_next):
    response = await call_next(request)
    origin = request.headers.get("origin")
    # Defecto 1: prefijo manipulable y aceptación del origen opaco "null"
    if origin and (origin == "null" or origin.startswith("https://portal.192.168.1.50")):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        # Defecto 2: omisión de Vary: Origin ante cachés compartidas
    return response
```)

=== Verificación de Invariantes

La suite defensiva en `pytest` valida con `TestClient` que únicamente el origen exacto perteneciente a la lista blanca reciba `Access-Control-Allow-Origin` y `Access-Control-Allow-Credentials: true`, que los dominios con prefijo similar y `"Origin: null"` queden sin cabecera de autorización, y que `Vary: Origin` esté presente de forma invariante.

#code-block(title: "Pruebas defensivas de negociación CORS estricta y cabecera Vary (Pytest)", lang: "python", ```python
from fastapi.testclient import TestClient
from app.api import app

client = TestClient(app)

def test_permite_origen_exacto_de_lista_blanca():
    origen_valido = "https://portal.lab.local"
    res = client.get("/api/v1/perfil", headers={"Origin": origen_valido})
    assert res.status_code == 200
    assert res.headers.get("access-control-allow-origin") == origen_valido
    assert res.headers.get("access-control-allow-credentials") == "true"
    assert "Origin" in res.headers.get("vary", "")

def test_rechaza_origen_opaco_null_y_dominios_con_prefijo_similar():
    origenes_no_autorizados = [
        "null",
        "https://portal.lab.local.externo.test",
        "http://portal.lab.local",
        "https://otro.lab.local",
    ]
    for origen in origenes_no_autorizados:
        res = client.get("/api/v1/perfil", headers={"Origin": origen})
        assert "access-control-allow-origin" not in res.headers
        assert "access-control-allow-credentials" not in res.headers
        assert "Origin" in res.headers.get("vary", "")

def test_preflight_options_restringe_metodos_y_cabeceras():
    res = client.options(
        "/api/v1/perfil",
        headers={
            "Origin": "https://portal.lab.local",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert res.status_code == 204
    assert res.headers.get("access-control-allow-origin") == "https://portal.lab.local"
    assert "GET" in res.headers.get("access-control-allow-methods", "")
    assert "Origin" in res.headers.get("vary", "")
```)

=== Remediación

La remediación sustituye la comprobación por prefijo por un conjunto inmutable `frozenset` de orígenes normalizados, rechaza explícitamente `"null"`, maneja peticiones *preflight* `OPTIONS` con métodos y cabeceras acotadas (`Access-Control-Max-Age`), y preserva `Vary: Origin` en cada respuesta HTTP sin sobrescribir directivas `Vary` preexistentes.

#code-block(title: "Parche defensivo de allowlist CORS exacta y Vary: Origin en FastAPI", lang: "diff", ```diff
--- a/app/api.py
+++ b/app/api.py
@@ -1,14 +1,52 @@
-from fastapi import FastAPI, Request
+from fastapi import FastAPI, Request, Response
 
 app = FastAPI()
 
+ALLOWED_ORIGINS = frozenset({
+    "https://portal.lab.local",
+    "https://admin.lab.local:8443",
+})
+ALLOWED_METHODS = "GET, POST, PUT, DELETE"
+ALLOWED_HEADERS = "Content-Type, X-CSRF-Token"
+
+def _append_vary_origin(response: Response) -> None:
+    existing = response.headers.get("Vary", "")
+    tokens = [t.strip() for t in existing.split(",") if t.strip()]
+    if "Origin" not in tokens:
+        tokens.append("Origin")
+        response.headers["Vary"] = ", ".join(tokens)
+
 @app.middleware("http")
-async def cors_inseguro(request: Request, call_next):
+async def strict_cors_middleware(request: Request, call_next):
+    origin = request.headers.get("origin")
+    origin_allowed = bool(origin and origin != "null" and origin in ALLOWED_ORIGINS)
+
+    if request.method == "OPTIONS" and "access-control-request-method" in request.headers:
+        preflight = Response(status_code=204 if origin_allowed else 403)
+        _append_vary_origin(preflight)
+        if origin_allowed:
+            preflight.headers["Access-Control-Allow-Origin"] = origin
+            preflight.headers["Access-Control-Allow-Credentials"] = "true"
+            preflight.headers["Access-Control-Allow-Methods"] = ALLOWED_METHODS
+            preflight.headers["Access-Control-Allow-Headers"] = ALLOWED_HEADERS
+            preflight.headers["Access-Control-Max-Age"] = "600"
+        return preflight
+
     response = await call_next(request)
-    origin = request.headers.get("origin")
-    if origin and (origin == "null" or origin.startswith("https://portal.192.168.1.50")):
+    _append_vary_origin(response)
+    if origin_allowed:
         response.headers["Access-Control-Allow-Origin"] = origin
         response.headers["Access-Control-Allow-Credentials"] = "true"
     return response
```)

#callout(kind: "verde", title: "Verificación de Controles CORS")[
  El uso de `frozenset` con igualdad exacta elimina errores de prefijos y expresiones regulares, descarta incondicionalmente el origen opaco `"null"` y mantiene la coherencia de proxies intermediarios mediante `Vary: Origin`. Para despliegues estándar en FastAPI, también es posible emplear `CORSMiddleware` pasando exclusivamente la lista explícita en `allow_origins` y evitando `allow_origin_regex` salvo estricta necesidad auditada.
]


== Integridad de Prototipos en ECMAScript

El quinto bloque defensivo aborda la integridad estructural del modelo de objetos en JavaScript y Node.js con Express. A diferencia de los lenguajes con diccionarios separados de los atributos de clase, en ECMAScript los objetos literales `{}` comparten espacio de nombres entre las claves de datos proporcionadas por el usuario y las propiedades heredadas a través de la cadena `[[Prototype]]`. Cuando una rutina de fusión recursiva o asignación dinámica recorre claves de un objeto JSON sin filtrar ni validar propiedades propias, es posible alterar `"Object.prototype"` y propagar valores inesperados hacia objetos no relacionados en toda la instancia del proceso.

=== Fundamento Teórico

Retomando el grafo dirigido de herencia $G_"proto" = (cal(V), cal(E))$ introducido al inicio del capítulo, definimos el conjunto de claves reservadas de resolución de prototipos como:

$ cal(K)_"banned" = {"__proto__", "constructor", "prototype"} $

Sea $mu(T, S)$ una operación recursiva de fusión que copia propiedades de un objeto fuente no confiable $S$ (procedente de `JSON.parse`) hacia un objeto destino $T$. Para preservar la invariante de inmutabilidad del prototipo global `"Object.prototype"`, toda operación $mu_"safe"(T, S)$ debe satisfacer simultáneamente tres condiciones sobre cada clave $k$ y cada nivel de recursión:

$ forall k in "ownKeys"(S) : quad (k in.not cal(K)_"banned") and (k in cal(K)_"allow") and ("Object.hasOwn"(S, k)) $

donde $cal(K)_"allow"$ representa el esquema explícito de propiedades admitidas por el modelo de dominio. Cuando una estructura de datos necesita actuar como diccionario arbitrario clave-valor definido por el usuario, resulta más robusto romper por construcción el enlace hacia `"Object.prototype"` mediante un diccionario de prototipo nulo $d = "Object.create"("null")$, que cumple $pi(d) = "null"$. Sobre $d$, la función de lectura `"Get"` degenera en acceso estricto a propiedades propias:

$ "Get"(d, a) = cases(
  d[a] & "si" a in "ownKeys"(d),
  "undefined" & "en otro caso"
) $

De forma aún más limpia, la estructura estándar `Map` de ECMAScript separa por completo las entradas almacenadas (`map.get(k)`, `map.set(k, v)`) del espacio de propiedades y prototipos del objeto contenedor, eliminando la ambigüedad entre claves de datos y métodos heredados como `toString`, `valueOf` o `constructor`.

=== Fronteras de Confianza

En el servicio Express analizado, las preferencias de usuario ingresan como documentos JSON mediante `express.json()`. La frontera de confianza se establece inmediatamente en la deserialización y validación de esquema: un analizador estricto rechaza cualquier clave reservada de $cal(K)_"banned"$, filtra las propiedades mediante una lista blanca de esquema y almacena diccionarios dinámicos en objetos con `Object.create(null)` o instancias de `Map`.

#diagram-frame(caption: [Aislamiento de la cadena `[[Prototype]]` en Express mediante validación de esquema, `Object.create(null)` y `Map`.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), text(size: 8pt)[*Cuerpo JSON HTTP*\ Claves arbitrarias $S$], fill: rgb("#fcf6f3"), stroke: 0.7pt + rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8pt)[*Validador Express*\ Rechaza $cal(K)_"banned"$\ + `Object.hasOwn`], fill: rgb("#f3f6fb"), stroke: 0.7pt + rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8pt)[*Almacén Aislado*\ `Object.create(null)`\ o instancia `Map`], fill: rgb("#f3f9f5"), stroke: 0.7pt + rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8pt)[*Rechazo Temprano*\ HTTP `400 Bad Request`], fill: rgb("#fbf4f6"), stroke: 0.7pt + rgb("#881337"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8pt)[*`Object.prototype`*\ Intacto e inmutable], fill: rgb("#f6f4fb"), stroke: 0.7pt + rgb("#4c1d95"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", text(size: 7.5pt)[JSON\ parseado], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", text(size: 7.5pt)[Claves\ $cal(K)_"allow"$], label-side: top, label-sep: 4pt),
    edge((1, 0), (1, 1), "->", text(size: 7.5pt)[$k in cal(K)_"banned"$], label-side: right, label-sep: 4pt),
    edge((2, 0), (2, 1), "--", text(size: 7.5pt)[$pi(d) = "null"$], label-side: right, label-sep: 4pt),
  )
]

#callout(kind: "naranja", title: "Endurecimiento Adicional del Runtime Node.js")[
  En servicios Node.js en producción, el indicador de arranque `--disable-proto=throw` deshabilita el descriptor heredado `Object.prototype.__proto__` a nivel del motor V8, lanzando un `TypeError` si alguna biblioteca de terceros intenta acceder a él. Sin embargo, esta opción no bloquea la ruta `constructor.prototype`, por lo que sigue siendo indispensable validar claves y usar `Map` o `Object.create(null)`.
]

=== Diagnóstico del Defecto

El siguiente antipatrón muestra una función `mergeConfig` recursiva que recorre `for (const key in source)` sin restringir claves reservadas ni verificar `Object.hasOwn`, operando sobre objetos literales `{}` cuyas búsquedas posteriores consultan propiedades potencialmente heredadas.

#code-block(title: "Antipatrón de fusión recursiva sin aislamiento de prototipos (Node.js/Express)", lang: "javascript", ```javascript
// config-vulnerable.js (análisis de causa raíz)
function mergeConfig(target, source) {
  for (const key in source) {
    // Defecto 1: no filtra "__proto__", "constructor" ni "prototype"
    // Defecto 2: recorre claves heredadas al omitir Object.hasOwn(source, key)
    if (source[key] && typeof source[key] === "object" && !Array.isArray(source[key])) {
      if (!target[key]) {
        target[key] = {};
      }
      mergeConfig(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

app.put("/api/preferencias", (req, res) => {
  const preferencias = { tema: "claro", idioma: "es" };
  mergeConfig(preferencias, req.body);
  // Defecto 3: lectura sobre objeto plano sensible a propiedades heredadas
  res.json({ preferencias, modoAvanzado: Boolean(preferencias.modoAvanzado) });
});
```)

=== Verificación de Invariantes

La suite de pruebas unitarias en `vitest` comprueba que el envío de documentos JSON con claves reservadas (`__proto__`, `constructor`, `prototype`) es rechazado con HTTP `400`, que `"Object.prototype"` permanece intacto tras la solicitud y que la estructura interna devuelta posee prototipo nulo o reside en un `Map`.

#code-block(title: "Pruebas defensivas de aislamiento de prototipos y validación de claves JSON (Vitest)", lang: "javascript", ```javascript
import { describe, it, expect } from "vitest";
import request from "supertest";
import { createApp, mergeSafePrefs } from "../src/config-server.js";

describe("Aislamiento de la cadena de prototipos", () => {
  it("rechaza claves reservadas en JSON y mantiene Object.prototype intacto", async () => {
    const app = createApp();
    const jsonConClaveReservada = '{"__proto__":{"propiedadPrueba":true},"tema":"oscuro"}';

    const res = await request(app)
      .put("/api/preferencias")
      .set("Content-Type", "application/json")
      .send(jsonConClaveReservada);

    expect(res.status).toBe(400);
    expect(Object.hasOwn(Object.prototype, "propiedadPrueba")).toBe(false);
    expect(({}).propiedadPrueba).toBeUndefined();
  });

  it("construye diccionarios con prototipo nulo y acepta solo claves permitidas", () => {
    const entrada = JSON.parse('{"tema":"oscuro","idioma":"qu","extraNoPermitida":"x"}');
    const resultado = mergeSafePrefs(entrada);

    expect(Object.getPrototypeOf(resultado)).toBeNull();
    expect(resultado.tema).toBe("oscuro");
    expect(resultado.idioma).toBe("qu");
    expect("extraNoPermitida" in resultado).toBe(false);
  });
});
```)

=== Remediación

El parche defensivo introduce un conjunto de claves prohibidas (`FORBIDDEN_KEYS`), una lista blanca estricta de preferencias permitidas (`ALLOWED_PREF_KEYS`), inspección previa del árbol JSON recibido para rechazar claves reservadas con código `400`, construcción de resultados sobre `Object.create(null)` y persistencia en `Map` indexado por usuario.

#code-block(title: "Parche defensivo de aislamiento de prototipos en Express", lang: "diff", ```diff
--- a/src/config-server.js
+++ b/src/config-server.js
@@ -1,22 +1,59 @@
-function mergeConfig(target, source) {
-  for (const key in source) {
-    if (source[key] && typeof source[key] === "object" && !Array.isArray(source[key])) {
-      if (!target[key]) {
-        target[key] = {};
-      }
-      mergeConfig(target[key], source[key]);
-    } else {
-      target[key] = source[key];
+import express from "express";
+
+const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
+const ALLOWED_PREF_KEYS = new Set(["tema", "idioma", "zonaHoraria"]);
+const userPrefsStore = new Map();
+
+function containsForbiddenKey(node) {
+  if (!node || typeof node !== "object") {
+    return false;
+  }
+  if (Array.isArray(node)) {
+    return node.some(containsForbiddenKey);
+  }
+  for (const key of Object.keys(node)) {
+    if (FORBIDDEN_KEYS.has(key) || containsForbiddenKey(node[key])) {
+      return true;
     }
   }
-  return target;
+  return false;
 }
 
-app.put("/api/preferencias", (req, res) => {
-  const preferencias = { tema: "claro", idioma: "es" };
-  mergeConfig(preferencias, req.body);
-  res.json({ preferencias, modoAvanzado: Boolean(preferencias.modoAvanzado) });
-});
+export function mergeSafePrefs(source) {
+  const safePrefs = Object.assign(Object.create(null), {
+    tema: "claro",
+    idioma: "es",
+    zonaHoraria: "UTC",
+  });
+  if (!source || typeof source !== "object" || Array.isArray(source)) {
+    return safePrefs;
+  }
+  for (const key of Object.keys(source)) {
+    if (FORBIDDEN_KEYS.has(key) || !ALLOWED_PREF_KEYS.has(key)) {
+      continue;
+    }
+    if (Object.hasOwn(source, key) && typeof source[key] === "string") {
+      safePrefs[key] = source[key];
+    }
+  }
+  return safePrefs;
+}
+
+export function createApp() {
+  const app = express();
+  app.use(express.json({ limit: "16kb" }));
+
+  app.put("/api/preferencias", (req, res) => {
+    if (!req.body || typeof req.body !== "object" || containsForbiddenKey(req.body)) {
+      return res.status(400).json({ error: "claves de configuracion no permitidas" });
+    }
+    const userId = String(req.headers["x-user-id"] || "anonimo");
+    const preferencias = mergeSafePrefs(req.body);
+    userPrefsStore.set(userId, preferencias);
+    return res.status(200).json({
+      preferencias: Object.fromEntries(Object.entries(preferencias)),
+      modoAvanzado: Object.hasOwn(preferencias, "modoAvanzado") && Boolean(preferencias.modoAvanzado),
+    });
+  });
+  return app;
+}
```)

#callout(kind: "verde", title: "Cierre Defensivo del Capítulo VI (Llanthu)")[
  En conjunto, estos cinco controles establecen una arquitectura integral de aislamiento del cliente: codificación contextual en salida SSR con cookies `HttpOnly`, sumideros DOM inertes reforzados por *Trusted Types* y CSP con nonces de 128 bits, tokens anti-CSRF vinculados por HMAC a la sesión junto a `SameSite`, listas blancas CORS exactas con `Vary: Origin` y diccionarios desconectados de la cadena `[[Prototype]]`. Cada control se verifica de forma automatizada en integración continua mediante pruebas unitarias deterministas.
]
