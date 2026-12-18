#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "VII",
  quechua: "Yaykuy",
  quechua-meaning: "Ingreso mediado al interior del sistema",
  title: "Fronteras de Ejecución en Servidor",
  summary: "Fundamentos formales y patrones defensivos frente a vulnerabilidades en las fronteras de ejecución del servidor: invocación vectorial de procesos, canonicalización POSIX de rutas, validación estructural de artefactos cargados, aislamiento de egresos de red, separación entre datos y plantillas, deserialización declarativa y consistencia gramatical entre proxies inversos y servidores de aplicación.",
  accent: rgb("#9a3412"),
)

== Fronteras de Ejecución en el Servidor

En el léxico quechua, _Yaykuy_ denota el acto de ingresar o cruzar un umbral hacia un recinto interior. En arquitectura backend segura, ese umbral corresponde a las *fronteras de ejecución y traducción sintáctica* donde una entrada proveniente de un cliente atraviesa intérpretes de sistema operativo, sistemas de archivos, clientes HTTP internos, motores de plantillas, analizadores XML, deserializadores de grafos de objetos y cadenas de proxies inversos. A diferencia de los defectos confinados al navegador o a la capa de lógica de autorización, las fallas en estas fronteras transforman datos no confiables en instrucciones ejecutables, rutas fuera del dominio permitido, solicitudes hacia la red privada interna o interpretaciones divergentes de un mismo flujo de bytes.

La causa raíz compartida por estas siete familias de defectos no es la ausencia de filtros ad hoc sobre cadenas de texto, sino la *violación de un invariante de separación entre plano de control y plano de datos*, agravada por discrepancias entre múltiples parsers que operan secuencialmente sobre la misma representación. Cuando un servicio concatena argumentos antes de delegarlos a un intérprete de comandos, confía en la forma léxica de una ruta antes de resolver enlaces simbólicos, confunde encabezados de encuadre HTTP o evalúa estructuras de datos como código, abandona la garantía formal de que la semántica observada por el validador coincide con la semántica ejecutada por el subsistema destino.

=== Modelos Formales de las Fronteras del Servidor

Para diseñar controles verificables mediante pruebas automatizadas y contratos arquitectónicos, modelamos matemáticamente cuatro invariantes fundamentales que articulan todo el capítulo.

*1. Invocación vectorial frente a mediación por shell.* Sea $Sigma$ el alfabeto de caracteres, $P$ el conjunto de binarios autorizados en rutas absolutas y $A_p subset.eq Sigma^*$ el lenguaje regular de argumentos válidos para el binario $p in P$. Una invocación segura vía `execve` modela la llamada al núcleo como una tupla estructurada sin etapa de re-análisis léxico:

$ "exec"_"vec"(p, [a_1, a_2, dots, a_k]) : quad p in P and forall i in {1, dots, k}, quad a_i in A_p $

Por el contrario, la mediación por un intérprete de comandos (`sh -c`) introduce una función de composición $phi_"sh" : Sigma^* -> T_"AST"$ que convierte una cadena concatenada $s = p plus.o " " plus.o a_1 plus.o dots plus.o a_k$ en un árbol sintáctico arbitrario de tuberías, redirecciones y sustituciones. La eliminación estructural del riesgo exige suprimir $phi_"sh"$ del grafo de ejecución y restringir cada elemento del vector `argv` al conjunto $A_p$.

*2. Canonicalización POSIX y confinamiento de prefijo.* Sea $B$ el directorio raíz de almacenamiento ya resuelto en su forma canónica física y $r in Sigma^*$ un identificador de recurso solicitado. Definimos el operador de resolución física del sistema de archivos como $rho : Sigma^* -> "Path"_"real" union {bot}$, el cual colapsa segmentos relativos, elimina separadores redundantes y expande todos los enlaces simbólicos hasta alcanzar el inodo final. Un acceso a archivo satisface el *invariante de confinamiento de prefijo* si y solo si:

$ "permitido"(B, r) <==> rho(B) != bot and rho("join"(rho(B), r)) = p_"real" != bot and "prefix"(rho(B), p_"real") $

donde la relación $"prefix"(b, p)$ se verifica exclusivamente sobre componentes de ruta discretos (nunca por simple comparación de subcadenas), es decir, $p = b$ o $p$ comienza con $b$ seguido inmediatamente del separador nativo de directorios.

*3. Aislamiento de espacios de direccionamiento en peticiones salientes.* Sea $U$ una URL suministrada a un módulo que realiza consultas HTTP desde el servidor, $"host"(U)$ su componente de autoridad y $"DNS"("host"(U)) subset.eq "IP"_"v4" union "IP"_"v6"$ el conjunto de direcciones IP resueltas justo antes de abrir el descriptor de socket. Denotemos por $R_"priv"$ la unión de los bloques no enrutables públicamente: bucle local (`127.0.0.0/8`, `::1/128`), redes privadas RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), enlace local y metadatos de nube (`169.254.0.0/16`, `fe80::/10`), direcciones no especificadas (`0.0.0.0/8`, `::/128`) y direcciones IPv4 mapeadas en IPv6 (`::ffff:0:0/96`). La política de egreso seguro impone:

$ "egreso"_"valido"(U) <==> "esquema"(U) in {"https"} and "DNS"("host"(U)) != emptyset and ("DNS"("host"(U)) inter R_"priv" = emptyset) $

Para impedir cambios de resolución entre la verificación y la conexión (_DNS rebinding_ o condición TOCTOU), la dirección $d in "DNS"("host"(U))$ validada debe fijarse directamente en el socket conectado y verificarse nuevamente ante cada redirección HTTP.

*4. Consistencia gramatical en cadenas de proxies HTTP.* Considérese una cadena compuesta por un proxy inverso $M_"proxy"$ y un servidor de aplicaciones $M_"back"$, cada uno implementando una función de segmentación $delta_i : B^* -> (H times B^*)^*$ que descompone un flujo TCP de bytes $W in B^*$ en una secuencia de mensajes HTTP $(h_j, b_j)$. Existe *consistencia de encuadre* si ambos parsers producen exactamente la misma partición del flujo:

$ forall W in B^* : quad delta_"proxy"(W) = delta_"back"(W) $

La desincronización ocurre cuando un mensaje contiene declaraciones de longitud ambiguas —por ejemplo, coexistencia de `Content-Length` (`"CL"`) y `Transfer-Encoding` (`"TE"`), encabezados duplicados u ofuscados— de modo que $|delta_"proxy"(W)| != |delta_"back"(W)|$ o los límites de cuerpo difieren. La defensa determinista impone la normalización estricta conforme a RFC 9110 y RFC 9112: rechazar con estado `400 Bad Request` todo mensaje que presente ambigüedad gramatical y utilizar HTTP/2 extremo a extremo o reescritura canónica sin reutilización insegura de conexiones.

#diagram-frame(
  caption: [Cadena de fronteras de traducción en el servidor: cada subsistema exige un validador de invariantes antes de cruzar el umbral de ejecución o red.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Proxy Inverso* \ Normalización HTTP], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#EEF4FB"), inset: 7pt, corner-radius: 3pt),
    node((1, 0), [*Aplicación Backend* \ Esquemas y Políticas], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#F3F0FA"), inset: 7pt, corner-radius: 3pt),
    node((2, 0), [*Núcleo y Red Interna* \ `execve`, POSIX, DNS], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#EDF7F2"), inset: 7pt, corner-radius: 3pt),
    node((0, 1), [*Invariante de Encuadre* \ `delta_proxy = delta_back`], shape: rect, stroke: 0.6pt + luma(130), fill: luma(248), inset: 6pt, corner-radius: 3pt),
    node((1, 1), [*Separación Datos/Código* \ Plantillas, XML, JSON], shape: rect, stroke: 0.6pt + luma(130), fill: luma(248), inset: 6pt, corner-radius: 3pt),
    node((2, 1), [*Confinamiento Físico* \ Prefijo, UUID, RFC 1918], shape: rect, stroke: 0.6pt + luma(130), fill: luma(248), inset: 6pt, corner-radius: 3pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[Flujo\ canónico], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[Llamada\ tipada], label-side: top, label-sep: 4pt),
    edge((0, 0), (0, 1), "--"),
    edge((1, 0), (1, 1), "--"),
    edge((2, 0), (2, 1), "--"),
  )
]

=== Mapa Comparativo de Superficies y Controles

La siguiente tabla sintetiza las siete fronteras analizadas en este capítulo, vinculando el vector de riesgo estructural con el mecanismo de ingeniería defensiva correspondiente.

#figure(
  table(
    columns: (auto, 1fr, 1fr),
    inset: 6pt,
    align: left,
    stroke: 0.5pt + luma(180),
    fill: (_, y) => if y == 0 { luma(240) },
    [*Frontera de Ejecución*], [*Antipatrón de Causa Raíz*], [*Invariante Defensivo*],
    [Subprocesos del SO (FastAPI)], [Interpolación en `shell=True`], [Vector `execve` (`shell=False`) + lista blanca],
    [Sistema de archivos (Express)], [Concatenación directa de rutas], [`path.resolve` + `fs.realpathSync` + prefijo],
    [Ingesta de archivos (Flask/Nginx)], [Extensión confiable y guardado en webroot], [Cabeceras mágicas + UUID + almacén aislado],
    [Cliente HTTP saliente (FastAPI)], [URL arbitraria hacia red interna/Redis], [Validación DNS en socket + bloqueo RFC 1918],
    [Motor de plantillas (Jinja2/Flask)], [Compilación dinámica de entrada de usuario], [Plantillas estáticas + `SandboxedEnvironment`],
    [Parsers XML y serializadores], [DTD/entidades externas y `pickle`], [`defusedxml` + esquemas declarativos Pydantic],
    [Proxy inverso y backend HTTP], [Ambigüedad `Content-Length` / `Transfer-Encoding`], [Rechazo estricto RFC 9112 y HTTP/2 coherente],
  ),
  caption: [Resumen de fronteras de ejecución en servidor, causas raíz y controles arquitectónicos del Capítulo V.],
)

#callout(kind: "azul", title: "Principio Rector del Capítulo")[
  Toda frontera del servidor debe aplicar validación *positiva* (listas blancas, tipos estrictos y formas canónicas) *después* de completar la decodificación y *antes* de entregar el valor a un subsistema con privilegios de ejecución, almacenamiento o enrutamiento. Las listas negras basadas en expresiones regulares fracasan sistemáticamente frente a equivalencias sintácticas y diferencias entre analizadores.
]

== Ejecución Aislada de Subprocesos

En numerosos servicios backend resulta necesario delegar tareas especializadas a utilidades del sistema operativo —diagnóstico de conectividad, conversión de formatos multimedia o generación de firmas criptográficas— mediante la creación de subprocesos. En este caso de estudio se examina un servicio FastAPI en Python que expone una operación de diagnóstico de red sobre un dominio objetivo. Cuando dicha delegación atraviesa un intérprete de comandos del sistema (`shell=True`), cualquier carácter de control presente en la entrada del cliente altera la gramática del comando ejecutado.

=== Fundamento Teórico

En sistemas POSIX, el núcleo crea un proceso hijo mediante `fork` (o `posix_spawn`) y reemplaza su imagen de memoria mediante la llamada al sistema `execve(pathname, argv, envp)`. Esta interfaz recibe un vector de cadenas terminadas en byte nulo donde `argv[0]` identifica el ejecutable y `argv[1..k]` pasan directamente al espacio de usuario del proceso hijo sin interpretación intermedia. Formalmente, el espacio de ejecuciones seguras queda acotado al producto cartesiano entre un catálogo finito de binarios aprobados $P$ y sus dominios de argumentos validados:

$ E_"seguro" = union.big_(p in P) ( {p} times A_(p,1) times A_(p,2) times dots times A_(p,k_p) ) $

Adicionalmente, el control de argumentos exige distinguir entre *parámetros posicionales* y *banderas de opción* (argumentos que inician con `-` o `--`). Incluso sin intérprete de comandos, un parámetro posicional no validado que comience por `-` puede ser interpretado por el binario destino como una bandera inesperada (_argument injection_). Por ello, toda posición de argumento de datos $a_i$ debe satisfacer simultáneamente la pertenencia al lenguaje regular permitido y la exclusión del prefijo de opción, o bien ubicarse tras el separador POSIX `--`:

$ a_i in L_"host" and not "starts_with"(a_i, "-") $

donde $L_"host"$ se define por el subconjunto de etiquetas DNS válidas conforme a RFC 1123: cadenas ASCII alfanuméricas con guiones internos, longitud total menor o igual a 253 octetos y etiquetas de entre 1 y 63 caracteres. Finalmente, la ejecución debe imponer cotas estrictas de recursos $(T_"max", M_"max")$ sobre el tiempo de espera y el tamaño de salida capturada para prevenir el agotamiento de hilos de trabajo.

=== Fronteras de Confianza

La frontera crítica separa la capa HTTP de FastAPI del plano de procesos del sistema operativo. Introducir un intérprete `/bin/sh` entre el controlador Python y el binario de red duplica innecesariamente la superficie de análisis léxico. La arquitectura endurecida elimina el intérprete intermedio, valida la entrada mediante un esquema Pydantic con expresión regular anclada y despacha un vector explícito hacia una ruta absoluta inmutable del ejecutable.

#diagram-frame(
  caption: [Arquitectura de invocación vectorial: la eliminación de la capa shell y la validación por lista blanca impiden la reinterpretación sintáctica de argumentos.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*API FastAPI* \ Esquema Pydantic], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#EEF4FB"), inset: 7pt, corner-radius: 3pt),
    node((1, 0), [*Validador `L_host`* \ Lista Blanca + `--`], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#F3F0FA"), inset: 7pt, corner-radius: 3pt),
    node((2, 0), [*Núcleo `execve`* \ `shell=False`], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#EDF7F2"), inset: 7pt, corner-radius: 3pt),
    node((1, 1), [*Rechazo `422`* \ Entrada fuera de dominio], shape: rect, stroke: 0.6pt + rgb("#B91C1C"), fill: rgb("#FEF2F2"), inset: 6pt, corner-radius: 3pt),
    node((2, 1), [*Cuotas de Ejecución* \ `timeout=3`, `env` mínimo], shape: rect, stroke: 0.6pt + luma(130), fill: luma(248), inset: 6pt, corner-radius: 3pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[`host`], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[`argv` fijo], label-side: top, label-sep: 4pt),
    edge((1, 0), (1, 1), "->", label: text(size: 7pt)[Inválido], label-side: right, label-sep: 4pt),
    edge((2, 0), (2, 1), "--"),
  )
]

#callout(kind: "naranja", title: "Alternativa Preferente: Bibliotecas Nativas")[
  Antes de invocar un subproceso del sistema operativo, evalúe si la funcionalidad existe en la biblioteca estándar o en dependencias nativas auditadas (por ejemplo, `socket.getaddrinfo` o `dnspython` en lugar de invocar utilidades externas). La ausencia total de creación de subprocesos reduce a cero esta superficie de riesgo.
]

=== Diagnóstico del Defecto

En el siguiente antipatrón representativo, el servicio construye una cadena de comando por interpolación y habilita `shell=True`. Esta combinación permite que operadores de composición del intérprete modifiquen el grafo de ejecución en lugar de tratarse como un argumento literal.

#code-block(
  title: "Antipatrón en FastAPI con mediación por shell",
  lang: "python",
  ```python
  import subprocess
  from fastapi import FastAPI

  app = FastAPI()

  @app.get("/api/v1/diagnostics/ping")
  def ping_host(target: str) -> dict[str, str]:
      # Causa raíz: interpolación directa delegada a /bin/sh
      command = f"ping -c 1 -W 2 {target}"
      result = subprocess.run(
          command,
          shell=True,
          capture_output=True,
          text=True,
      )
      return {"stdout": result.stdout, "returncode": str(result.returncode)}
  ```
)

=== Verificación de Invariantes

Para verificar de manera reproducible el invariante defensivo en integración continua, definimos una batería `pytest` que comprueba tanto el rechazo de entradas sintácticamente inválidas (metacaracteres, espacios o banderas iniciales) como el contrato de llamada estrictamente vectorial (`shell=False`) hacia el módulo `subprocess`.

#code-block(
  title: "Prueba unitaria defensiva de fronteras de subproceso (pytest)",
  lang: "python",
  ```python
  from unittest.mock import patch, MagicMock
  from fastapi.testclient import TestClient
  import pytest
  from app.diagnostics import app

  client = TestClient(app)

  @pytest.mark.parametrize("bad_target", [
      "-I eth0",
      "example.com; status",
      "example.com | tr a A",
      "host\nline",
      "",
  ])
  def test_rejects_non_rfc1123_hostnames(bad_target: str) -> None:
      resp = client.get("/api/v1/diagnostics/ping", params={"target": bad_target})
      assert resp.status_code == 422

  def test_invokes_execve_vector_without_shell() -> None:
      fake_proc = MagicMock(stdout="1 packets transmitted", returncode=0)
      with patch("app.diagnostics.subprocess.run", return_value=fake_proc) as mocked:
          resp = client.get("/api/v1/diagnostics/ping", params={"target": "api.example.org"})
          assert resp.status_code == 200
          args, kwargs = mocked.call_args
          assert isinstance(args[0], list)
          assert args[0][-2:] == ["--", "api.example.org"]
          assert kwargs.get("shell") is False
          assert kwargs.get("timeout") == 3
  ```
)

=== Remediación

El parche arquitectónico sustituye la interpolación por un vector de argumentos inmutable, impone una expresión regular estricta conforme a RFC 1123 mediante `Query`, fija la ruta absoluta del binario (`PING_BIN`), añade el terminador de opciones `--`, desactiva explícitamente el shell (`shell=False`) y limita el entorno y tiempo de espera del subproceso.

#code-block(
  title: "Parche arquitectónico de invocación vectorial segura",
  lang: "diff",
  ```diff
  --- a/app/diagnostics.py
  +++ b/app/diagnostics.py
  @@ -1,17 +1,32 @@
  +import re
   import subprocess
  -from fastapi import FastAPI
  +from fastapi import FastAPI, HTTPException, Query

   app = FastAPI()
  +PING_BIN = "/bin/ping"
  +HOSTNAME_RE = re.compile(
  +    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
  +)

   @app.get("/api/v1/diagnostics/ping")
  -def ping_host(target: str) -> dict[str, str]:
  -    # Causa raíz: interpolación directa delegada a /bin/sh
  -    command = f"ping -c 1 -W 2 {target}"
  -    result = subprocess.run(
  -        command,
  -        shell=True,
  -        capture_output=True,
  -        text=True,
  -    )
  -    return {"stdout": result.stdout, "returncode": str(result.returncode)}
  +def ping_host(
  +    target: str = Query(..., min_length=1, max_length=253, pattern=HOSTNAME_RE.pattern)
  +) -> dict[str, str]:
  +    if target.startswith("-"):
  +        raise HTTPException(status_code=422, detail="Invalid hostname format")
  +    try:
  +        result = subprocess.run(
  +            [PING_BIN, "-c", "1", "-W", "2", "--", target],
  +            shell=False,
  +            capture_output=True,
  +            text=True,
  +            timeout=3,
  +            env={"LC_ALL": "C"},
  +            check=False,
  +        )
  +    except subprocess.TimeoutExpired as exc:
  +        raise HTTPException(status_code=504, detail="Diagnostic timeout") from exc
  +    return {"stdout": result.stdout[:2048], "returncode": str(result.returncode)}
  ```
)

== Canonicalización de Rutas en Disco

Los servicios que entregan reportes, facturas o activos estáticos desde el sistema de archivos del servidor operan bajo una premisa implícita: el recurso entregado debe residir estrictamente dentro de un directorio raíz designado. En este caso de estudio se analiza un servicio Node.js con Express que construye rutas locales a partir de un parámetro de consulta o segmento de ruta. Sin canonicalización física ni comprobación de frontera por componentes, referencias relativas (`..`), codificaciones múltiples o enlaces simbólicos permiten escapar del directorio raíz.

=== Fundamento Teórico

Un sistema de archivos POSIX constituye un grafo dirigido de directorios, archivos regulares y enlaces simbólicos donde cada archivo reside en un inodo único. Dos operaciones distintas participan en la resolución de una ruta solicitada $r$ relativa a una raíz base $B$:

1. *Normalización léxica* (`path.resolve(B, r)`): opera puramente sobre cadenas en memoria, colapsando `.` y `..` sin consultar el núcleo del sistema de archivos. No detecta enlaces simbólicos que apunten fuera de $B$.
2. *Canonicalización física* (`fs.realpathSync(p)`): consulta la tabla de inodos del núcleo siguiendo cada enlace simbólico hasta producir la ruta absoluta única $rho(p)$.

Un error clásico de implementación consiste en comprobar `resolvedPath.startsWith(baseDir)` sin asegurar el separador final de directorio. Si $B =$ `"/srv/uploads"`, entonces una ruta hermana `"/srv/uploads_backup/secret.csv"` satisface el predicado de subcadena inicial pese a encontrarse fuera de $B$. Para garantizar el confinamiento estricto, definimos el prefijo normalizado con separador obligatorio $B_+ = rho(B) plus.o "sep"$ y exigimos:

$ "confinado"(B, r) <==> exists p_"real" = rho("resolve"(rho(B), r)) : quad (p_"real" = rho(B) or "starts_with"(p_"real", B_+)) $

Equivalentemente, en términos de ruta relativa calculada por `path.relative(rho(B), p_real)`, la ruta está confinada si y solo si el resultado no es vacío hacia el padre (`not rel.startsWith("..")`), no es absoluto (`not path.isAbsolute(rel)`) y `rel != ".."`. Además, validar que el descriptor final corresponde a un archivo regular (`stat.isFile()`) evita la lectura accidental de directorios, tuberías FIFO o dispositivos especiales.

=== Fronteras de Confianza

En esta arquitectura, la petición HTTP cruza desde el espacio de nombres lógico de la API hacia el sistema de archivos local. La defensa en profundidad recomienda dos capas complementarias: preferir identificadores opacos (claves en base de datos que mapean a nombres controlados) y, cuando el acceso por nombre de archivo sea inevitable, encapsular la resolución en una función de frontera pura que ejecute `path.resolve`, verifique la contención léxica, resuelva `fs.realpathSync` y revalide la contención física antes de abrir el flujo de lectura.

#diagram-frame(
  caption: [Pipeline de canonicalización POSIX: la doble verificación (léxica y física tras `realpathSync`) neutraliza recorridos relativos y enlaces simbólicos.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Express Route* \ `req.query.file`], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#EEF4FB"), inset: 7pt, corner-radius: 3pt),
    node((1, 0), [*Resolución POSIX* \ `resolve` + `realpathSync`], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#F3F0FA"), inset: 7pt, corner-radius: 3pt),
    node((2, 0), [*Frontera `B + sep`* \ `stat.isFile()`], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#EDF7F2"), inset: 7pt, corner-radius: 3pt),
    node((1, 1), [*HTTP `400` / `403`* \ Fuera de prefijo o nulo], shape: rect, stroke: 0.6pt + rgb("#B91C1C"), fill: rgb("#FEF2F2"), inset: 6pt, corner-radius: 3pt),
    node((2, 1), [*Entrega Segura* \ `fs.createReadStream`], shape: rect, stroke: 0.6pt + rgb("#15803D"), fill: rgb("#F0FDF4"), inset: 6pt, corner-radius: 3pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[Nombre], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[`p_real`], label-side: top, label-sep: 4pt),
    edge((2, 0), (1, 1), "->", label: text(size: 7pt)[Violación], label-side: left, label-sep: 4pt),
    edge((2, 0), (2, 1), "->", label: text(size: 7pt)[Confinado], label-side: right, label-sep: 4pt),
  )
]

#callout(kind: "cian", title: "Trampa del Prefijo Hermano y Nulos Embebidos")[
  Compare siempre contra `baseReal + path.sep` (o utilice `path.relative`) y rechace explícitamente cualquier cadena que contenga el byte nulo `\0`. En sistemas con enlaces simbólicos, omitir `fs.realpathSync` deja abierta una brecha entre la verificación léxica y el inodo efectivamente abierto por el núcleo.
]

=== Diagnóstico del Defecto

El siguiente controlador Express ilustra el antipatrón habitual: concatena el parámetro suministrado por el cliente mediante `path.join` sin comprobar que la ruta resultante permanezca contenida dentro de `STORAGE_DIR`.

#code-block(
  title: "Antipatrón en Express sin verificación de confinamiento",
  lang: "javascript",
  ```javascript
  const express = require("express");
  const path = require("path");
  const fs = require("fs");

  const app = express();
  const STORAGE_DIR = "/srv/pukara/documents";

  app.get("/api/v1/documents", (req, res) => {
    const requested = String(req.query.name || "");
    // Causa raíz: path.join normaliza segmentos '..' hacia directorios superiores
    const filePath = path.join(STORAGE_DIR, requested);
    if (!fs.existsSync(filePath)) {
      return res.status(404).json({ error: "Not found" });
    }
    return res.sendFile(filePath);
  });
  ```
)

=== Verificación de Invariantes

Las pruebas unitarias con `jest` validan el módulo de confinamiento frente a rutas válidas, referencias relativas hacia directorios superiores, colisiones de prefijo hermano y enlaces simbólicos que apuntan fuera de la raíz autorizada.

#code-block(
  title: "Pruebas defensivas de canonicalización y frontera POSIX (jest)",
  lang: "javascript",
  ```javascript
  const fs = require("fs");
  const os = require("os");
  const path = require("path");
  const { resolveConfinedPath } = require("../src/pathGuard");

  describe("resolveConfinedPath", () => {
    let baseDir;
    let siblingDir;

    beforeAll(() => {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), "path-guard-"));
      baseDir = path.join(root, "docs");
      siblingDir = path.join(root, "docs_private");
      fs.mkdirSync(baseDir);
      fs.mkdirSync(siblingDir);
      fs.writeFileSync(path.join(baseDir, "report.pdf"), "ok");
      fs.writeFileSync(path.join(siblingDir, "audit.txt"), "restricted");
      fs.symlinkSync(path.join(siblingDir, "audit.txt"), path.join(baseDir, "link.txt"));
    });

    test("permite archivos regulares dentro de la raíz", () => {
      const resolved = resolveConfinedPath(baseDir, "report.pdf");
      expect(resolved).toBe(fs.realpathSync(path.join(baseDir, "report.pdf")));
    });

    test("rechaza recorrido relativo y prefijos hermanos", () => {
      expect(() => resolveConfinedPath(baseDir, "../docs_private/audit.txt")).toThrow();
      expect(() => resolveConfinedPath(baseDir, "report.pdf\0.txt")).toThrow();
    });

    test("rechaza enlaces simbólicos que escapan de la raíz", () => {
      expect(() => resolveConfinedPath(baseDir, "link.txt")).toThrow();
    });
  });
  ```
)

=== Remediación

La remediación introduce la función pura `resolveConfinedPath`, que resuelve canónicamente la raíz base y el destino con `fs.realpathSync`, verifica el confinamiento estricto usando `path.relative` y exige un archivo regular antes de servir el contenido.

#code-block(
  title: "Parche arquitectónico de confinamiento POSIX en Express",
  lang: "diff",
  ```diff
  --- a/src/documents.js
  +++ b/src/documents.js
  @@ -3,15 +3,39 @@ const path = require("path");
   const fs = require("fs");

   const app = express();
  -const STORAGE_DIR = "/srv/pukara/documents";
  +const STORAGE_DIR = fs.realpathSync("/srv/pukara/documents");
  +
  +function resolveConfinedPath(baseDir, untrustedName) {
  +  if (typeof untrustedName !== "string" || untrustedName.length === 0 || untrustedName.includes("\0")) {
  +    throw new Error("INVALID_PATH");
  +  }
  +  const baseReal = fs.realpathSync(baseDir);
  +  const lexicalTarget = path.resolve(baseReal, untrustedName);
  +  const lexicalRel = path.relative(baseReal, lexicalTarget);
  +  if (!lexicalRel || lexicalRel.startsWith("..") || path.isAbsolute(lexicalRel)) {
  +    throw new Error("PATH_OUTSIDE_ROOT");
  +  }
  +  const realTarget = fs.realpathSync(lexicalTarget);
  +  const realRel = path.relative(baseReal, realTarget);
  +  if (!realRel || realRel.startsWith("..") || path.isAbsolute(realRel)) {
  +    throw new Error("SYMLINK_OUTSIDE_ROOT");
  +  }
  +  const stats = fs.statSync(realTarget);
  +  if (!stats.isFile()) {
  +    throw new Error("NOT_A_REGULAR_FILE");
  +  }
  +  return realTarget;
  +}

   app.get("/api/v1/documents", (req, res) => {
     const requested = String(req.query.name || "");
  -  // Causa raíz: path.join normaliza segmentos '..' hacia directorios superiores
  -  const filePath = path.join(STORAGE_DIR, requested);
  -  if (!fs.existsSync(filePath)) {
  -    return res.status(404).json({ error: "Not found" });
  +  try {
  +    const safePath = resolveConfinedPath(STORAGE_DIR, requested);
  +    return res.sendFile(safePath, { dotfiles: "deny" });
  +  } catch (err) {
  +    if (err.code === "ENOENT") {
  +      return res.status(404).json({ error: "Not found" });
  +    }
  +    return res.status(403).json({ error: "Access denied" });
     }
  -  return res.sendFile(filePath);
   });
  ```
)


== Validación de Archivos Cargados

La ingestión de archivos binarios aportados por el cliente constituye una frontera de riesgo crítica cuando el servidor confía en metadatos controlables por el emisor —como la extensión del nombre o el encabezado `Content-Type`— y almacena los bytes sin transformación dentro de un directorio servido o interpretado por el servidor web. El diseño defensivo exige sustituir la inspección superficial por una canalización de *decodificación estructural y re-codificación determinista* acoplada a un almacenamiento completamente desacoplado de la raíz pública.

=== Fundamento Teórico

Sea $B^*$ el conjunto de secuencias finitas de bytes y $M = {"image/png", "image/jpeg", "image/webp"}$ el conjunto de tipos multimedia admitidos. Un archivo enviado por red es una tupla $(n, h, b)$, donde $n in Sigma^*$ es el nombre declarado, $h$ es el tipo MIME del encabezado HTTP y $b in B^*$ es el flujo binario crudo. La seguridad del subsistema no puede definirse como un predicado sobre $(n, h)$, pues ambos pertenecen al plano de datos no confiables.

Definimos la función de firma mágica $"magic"(b)$ que evalúa el prefijo de bytes frente a encabezados canónicos, el decodificador estricto $"dec"_m : B^* -> I_"raw" union {bot}$ que valida la gramática interna del formato $m in M$ (dimensiones, canales y estructura de bloques sin exceder límites de memoria $L_"px"$), y el recodificador canónico $"enc"_m : I_"raw" -> B^*$. El invariante de ingestión segura exige que ningún byte original de $b$ alcance el almacenamiento persistente sin pasar por una reconstrucción completa:

$ "ingesta"_"safe"(b) = "enc"_m("dec"_m(b)) quad <==> quad "magic"(b) = m in M and "dec"_m(b) != bot and |b| <= L_"bytes" $

Adicionalmente, el identificador persistido $k$ se genera desde un espacio uniforme de nombres aleatorios `UUIDv4` ($k in "UUID"_4$) independiente de $n$, y su ruta física $p = "join"(D_"vault", k plus.o "." plus.o "ext"(m))$ satisface $D_"vault" inter D_"webroot" = emptyset$, rompiendo cualquier correspondencia entre el contenido almacenado y la resolución directa de rutas ejecutables.

=== Fronteras de Confianza

En la arquitectura de referencia basada en Nginx y Flask, el proxy inverso impone el límite superior de tamaño de cuerpo (`client_max_body_size`) y sirve los recursos validados desde una ubicación dedicada únicamente como archivos estáticos no ejecutables con encabezados restrictivos (`X-Content-Type-Options: nosniff` y `Content-Security-Policy: default-src 'none'`). La aplicación Flask nunca persiste el archivo subido directamente ni conserva el nombre original; tras validar la firma binaria y reconstruir el mapa de píxeles en memoria, escribe el artefacto recodificado en un volumen aislado (`/var/lib/pukara/media`) fuera de `/srv/www`.

#diagram-frame(
  caption: [Canalización defensiva de ingestión multimedia: validación de bytes mágicos, recodificación limpia y aislamiento fuera de la raíz pública.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Cliente / Nginx* \ Límite de tamaño], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#EEF4FB"), inset: 7pt, corner-radius: 3pt),
    node((1, 0), [*Validador Flask* \ Bytes mágicos + Pillow], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#F3F0FA"), inset: 7pt, corner-radius: 3pt),
    node((2, 0), [*Bóveda Aislada* \ `UUIDv4` fuera de webroot], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#EDF7F2"), inset: 7pt, corner-radius: 3pt),
    node((1, 1), [*Re-codificación* \ Sin metadatos EXIF], shape: rect, stroke: 0.6pt + luma(130), fill: luma(248), inset: 6pt, corner-radius: 3pt),
    node((2, 1), [*Entrega Estática* \ `nosniff` + CSP estricta], shape: rect, stroke: 0.6pt + luma(130), fill: luma(248), inset: 6pt, corner-radius: 3pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[Stream\ en RAM], label-side: top, label-sep: 4pt),
    edge((1, 0), (1, 1), "->", label: text(size: 7pt)[Decodifica], label-side: right, label-sep: 4pt),
    edge((1, 1), (2, 0), "->", label: text(size: 7pt)[Nuevo\ buffer], label-side: left, label-sep: 4pt),
    edge((2, 0), (2, 1), "->", label: text(size: 7pt)[Solo\ lectura], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El defecto estructural típico consiste en aceptar archivos basándose únicamente en la extensión textual o el valor `file.mimetype` enviado por el cliente y guardar los bytes sin sanitizar dentro del directorio público `/srv/www/static/uploads`. Esto permite persistir archivos políglotas, documentos activos con metadatos incrustados o archivos con extensiones dobles que el servidor web o el navegador pueden interpretar fuera del contexto de imagen esperado.

#code-block(
  title: "Manejador Flask con validación superficial de carga de archivos",
  lang: "python",
  ```python
  import os
  from flask import Flask, request, jsonify

  app = Flask(__name__)
  PUBLIC_UPLOAD_DIR = "/srv/www/static/uploads"
  ALLOWED_EXT = {".png", ".jpg", ".jpeg"}

  @app.post("/api/v1/avatars")
  def upload_avatar():
      uploaded = request.files.get("avatar")
      if not uploaded or not uploaded.filename:
          return jsonify({"error": "Missing file"}), 400
      # Causa raíz: confía en la extensión declarada y almacena bytes sin recodificar en webroot
      _, ext = os.path.splitext(uploaded.filename.lower())
      if ext not in ALLOWED_EXT:
          return jsonify({"error": "Unsupported extension"}), 400
      dest = os.path.join(PUBLIC_UPLOAD_DIR, uploaded.filename)
      uploaded.save(dest)
      return jsonify({"url": f"/static/uploads/{uploaded.filename}"}), 201
  ```
)

=== Verificación de Invariantes

La verificación unitaria en `pytest` debe comprobar tres propiedades observables: el rechazo de secuencias binarias no válidas disfrazadas con extensión `.png`, la reescritura efectiva de los bytes en un nombre `UUIDv4` independiente del nombre original, y la eliminación de bloques de metadatos arbitrarios durante la recodificación.

#code-block(
  title: "Pruebas unitarias defensivas de ingestión multimedia con pytest",
  lang: "python",
  ```python
  import io
  from pathlib import Path
  import pytest
  from PIL import Image
  from app.media import ingest_image, MediaValidationError

  def _make_png_bytes() -> bytes:
      buf = io.BytesIO()
      Image.new("RGB", (32, 32), color=(40, 90, 140)).save(buf, format="PNG")
      return buf.getvalue()

  def test_rejects_non_image_bytes_with_image_extension(tmp_path: Path):
      invalid_stream = io.BytesIO(b"plain text content masquerading as image")
      with pytest.raises(MediaValidationError):
          ingest_image(invalid_stream, vault_dir=tmp_path)

  def test_reencodes_valid_image_with_uuid_name(tmp_path: Path):
      raw = io.BytesIO(_make_png_bytes())
      stored_name = ingest_image(raw, vault_dir=tmp_path)
      assert stored_name.endswith(".png")
      assert len(stored_name) == 40  # 36 chars UUIDv4 + ".png"
      saved = tmp_path / stored_name
      assert saved.is_file()
      assert saved.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
  ```
)

#callout(kind: "azul", title: "Principio de Re-codificación Destructiva")[
  Nunca se debe copiar al disco el flujo binario recibido del cliente, aun cuando la verificación de bytes mágicos tenga éxito. La apertura con límites de píxeles (`Image.MAX_IMAGE_PIXELS`) y la exportación hacia un nuevo búfer eliminan comentarios, segmentos EXIF malformados y datos anexados tras el marcador de fin de archivo.
]

=== Remediación

El parche sustituye la confianza en el nombre y tipo MIME del cliente por inspección de prefijos mágicos, decodificación controlada con `Pillow`, recodificación a un flujo limpio, almacenamiento con identificador `UUIDv4` fuera del árbol público y entrega mediante Nginx con tipo de contenido forzado sin ejecución de scripts.

#code-block(
  title: "Parche de validación binaria, recodificación y bóveda aislada",
  lang: "diff",
  ```diff
  --- a/app/media.py
  +++ b/app/media.py
  @@ -1,19 +1,52 @@
  +import io
   import os
  +import uuid
  +from pathlib import Path
  +from PIL import Image, UnidentifiedImageError
   from flask import Flask, request, jsonify

   app = Flask(__name__)
  -PUBLIC_UPLOAD_DIR = "/srv/www/static/uploads"
  -ALLOWED_EXT = {".png", ".jpg", ".jpeg"}
  +VAULT_DIR = Path("/var/lib/pukara/media").resolve()
  +MAX_UPLOAD_BYTES = 2 * 1024 * 1024
  +Image.MAX_IMAGE_PIXELS = 4_000_000
  +MAGIC_MAP = {
  +    b"\x89PNG\r\n\x1a\n": ("PNG", ".png"),
  +    b"\xff\xd8\xff": ("JPEG", ".jpg"),
  +}
  +
  +class MediaValidationError(ValueError):
  +    pass
  +
  +def ingest_image(stream, vault_dir: Path = VAULT_DIR) -> str:
  +    raw = stream.read(MAX_UPLOAD_BYTES + 1)
  +    if len(raw) == 0 or len(raw) > MAX_UPLOAD_BYTES:
  +        raise MediaValidationError("Invalid payload size")
  +    detected = next((v for sig, v in MAGIC_MAP.items() if raw.startswith(sig)), None)
  +    if detected is None:
  +        raise MediaValidationError("Unsupported magic bytes")
  +    fmt, ext = detected
  +    try:
  +        with Image.open(io.BytesIO(raw)) as img:
  +            img.verify()
  +        with Image.open(io.BytesIO(raw)) as img:
  +            clean = img.convert("RGB")
  +            out_buf = io.BytesIO()
  +            clean.save(out_buf, format=fmt)
  +    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
  +        raise MediaValidationError("Corrupted or unsafe image") from exc
  +    vault_dir.mkdir(parents=True, exist_ok=True)
  +    filename = f"{uuid.uuid4()}{ext}"
  +    (vault_dir / filename).write_bytes(out_buf.getvalue())
  +    return filename

   @app.post("/api/v1/avatars")
   def upload_avatar():
       uploaded = request.files.get("avatar")
       if not uploaded or not uploaded.filename:
           return jsonify({"error": "Missing file"}), 400
  -    _, ext = os.path.splitext(uploaded.filename.lower())
  -    if ext not in ALLOWED_EXT:
  -        return jsonify({"error": "Unsupported extension"}), 400
  -    dest = os.path.join(PUBLIC_UPLOAD_DIR, uploaded.filename)
  -    uploaded.save(dest)
  -    return jsonify({"url": f"/static/uploads/{uploaded.filename}"}), 201
  +    try:
  +        asset_id = ingest_image(uploaded.stream)
  +    except MediaValidationError:
  +        return jsonify({"error": "Invalid image artifact"}), 400
  +    return jsonify({"asset_id": asset_id}), 201
  ```
)

En la capa perimetral de Nginx, el bloque de ubicación dedicado sirve la bóveda exclusivamente como contenido binario pasivo, deshabilitando cualquier reenvío hacia intérpretes dinámicos y enviando encabezados `X-Content-Type-Options: nosniff` y `Content-Disposition: inline`.

== Filtrado de Solicitudes Salientes

Los servicios backend que realizan peticiones HTTP salientes en nombre de una operación de negocio —como la verificación de webhooks, la descarga de metadatos externos o la generación de vistas previas— introducen una frontera de red inversa. Sin control de egresos (*Egress Filtering*) ni verificación sobre las direcciones IP resueltas, el servidor actúa como puente hacia servicios internos no expuestos a Internet, tales como instancias de Redis, bases de datos administrativas o endpoints de metadatos de nube.

=== Fundamento Teórico

Sea $U$ una URL suministrada a un cliente HTTP interno, descompuesta mediante un parser conforme a RFC 3986 en esquema $s(U)$, autoridad de host $h(U)$ y puerto $p(U)$. Denotemos por $R_"priv"$ el conjunto completo de prefijos reservados no enrutables públicamente: loopback IPv4 (`127.0.0.0/8`), loopback IPv6 (`::1/128`), redes privadas RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), enlace local y metadatos (`169.254.0.0/16`, `fe80::/10`), direcciones únicas locales IPv6 (`fc00::/7`), rango de direccionamiento compartido CGNAT (`100.64.0.0/10`), direcciones no especificadas (`0.0.0.0/8`, `::/128`) y direcciones IPv4 encapsuladas en IPv6 (`::ffff:0:0/96`).

Si $"resolve"(h)$ devuelve el conjunto de direcciones IP asociadas al dominio $h$ en el instante de validación $t_1$ y $"connect"(d, p)$ abre el socket TCP en el instante $t_2 >= t_1$, la validación ingenua que solo inspecciona $h$ o resuelve DNS dos veces sufre una condición de carrera (_DNS rebinding_): el servidor DNS autoritativo puede retornar una IP pública en $t_1$ con TTL mínimo y una IP perteneciente a $R_"priv"$ en $t_2$. Para eliminar la brecha temporal, el cliente debe satisfacer dos condiciones simultáneas:

$ forall d in "resolve"(h(U)) : quad "unmap"(d) in.not R_"priv" and s(U) = "https" and p(U) in {443} $

y fijar explícitamente la dirección validada $d^* in "resolve"(h(U))$ en la conexión TCP resultante (_DNS pinning_), preservando $h(U)$ únicamente en el encabezado `Host` y en la extensión TLS SNI para la validación del certificado X.509.

=== Fronteras de Confianza

En el entorno de servicio con FastAPI y Redis, el aislamiento se implementa en dos capas complementarias de defensa en profundidad. En la capa de aplicación, un componente de egreso centralizado resuelve el dominio una sola vez, verifica que todas las direcciones devueltas sean globalmente enrutables, deshabilita redirecciones automáticas (`follow_redirects=False`) para impedir saltos hacia redes internas mediante respuestas `302` y fija la IP validada al abrir la conexión. En la capa de infraestructura, el contenedor de la API se conecta a dos redes separadas o utiliza políticas de firewall de egreso (`NetworkPolicy` / `iptables`) y autenticación obligatoria ACL en Redis (`requirepass` y enlace estricto a red interna dedicada), impidiendo que el cliente HTTP saliente alcance el plano de datos interno.

#diagram-frame(
  caption: [Aislamiento de egresos HTTP con fijación DNS y frontera de red hacia servicios internos como Redis.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*FastAPI Endpoint* \ URL de webhook], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#EEF4FB"), inset: 7pt, corner-radius: 3pt),
    node((1, 0), [*Guardián de Egreso* \ DNS único + RFC 1918], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#F3F0FA"), inset: 7pt, corner-radius: 3pt),
    node((2, 0), [*Destino Público* \ IP fijada + TLS SNI], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#EDF7F2"), inset: 7pt, corner-radius: 3pt),
    node((1, 1), [*Política de Red* \ Bloqueo `R_priv`], shape: rect, stroke: 0.6pt + luma(130), fill: rgb("#FDF1F1"), inset: 6pt, corner-radius: 3pt),
    node((2, 1), [*Redis Interno* \ Red privada + ACL], shape: rect, stroke: 0.6pt + luma(130), fill: luma(248), inset: 6pt, corner-radius: 3pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[Valida\ esquema], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[Socket\ fijado], label-side: top, label-sep: 4pt),
    edge((1, 0), (1, 1), "--"),
    edge((1, 1), (2, 1), "--", label: text(size: 7pt)[Aislado], label-side: bottom, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El defecto estructural aparece cuando un endpoint FastAPI recibe una URL externa y la pasa directamente a un cliente HTTP (`httpx.AsyncClient` con `follow_redirects=True`) sin restringir esquema, puerto ni espacio de direcciones resueltas. Como consecuencia, el proceso backend puede iniciar conexiones hacia direcciones de loopback, segmentos privados RFC 1918 o servicios internos como Redis en el puerto `6379`.

#code-block(
  title: "Cliente HTTP saliente sin validación de esquema ni rangos IP",
  lang: "python",
  ```python
  import httpx
  from fastapi import FastAPI
  from pydantic import BaseModel

  app = FastAPI()

  class WebhookRequest(BaseModel):
      callback_url: str

  @app.post("/api/v1/webhooks/verify")
  async def verify_webhook(payload: WebhookRequest):
      # Causa raíz: acepta esquemas arbitrarios, sigue redirecciones y no valida IPs resueltas
      async with httpx.AsyncClient(follow_redirects=True, timeout=5.0) as client:
          resp = await client.get(payload.callback_url)
      return {"status": resp.status_code, "bytes": len(resp.content)}
  ```
)

=== Verificación de Invariantes

Las pruebas unitarias defensivas validan determinísticamente el rechazo de direcciones loopback, rangos RFC 1918, direcciones de metadatos de enlace local, direcciones IPv4 encapsuladas en IPv6 (`::ffff:127.0.0.1`) y esquemas no cifrados, empleando un resolvedor DNS sustituido (*stub*) para evitar tráfico real de red durante la suite de pruebas.

#code-block(
  title: "Pruebas unitarias defensivas de filtrado de egresos y fijación DNS",
  lang: "python",
  ```python
  import pytest
  from app.egress import resolve_and_validate_url, EgressPolicyError

  @pytest.mark.parametrize("bad_url", [
      "http://example.com/hook",
      "https://127.0.0.1:6379/",
      "https://169.254.169.254/latest/meta-data/",
      "https://[::ffff:10.0.0.5]/internal",
      "https://hooks.partner.example:8443/cb",
  ])
  def test_rejects_disallowed_schemes_ports_and_private_ips(bad_url: str):
      with pytest.raises(EgressPolicyError):
          resolve_and_validate_url(bad_url)

  def test_rejects_domain_resolving_to_private_redis_subnet(monkeypatch):
      def fake_getaddrinfo(host, port, type=0):
          return [(2, 1, 6, "", ("172.18.0.4", 443))]
      monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)
      with pytest.raises(EgressPolicyError):
          resolve_and_validate_url("https://internal-alias.example/cb")

  def test_accepts_public_https_endpoint_and_pins_ip(monkeypatch):
      def fake_getaddrinfo(host, port, type=0):
          return [(2, 1, 6, "", ("93.184.216.34", 443))]
      monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)
      pinned = resolve_and_validate_url("https://hooks.partner.example/cb")
      assert pinned.pinned_ip == "93.184.216.34"
      assert pinned.hostname == "hooks.partner.example"
  ```
)

#callout(kind: "naranja", title: "Insuficiencia de las Listas Negras Léxicas sobre Nombres de Host")[
  Bloquear únicamente cadenas como `localhost` o `127.0.0.1` falla ante notaciones IP alternativas, registros DNS externos que apuntan a direcciones RFC 1918, encapsulaciones IPv6 (`::ffff:0:0/96`) y redirecciones HTTP `30x`. La verificación debe operar siempre sobre objetos `ipaddress` normalizados después de la resolución DNS y fijar la IP resultante en el transporte.
]

=== Remediación

El parche incorpora un validador de egreso basado en `ipaddress` que exige esquema `https`, puerto `443`, direcciones estrictamente globales tras desempaquetar `ipv4_mapped`, fijación de IP en el destino de conexión preservando la extensión TLS SNI (`sni_hostname`) y el encabezado `Host`, además de desactivar redirecciones automáticas.

#code-block(
  title: "Parche de control de egresos HTTP y fijación DNS en FastAPI",
  lang: "diff",
  ```diff
  --- a/app/egress.py
  +++ b/app/egress.py
  @@ -1,15 +1,64 @@
  +import ipaddress
  +import socket
  +from dataclasses import dataclass
  +from urllib.parse import urlparse
   import httpx
  -from fastapi import FastAPI
  +from fastapi import FastAPI, HTTPException
   from pydantic import BaseModel

   app = FastAPI()

  +class EgressPolicyError(ValueError):
  +    pass
  +
  +@dataclass(frozen=True)
  +class PinnedTarget:
  +    hostname: str
  +    pinned_ip: str
  +    port: int
  +    path_and_query: str
  +
  +def _ensure_public_ip(raw_ip: str) -> str:
  +    addr = ipaddress.ip_address(raw_ip)
  +    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
  +        addr = addr.ipv4_mapped
  +    if not addr.is_global or addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast:
  +        raise EgressPolicyError(f"Non-public IP rejected: {addr}")
  +    return str(addr)
  +
  +def resolve_and_validate_url(url: str) -> PinnedTarget:
  +    parsed = urlparse(url)
  +    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
  +        raise EgressPolicyError("Only HTTPS URLs without credentials are allowed")
  +    port = parsed.port or 443
  +    if port != 443:
  +        raise EgressPolicyError("Only port 443 is permitted")
  +    try:
  +        infos = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
  +    except socket.gaierror as exc:
  +        raise EgressPolicyError("DNS resolution failed") from exc
  +    validated = [_ensure_public_ip(info[4][0]) for info in infos]
  +    if not validated:
  +        raise EgressPolicyError("No public address resolved")
  +    path = parsed.path or "/"
  +    if parsed.query:
  +        path = f"{path}?{parsed.query}"
  +    return PinnedTarget(parsed.hostname, validated[0], port, path)
  +
   class WebhookRequest(BaseModel):
       callback_url: str

   @app.post("/api/v1/webhooks/verify")
   async def verify_webhook(payload: WebhookRequest):
  -    async with httpx.AsyncClient(follow_redirects=True, timeout=5.0) as client:
  -        resp = await client.get(payload.callback_url)
  +    try:
  +        target = resolve_and_validate_url(payload.callback_url)
  +    except EgressPolicyError as exc:
  +        raise HTTPException(status_code=400, detail=str(exc)) from exc
  +    host_literal = f"[{target.pinned_ip}]" if ":" in target.pinned_ip else target.pinned_ip
  +    pinned_url = f"https://{host_literal}:{target.port}{target.path_and_query}"
  +    async with httpx.AsyncClient(follow_redirects=False, timeout=5.0) as client:
  +        resp = await client.get(
  +            pinned_url,
  +            headers={"Host": target.hostname},
  +            extensions={"sni_hostname": target.hostname.encode("ascii")},
  +        )
       return {"status": resp.status_code, "bytes": len(resp.content)}
  ```
)

== Confinamiento en Motores de Plantillas

Los motores de plantillas en servidor como Jinja2 están concebidos como compiladores de código declarativo que traducen directivas y expresiones en bytecode Python ejecutable. Cuando una aplicación interpola entrada de usuario dentro de la propia cadena fuente de la plantilla en lugar de transferirla exclusivamente como variable del contexto de renderizado, colapsa la separación entre programa y datos, convirtiendo cadenas de entrada en nodos del árbol de sintaxis abstracta del motor.

=== Fundamento Teórico

Denotemos por $T_"static"$ el conjunto finito de plantillas precompiladas bajo control de versiones y por $C : V -> D_"plain"$ un diccionario inmutable de contexto que asigna identificadores de variable $v in V$ a valores escalares o colecciones planas de datos $D_"plain"$. La semántica de renderizado seguro define la función de evaluación sobre un par estrictamente separado:

$ "render"_"safe" : T_"static" times C -> Sigma^*, quad (tau, c) |-> "eval"_"auto"(tau, c) $

donde `"eval"_"auto"` aplica escape contextual automático (`autoescape=True`) a todo valor proveniente de $c$. Por el contrario, el patrón defectuoso construye dinámicamente una plantilla $tau' = tau_0 plus.o u plus.o tau_1$ a partir de una cadena no confiable $u in Sigma^*$ y ejecuta `"compile"(tau')`, transfiriendo $u$ al dominio sintáctico del compilador. Como capa adicional de defensa en profundidad cuando el dominio exige plantillas configurables por usuarios privilegiados, un entorno restringido (`SandboxedEnvironment`) acota el conjunto de atributos accesibles $A_"ok"$ bloqueando la introspección de atributos especiales de Python ($a in.not A_"dunder"$).

=== Fronteras de Confianza

En una aplicación Flask con Jinja2, la frontera de confianza se establece en la carga de plantillas y en la construcción del contexto. Las plantillas deben residir únicamente en archivos estáticos inmutables gestionados mediante `FileSystemLoader` (eliminando cualquier uso de `render_template_string` sobre cadenas formateadas con datos del cliente). El entorno se instancia con `ImmutableSandboxedEnvironment(autoescape=True)` y sin globales innecesarios en `env.globals`, mientras que los datos transferidos al motor se encapsulan en estructuras de solo lectura (`types.MappingProxyType` y tuplas inmutables) para impedir efectos colaterales durante el renderizado.

=== Diagnóstico del Defecto

El defecto estructural clásico aparece cuando un controlador construye un mensaje personalizado interpolando parámetros HTTP dentro del cuerpo de la plantilla antes de invocar `render_template_string`. En ese momento, cualquier secuencia que contenga delimitadores de expresión del motor deja de ser tratada como texto y se compila como código de plantilla.

#code-block(
  title: "Interpolación directa de entrada en plantilla Jinja2",
  lang: "python",
  ```python
  from flask import Flask, request, render_template_string

  app = Flask(__name__)

  @app.get("/api/v1/greeting")
  def greeting():
      display_name = request.args.get("name", "Invitado")
      # Causa raíz: concatena datos no confiables dentro del código fuente de la plantilla
      template_src = f"<h1>Bienvenido, {display_name}</h1>"
      return render_template_string(template_src)
  ```
)

=== Verificación de Invariantes

La suite `pytest` debe verificar dos invariantes: primero, que una cadena de entrada que contenga delimitadores de plantilla (`{{ 7 * 7 }}`) o etiquetas HTML aparezca escapada y sin evaluación aritmética en el HTML resultante; segundo, que el entorno `ImmutableSandboxedEnvironment` impida modificar estructuras del contexto durante la evaluación.

#code-block(
  title: "Pruebas unitarias defensivas de renderizado aislado en Jinja2",
  lang: "python",
  ```python
  import pytest
  from jinja2.exceptions import SecurityError
  from app.templates import render_greeting, build_sandbox_env

  def test_delimiters_in_user_input_are_never_evaluated():
      html = render_greeting("{{ 7 * 7 }}")
      assert "{{ 7 * 7 }}" in html
      assert "49" not in html

  def test_html_special_chars_are_escaped_automatically():
      html = render_greeting("<script>alert(1)</script>")
      assert "&lt;script&gt;" in html
      assert "<script>" not in html

  def test_immutable_sandbox_blocks_context_mutation():
      env = build_sandbox_env()
      tpl = env.from_string("{{ items.append('x') }}")
      with pytest.raises(SecurityError):
          tpl.render(items=["a", "b"])
  ```
)

#callout(kind: "verde", title: "Defensa Primaria vs. Defensa en Profundidad en Plantillas")[
  La separación estricta entre plantillas estáticas y variables de contexto elimina por diseño la evaluación de entrada no confiable. El uso complementario de `ImmutableSandboxedEnvironment`, el vaciado de variables globales innecesarias y el contexto inmutable operan como segunda barrera frente a defectos de configuración o plantillas delegadas.
]

=== Remediación

El parche reemplaza la construcción dinámica de cadenas de plantilla por una carga estática en un entorno `ImmutableSandboxedEnvironment` con autoescape activado, limpia `env.globals` y pasa los valores del usuario únicamente como diccionario inmutable de contexto.

#code-block(
  title: "Parche de separación de plantillas e inmutabilidad en Flask y Jinja2",
  lang: "diff",
  ```diff
  --- a/app/templates.py
  +++ b/app/templates.py
  @@ -1,10 +1,28 @@
  -from flask import Flask, request, render_template_string
  +from types import MappingProxyType
  +from flask import Flask, request
  +from jinja2 import DictLoader, select_autoescape
  +from jinja2.sandbox import ImmutableSandboxedEnvironment

   app = Flask(__name__)

  +STATIC_TEMPLATES = {
  +    "greeting.html": "<h1>Bienvenido, {{ display_name }}</h1>",
  +}
  +
  +def build_sandbox_env() -> ImmutableSandboxedEnvironment:
  +    env = ImmutableSandboxedEnvironment(
  +        loader=DictLoader(STATIC_TEMPLATES),
  +        autoescape=select_autoescape(enabled_extensions=("html", "xml"), default=True),
  +    )
  +    env.globals.clear()
  +    return env
  +
  +SANDBOX_ENV = build_sandbox_env()
  +
  +def render_greeting(display_name: str) -> str:
  +    template = SANDBOX_ENV.get_template("greeting.html")
  +    context = MappingProxyType({"display_name": str(display_name)[:120]})
  +    return template.render(context)
  +
   @app.get("/api/v1/greeting")
   def greeting():
       display_name = request.args.get("name", "Invitado")
  -    template_src = f"<h1>Bienvenido, {display_name}</h1>"
  -    return render_template_string(template_src)
  +    return render_greeting(display_name)
  ```
)

== Deserialización Declarativa Segura

Tanto los analizadores XML con soporte activo de definiciones de tipo de documento (`DTD`) como los formatos de serialización binaria orientados a grafos de objetos (por ejemplo, `pickle` en Python) amplían el plano de datos hasta convertir un mensaje de intercambio en un mecanismo de resolución de recursos externos o de instanciación arbitraria de clases. La arquitectura backend segura sustituye ambos patrones por analizadores XML endurecidos (`defusedxml`) y formatos declarativos estrictamente tipados (`JSON` validado mediante `Pydantic`).

=== Fundamento Teórico

Un documento XML general pertenece a una gramática que incluye prólogos `<!DOCTYPE ...>` con entidades internas recursivas y entidades externas referenciadas mediante URIs. Sea $G_"xml"$ la gramática completa XML 1.0 y $G_"data" subset.eq G_"xml"$ el subconjunto estrictamente declarativo libre de declaraciones `DTD` y referencias a entidades externas. La expansión de entidades en $G_"xml"$ introduce dos anomalías: acceso a recursos fuera del dominio del documento (archivos o red) y amplificación exponencial de memoria de orden $O(b^d)$ para $d$ niveles de anidamiento con factor de ramificación $b$. El parser defensivo restringe el lenguaje aceptado al subconjunto seguro:

$ "parse"_"xml"(x) != bot quad ==> quad x in G_"data" and "dtd"(x) = emptyset and "ext"_"ent"(x) = emptyset $

De forma análoga, sea $S_"obj"$ un formato de serialización basado en instrucciones de reconstrucción de objetos (como la máquina virtual de opcodes de `pickle`) frente a un formato declarativo $S_"json"$ validado por un esquema de tipos $Sigma_"dto"$. Mientras que $"loads"_"pickle" : B^* -> "Obj"_"any"$ permite invocar constructores arbitrarios durante la decodificación, la deserialización tipada opera en dos etapas puras sin ejecución de código:

$ "decode"_"dto"(b) = "validate"_(Sigma_"dto")("parse"_"json"(b)) in T_"dto" union {bot} $

donde $T_"dto"$ es un conjunto finito de tipos de transferencia de datos cerrados y sin constructores dinámicos.

=== Fronteras de Confianza

En el servicio FastAPI, los endpoints de integración documental que requieren interoperabilidad XML restringen explícitamente el analizador a `defusedxml.ElementTree` con `forbid_dtd=True`, `forbid_entities=True` y `forbid_external=True`, además de límites estrictos de tamaño de cuerpo. Para el intercambio de estado de aplicación, sesiones o preferencias estructuradas, se elimina completamente cualquier deserializador binario polimórfico y se adopta `JSON` con modelos `Pydantic` en modo estricto (`extra="forbid"`), garantizando rechazo inmediato ante campos no declarados o tipos incompatibles.

=== Diagnóstico del Defecto

El defecto estructural aparece cuando un servicio habilita la resolución de DTDs y entidades externas en el analizador XML y, paralelamente, deserializa estructuras de preferencias en formato binario arbitrario (`pickle.loads`) provenientes de una petición HTTP.

#code-block(
  title: "Parser XML con DTD activo y deserialización binaria insegura en FastAPI",
  lang: "python",
  ```python
  import base64
  import pickle
  from lxml import etree
  from fastapi import FastAPI, Request

  app = FastAPI()

  @app.post("/api/v1/invoices/xml")
  async def parse_invoice(request: Request):
      raw = await request.body()
      # Causa raíz: habilita carga de DTD y resolución de entidades en XML no confiable
      parser = etree.XMLParser(load_dtd=True, resolve_entities=True)
      root = etree.fromstring(raw, parser=parser)
      return {"invoice_id": root.findtext("id")}

  @app.post("/api/v1/preferences/import")
  async def import_preferences(request: Request):
      encoded = await request.body()
      # Causa raíz: deserialización polimórfica de grafos de objetos desde entrada HTTP
      prefs = pickle.loads(base64.b64decode(encoded))
      return {"theme": prefs.get("theme", "light")}
  ```
)

=== Verificación de Invariantes

Las pruebas defensivas en `pytest` comprueban que cualquier documento XML que declare un prólogo `DOCTYPE` sea rechazado de forma determinista por `defusedxml`, mientras que el endpoint de preferencias solo acepta documentos `JSON` estrictamente conformes al esquema `Pydantic`.

#code-block(
  title: "Pruebas unitarias defensivas para defusedxml y esquema Pydantic",
  lang: "python",
  ```python
  import pytest
  from pydantic import ValidationError
  from app.parsers import parse_safe_invoice, PreferencesDTO, UnsafeXmlError

  def test_rejects_xml_with_doctype_declaration():
      xml_with_dtd = b'<?xml version="1.0"?><!DOCTYPE invoice><invoice><id>INV-10</id></invoice>'
      with pytest.raises(UnsafeXmlError):
          parse_safe_invoice(xml_with_dtd)

  def test_parses_clean_declarative_xml():
      clean_xml = b'<?xml version="1.0"?><invoice><id>INV-42</id></invoice>'
      assert parse_safe_invoice(clean_xml) == "INV-42"

  def test_pydantic_dto_rejects_undeclared_fields_and_invalid_types():
      valid = PreferencesDTO.model_validate_json('{"theme":"dark","page_size":25}')
      assert valid.theme == "dark"
      with pytest.raises(ValidationError):
          PreferencesDTO.model_validate_json('{"theme":"dark","page_size":25,"extra_flag":true}')
  ```
)

#callout(kind: "morado", title: "Eliminación de Serializadores Polimórficos en Fronteras de Red")[
  `pickle`, `marshal` y `yaml.load` sin `SafeLoader` están diseñados para persistencia interna de confianza, no para fronteras HTTP. Reemplazarlos por `JSON` con esquemas `Pydantic` (`extra="forbid"`) reduce la superficie de análisis a tipos escalares y contenedores declarativos sin ejecución de constructores.
]

=== Remediación

El parche migra la lectura XML a `defusedxml.ElementTree` con prohibición total de DTDs y entidades, impone cota de tamaño en bytes y reemplaza `pickle` por un contrato `Pydantic` estrictamente tipado.

#code-block(
  title: "Parche de XML endurecido y deserialización Pydantic en FastAPI",
  lang: "diff",
  ```diff
  --- a/app/parsers.py
  +++ b/app/parsers.py
  @@ -1,19 +1,41 @@
  -import base64
  -import pickle
  -from lxml import etree
  -from fastapi import FastAPI, Request
  +from typing import Literal
  +from defusedxml import ElementTree as SafeET
  +from defusedxml.common import DefusedXmlException
  +from fastapi import FastAPI, HTTPException, Request
  +from pydantic import BaseModel, ConfigDict, Field

   app = FastAPI()
  +MAX_XML_BYTES = 128 * 1024
  +
  +class UnsafeXmlError(ValueError):
  +    pass
  +
  +class PreferencesDTO(BaseModel):
  +    model_config = ConfigDict(extra="forbid", strict=True)
  +    theme: Literal["light", "dark"] = "light"
  +    page_size: int = Field(default=20, ge=10, le=100)
  +
  +def parse_safe_invoice(raw: bytes) -> str:
  +    if len(raw) == 0 or len(raw) > MAX_XML_BYTES:
  +        raise UnsafeXmlError("XML payload exceeds size limit")
  +    try:
  +        root = SafeET.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
  +    except (DefusedXmlException, SafeET.ParseError) as exc:
  +        raise UnsafeXmlError("Rejected unsafe or malformed XML") from exc
  +    invoice_id = root.findtext("id")
  +    if not invoice_id:
  +        raise UnsafeXmlError("Missing invoice identifier")
  +    return invoice_id.strip()

   @app.post("/api/v1/invoices/xml")
   async def parse_invoice(request: Request):
       raw = await request.body()
  -    parser = etree.XMLParser(load_dtd=True, resolve_entities=True)
  -    root = etree.fromstring(raw, parser=parser)
  -    return {"invoice_id": root.findtext("id")}
  +    try:
  +        invoice_id = parse_safe_invoice(raw)
  +    except UnsafeXmlError as exc:
  +        raise HTTPException(status_code=400, detail=str(exc)) from exc
  +    return {"invoice_id": invoice_id}

   @app.post("/api/v1/preferences/import")
  -async def import_preferences(request: Request):
  -    encoded = await request.body()
  -    prefs = pickle.loads(base64.b64decode(encoded))
  -    return {"theme": prefs.get("theme", "light")}
  +async def import_preferences(prefs: PreferencesDTO):
  +    return {"theme": prefs.theme, "page_size": prefs.page_size}
  ```
)

== Consistencia de Enmarcado HTTP

Las arquitecturas productivas encadenan proxies inversos (Nginx, HAProxy o balanceadores de carga) delante de servidores de aplicación ASGI / WSGI y capas de caché HTTP. Cuando dos nodos de la cadena aplican reglas distintas para delimitar el tamaño del cuerpo (`Content-Length` frente a `Transfer-Encoding`) o construyen claves de caché a partir de encabezados no normalizados, surge una desincronización de encuadre o contaminación de caché compartida.

=== Fundamento Teórico

Conforme a RFC 9110 y RFC 9112, una petición HTTP/1.1 válida no puede combinar simultáneamente los mecanismos de encuadre `Content-Length` (`"CL"`) y `Transfer-Encoding` (`"TE"`), ni contener múltiples valores de `Content-Length` incoherentes. Sea $H$ el multiconjunto de encabezados de una petición recibida por el proxy $M_"proxy"$ y reenviada al backend $M_"back"$. El predicado de validez gramatical estricta establece:

$ "valido"_"http"(H) <==> not ("has"_"cl"(H) and "has"_"te"(H)) and (|"vals"_"cl"(H)| <= 1) and ("te"_"val"(H) in {emptyset, {"chunked"}}) $

Cuando $"valido"_"http"(H)$ es verdadero en ambos extremos —o mejor aún, cuando el enlace entre $M_"proxy"$ y $M_"back"$ utiliza HTTP/2 con tramas binarias de longitud explícita—, se garantiza el invariante de consistencia $delta_"proxy"(W) = delta_"back"(W)$.

En la capa de caché, sea $K_"var"$ el subconjunto de componentes que alteran la representación de la respuesta y $K_"key"$ el subconjunto incluido en la clave de caché. La seguridad frente a envenenamiento de caché exige que toda entrada que influya en el cuerpo o los encabezados de la respuesta pertenezca explícitamente a la clave canónica:

$ K_"var" subset.eq K_"key" quad "y" quad "key"(r) = "hash"("method"(r), "host"_"allow"(r), "path"_"norm"(r), "query"_"allow"(r)) $

excluyendo de la generación de respuestas cualquier encabezado auxiliar no fijado en `Vary` ni autorizado por el proxy de borde (como `X-Forwarded-Host` o `X-Original-URL`).

=== Fronteras de Confianza

En el despliegue con proxy inverso y servidor ASGI, Nginx o HAProxy operan como normalizador canónico de borde: rechazan peticiones con sintaxis ambigua devolviendo `400 Bad Request`, eliminan encabezados de reenvío no confiables aportados por el cliente, establecen HTTP/2 hacia el upstream siempre que sea viable y construyen las claves de caché únicamente a partir del esquema, host canónico en lista blanca, ruta normalizada y parámetros de consulta permitidos. En defensa en profundidad, un middleware ASGI en el backend vuelve a verificar los invariantes de encuadre antes de enrutar la solicitud.

#diagram-frame(
  caption: [Normalización HTTP/2 extremo a extremo, rechazo de encuadre ambiguo y claves de caché deterministas.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Proxy Inverso* \ Nginx / HAProxy], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#EEF4FB"), inset: 7pt, corner-radius: 3pt),
    node((1, 0), [*Normalizador* \ RFC 9112 + HTTP/2], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#F3F0FA"), inset: 7pt, corner-radius: 3pt),
    node((2, 0), [*Backend ASGI* \ Middleware Estricto], shape: rect, stroke: 0.7pt + luma(90), fill: rgb("#EDF7F2"), inset: 7pt, corner-radius: 3pt),
    node((0, 1), [*Caché Compartida* \ Clave determinista], shape: rect, stroke: 0.6pt + luma(130), fill: luma(248), inset: 6pt, corner-radius: 3pt),
    node((2, 1), [*Invariante* \ `delta_proxy = delta_back`], shape: rect, stroke: 0.6pt + luma(130), fill: luma(248), inset: 6pt, corner-radius: 3pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[Rechaza\ `CL+TE`], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[Tramas\ binarias], label-side: top, label-sep: 4pt),
    edge((0, 0), (0, 1), "<->", label: text(size: 7pt)[Host\ canónico], label-side: left, label-sep: 4pt),
    edge((2, 0), (2, 1), "--"),
  )
]

=== Diagnóstico del Defecto

Dos configuraciones defectuosas suelen coexistir: permitir en la capa de aplicación encabezados ambiguos o múltiples `Content-Length` sin rechazo inmediato, y construir enlaces o respuestas cacheables usando el encabezado `X-Forwarded-Host` suministrado externamente aunque la clave de caché solo indexe la ruta (`$request_uri`).

#code-block(
  title: "Construcción de clave de caché y encuadre sin validación estricta",
  lang: "python",
  ```python
  def select_framing_mode(headers: list[tuple[str, str]]) -> str:
      # Causa raíz: tolera coexistencia de Content-Length y Transfer-Encoding y múltiples CL
      names = {k.lower() for k, _ in headers}
      if "transfer-encoding" in names:
          return "chunked"
      return "content-length"

  def build_cache_key(path: str, headers: dict[str, str]) -> str:
      # Causa raíz: omite el host canónico pero la respuesta depende de X-Forwarded-Host
      return f"GET:{path}"
  ```
)

=== Verificación de Invariantes

Las pruebas unitarias defensivas verifican que el validador de encuadre rechace combinaciones contradictorias (`Content-Length` junto con `Transfer-Encoding`, valores `Content-Length` duplicados o tokens `Transfer-Encoding` ofuscados) y que la función de clave de caché dependa exclusivamente de un host en lista blanca y una ruta normalizada.

#code-block(
  title: "Pruebas unitarias defensivas de normalización HTTP y claves de caché",
  lang: "python",
  ```python
  import pytest
  from app.http_norm import validate_framing_headers, build_deterministic_cache_key, FramingError

  def test_rejects_simultaneous_cl_and_te_headers():
      headers = [("Content-Length", "12"), ("Transfer-Encoding", "chunked")]
      with pytest.raises(FramingError):
          validate_framing_headers(headers)

  def test_rejects_conflicting_duplicate_content_length():
      headers = [("Content-Length", "10"), ("Content-Length", "20")]
      with pytest.raises(FramingError):
          validate_framing_headers(headers)

  def test_deterministic_cache_key_ignores_untrusted_forwarded_headers():
      key_a = build_deterministic_cache_key("api.pukara.edu", "/catalog/items", {"X-Forwarded-Host": "other.example"})
      key_b = build_deterministic_cache_key("api.pukara.edu", "/catalog/items", {})
      assert key_a == key_b
  ```
)

#callout(kind: "cian", title: "Preferencia por HTTP/2 en Enlaces Proxy-Backend")[
  HTTP/2 sustituye la delimitación textual de HTTP/1.1 por tramas binarias con longitud de carga explícita en cabecera de trama. Mantener HTTP/2 (o reescritura canónica estricta cerrando conexiones ante cualquier violación RFC 9112) elimina la ambigüedad de fronteras de mensaje entre proxy inverso y servidor ASGI / WSGI.
]

=== Remediación

El parche introduce una verificación estricta conforme a RFC 9112 que rechaza toda coexistencia `CL` / `TE`, exige valores numéricos únicos y consistentes en `Content-Length`, valida el host frente a una lista blanca explícita y produce claves de caché deterministas inmunes a encabezados auxiliares no autorizados.

#code-block(
  title: "Parche de validación gramatical RFC 9112 y claves de caché deterministas",
  lang: "diff",
  ```diff
  --- a/app/http_norm.py
  +++ b/app/http_norm.py
  @@ -1,10 +1,42 @@
  -def select_framing_mode(headers: list[tuple[str, str]]) -> str:
  -    names = {k.lower() for k, _ in headers}
  -    if "transfer-encoding" in names:
  -        return "chunked"
  -    return "content-length"
  +import hashlib
  +import posixpath

  -def build_cache_key(path: str, headers: dict[str, str]) -> str:
  -    return f"GET:{path}"
  +ALLOWED_HOSTS = frozenset({"api.pukara.edu", "portal.pukara.edu"})
  +
  +class FramingError(ValueError):
  +    pass
  +
  +def validate_framing_headers(headers: list[tuple[str, str]]) -> str:
  +    cl_values: list[str] = []
  +    te_values: list[str] = []
  +    for raw_name, raw_val in headers:
  +        name = raw_name.strip().lower()
  +        val = raw_val.strip().lower()
  +        if name == "content-length":
  +            if not val.isdigit():
  +                raise FramingError("Non-numeric Content-Length")
  +            cl_values.append(val)
  +        elif name == "transfer-encoding":
  +            te_values.append(val)
  +    if cl_values and te_values:
  +        raise FramingError("Ambiguous framing: CL and TE cannot coexist")
  +    if len(set(cl_values)) > 1:
  +        raise FramingError("Conflicting Content-Length values")
  +    if te_values and te_values != ["chunked"]:
  +        raise FramingError("Unsupported or obfuscated Transfer-Encoding")
  +    return "chunked" if te_values else "content-length"
  +
  +def build_deterministic_cache_key(host: str, path: str, headers: dict[str, str]) -> str:
  +    canonical_host = host.strip().lower()
  +    if canonical_host not in ALLOWED_HOSTS:
  +        raise FramingError("Untrusted Host header")
  +    norm_path = posixpath.normpath(path)
  +    if not norm_path.startswith("/"):
  +        raise FramingError("Invalid request target path")
  +    # Ignora explícitamente encabezados no autorizados (como X-Forwarded-Host)
  +    material = f"GET|{canonical_host}|{norm_path}".encode("utf-8")
  +    return hashlib.sha256(material).hexdigest()
  ```
)
