#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "VI",
  quechua: "Ch'uya",
  quechua-meaning: "Pureza estructural entre código y datos",
  title: "Inyección en Motores de Datos",
  summary: "Análisis formal de fronteras léxicas, invarianza de árboles sintácticos abstractos, canales laterales observables y arquitectura defensiva en motores SQL, almacenes documentales BSON, grafos GraphQL y protocolos bidireccionales WebSocket y gRPC.",
  accent: rgb("#155e75"),
)

== Fronteras Sintácticas en Consultas

En ingeniería de sistemas de información, el principio quechua de _Ch'uya_ (pureza estructural, claridad sin mezcla) expresa con precisión la invariante central de la seguridad en lenguajes de consulta y protocolos de interfaz de programación: el dominio de las *instrucciones de control* y el dominio de los *valores de datos* deben permanecer estrictamente disjuntos a lo largo de todo el ciclo de análisis léxico, sintáctico y semántico. Cuando una aplicación combina plantillas de consulta y entradas externas mediante concatenación de cadenas antes de la fase de _parsing_, destruye esta frontera y delega al motor de persistencia la tarea irresoluble de distinguir intención del programador frente a datos del usuario.

=== Teoría Formal de Parsers e Invarianza del AST

Sea $G = (V, Sigma, R, S)$ una gramática libre de contexto que define un lenguaje de consulta (por ejemplo, el subconjunto DML de ISO/IEC 9075 SQL). El compilador del motor de base de datos define una función de análisis sintáctico $cal(P): Sigma^* -> cal(T)_G union {bot}$, que asigna a toda cadena léxicamente válida un árbol sintáctico abstracto (AST) $tau in cal(T)_G$, o bien un error sintáctico $bot$.

Considere una plantilla fija de consulta expresada como dos fragmentos terminales $q_1, q_2 in Sigma^*$ entre los cuales se interpola un dato de usuario $x in Sigma^*$:

$ tau_"concat"(x) = cal(P)(q_1 || x || q_2) $

La interpolación viola la invarianza estructural porque $x$ se procesa en la misma pasada léxica que $q_1$ y $q_2$. Si existe al menos un valor $x' in Sigma^*$ cuya secuencia de _tokens_ altera el conjunto de nodos de control (operadores lógicos, cláusulas `UNION`, delimitadores o comentarios) respecto a una entrada literal canónica $x_0$, entonces el árbol resultante cambia de topología:

$ exists x' in Sigma^* : "shape"(cal(P)(q_1 || x' || q_2)) != "shape"(cal(P)(q_1 || x_0 || q_2)) $

Por el contrario, una *consulta preparada* (_Prepared Statement_) descompone la ejecución en dos fases algebraicamente separadas mediante el protocolo binario del servidor (por ejemplo, los mensajes `Parse`, `Bind` y `Execute` del protocolo _Extended Query_ de PostgreSQL). Primero se compila una plantilla parametrizada $q_"tpl"$ con marcadores posicionales tipados $theta_1, dots, theta_k$ para producir un AST inmutable y su plan de ejecución asociado:

$ tau_"prep" = cal(P)(q_"tpl"(theta_1, dots, theta_k)), quad "Exec"(tau_"prep", arrow(v)) = "eval"(tau_"prep", {theta_i |-> "lit"(v_i)}_(i=1)^k) $

Dado que el operador $"lit"(dot)$ encapsula cada valor $v_i$ directamente en un nodo hoja de tipo escalar dentro de la estructura ya compilada, el conjunto de nodos internos de $tau_"prep"$ permanece constante para cualquier tupla de entrada $arrow(v)$:

$ forall arrow(v), arrow(v)' in cal(D)^k : "shape"(tau_"prep"(arrow(v))) = "shape"(tau_"prep"(arrow(v)')) $

#diagram-frame(
  caption: [Comparación arquitectónica entre la interpolación léxica insegura (flujo superior) y la vinculación estructurada sobre un AST inmutable mediante consultas preparadas (flujo inferior).],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Aplicación* \ `q1 + x + q2`], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    node((1, 0), [*Lexer y Parser* \ Reinterpretación], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    node((2, 0), [*AST Mutable* \ Control alterado], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[texto\ plano], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[tokens\ mezclados], label-side: top, label-sep: 4pt),
    node((0, 1), [*Plantilla Fija* \ `Parse(q_tpl)`], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    node((1, 1), [*AST Compilado* \ Nodos congelados], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    node((2, 1), [*Motor Ejecutor* \ `Bind(v)` en hojas], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    edge((0, 1), (1, 1), "->", label: text(size: 7pt)[fase 1], label-side: bottom, label-sep: 4pt),
    edge((1, 1), (2, 1), "->", label: text(size: 7pt)[fase 2], label-side: bottom, label-sep: 4pt),
  )
]

=== Canales Laterales Observacionales y Cotas de Información

Incluso cuando una interfaz no devuelve conjuntos de resultados directos al cliente, la violación de fronteras de datos puede crear *oráculos observables* que filtran estado interno del motor de persistencia bit a bit. Existen tres mecanismos formales que la arquitectura defensiva debe erradicar de raíz:

1. *Oráculos de excepción tipada*: cuando el motor evalúa una conversión de tipo sobre un valor interno y propaga el mensaje de error literal hacia la respuesta HTTP, la cardinalidad del mensaje de fallo transmite directamente cadenas completas de datos.
2. *Oráculos booleanos*: si una respuesta observable $y in {y_0, y_1}$ (código HTTP, longitud de cuerpo o presencia de un fragmento de plantilla) depende de la evaluación de un predicado condicional interno $P$, cada petición revela $1$ bit de entropía de Shannon. Para reconstruir una secuencia de longitud $N$ definida sobre un alfabeto finito $Sigma$, una estrategia de bisección óptima requiere un número de consultas acotado por:

$ Q_"bool"(N, Sigma) = N dot ceil(log_2 |Sigma|) in cal(O)(N dot log_2 |Sigma|) $

3. *Oráculos temporales*: si las respuestas son idénticas en contenido y código de estado, la latencia total observada en el extremo cliente sigue un modelo aditivo estocástico:

$ T = T_"net" + T_"app" + Delta_"db" $

donde $T_"net" tilde.op cal(N)(mu_"net", sigma_"net"^2)$ modela el retardo de transporte y encolamiento de red, $T_"app"$ captura la serialización y lógica de aplicación, y $Delta_"db"$ representa el coste de cómputo en el motor de base de datos. Cuando una rama condicional introduce un retardo determinista $delta_"cond" > 0$ tal que la razón señal-ruido $"SNR" = delta_"cond" / sqrt(sigma_"net"^2 + sigma_"app"^2)$ supera el umbral de significación estadística, un observador puede distinguir ambas ramas mediante pruebas no paramétricas con $m$ repeticiones por bit. La defensa rigurosa exige eliminar el origen sintáctico del predicado condicional, imponer cotas estrictas de tiempo de ejecución (`statement_timeout`) y restringir privilegios de funciones del catálogo.

=== Crecimiento Combinatorio en Grafos de Consulta y Protocolos de Transporte

La problemática de fronteras entre datos y estructura no es exclusiva de SQL. En almacenes documentales (MongoDB/BSON), los operadores de consulta se representan como claves JSON con prefijo de dólar (por ejemplo, `$ne`, `$gt`, `$regex`). Si un controlador acepta objetos anidados arbitrarios donde esperaba un escalar primitivo (`string` o `number`), el árbol de filtros BSON muta de una comparación por igualdad a un predicado relacional o una expresión regular de complejidad exponencial.

De forma análoga, en GraphQL el cliente especifica explícitamente el subgrafo de proyección sobre un esquema fuertemente tipado $G_S = (V_S, E_S)$. Si el esquema contiene relaciones cíclicas o listas anidadas con factor de ramificación medio $b >= 2$ hasta una profundidad de consulta $d$, el número total de invocaciones a _resolvers_ y nodos materializados crece geométricamente:

$ C_"total"(b, d) = sum_(k=0)^d b^k = (b^(d+1) - 1) / (b - 1) = Theta(b^d), quad lim_(d -> infinity) C_"total"(b, d) = infinity $

Si además el servidor admite lotes de operaciones (_query batching_) de tamaño $M$ o alias repetidos de tamaño $A$ sin presupuesto global de complejidad, el coste efectivo escala como $cal(O)(M dot A dot b^d)$, permitiendo la saturación de memoria y CPU mediante consultas sintácticamente válidas.

Por último, en protocolos persistentes y binarios orientados a microservicios —WebSocket (`RFC 6455`) y gRPC sobre HTTP/2 con Protocol Buffers— la ausencia de protecciones automáticas del navegador (como CORS en el _handshake_ `Upgrade: websocket`) o la exposición de servicios de introspección (`grpc.reflection.v1alpha`) en producción rompen el aislamiento entre clientes confiables y no confiables.

#table(
  columns: (auto, 1fr, 1fr, 1fr),
  stroke: 0.5pt,
  inset: 6pt,
  table.header(
    [*Protocolo / Motor*],
    [*Frontera de Datos*],
    [*Fallo de Causa Raíz*],
    [*Invariante Defensiva*],
  ),
  [SQL relacional (`PostgreSQL`, `SQLite`)],
  [Consulta compilada vs. parámetros escalares],
  [Interpolación léxica de cadenas antes del _parser_],
  [Consultas preparadas, tipado estricto y manejo opaco de errores],
  [NoSQL documental (`MongoDB` / BSON)],
  [Valor primitivo vs. documento operador BSON],
  [Deserialización JSON sin esquema hacia filtros de consulta],
  [Validación estricta de tipos primitivos y rechazo de claves reservadas],
  [GraphQL (`Strawberry`, HTTP JSON)],
  [Árbol de selección del cliente vs. presupuesto de cómputo],
  [Consultas recursivas sin límite de profundidad ni autorización por nodo],
  [Análisis estático de coste/profundidad, límite de lotes y RBAC por _resolver_],
  [WebSocket y gRPC (`RFC 6455`, HTTP/2)],
  [Origen confiable y canal autenticado vs. plano de control],
  [Ausencia de verificación de `Origin`, reflexión abierta y canales sin mTLS],
  [Lista blanca estricta de `Origin`, tokens de sesión, mTLS y reflexión desactivada],
)

#callout(
  kind: "azul",
  title: "Principio Rector del Capítulo: Separación Estructural antes que Sanitización",
)[
  Las listas negras basadas en expresiones regulares o el filtrado ad hoc de caracteres especiales son formalmente incompletas frente a gramáticas ricas como SQL, BSON o GraphQL: dependen del juego de caracteres, del dialecto del motor y del contexto sintáctico exacto. La ingeniería segura reemplaza el filtrado heurístico por *invariantes estructurales verificables*: parametrización nativa en protocolo binario, validación de esquemas estrictos y límites deterministas previos a la ejecución.
]

== Consultas Parametrizadas en SQL

El primer escenario de estudio examina una aplicación web en Flask conectada a PostgreSQL mediante el controlador `psycopg`. En ella coexisten dos operaciones fundamentales de cualquier sistema transaccional: la verificación de credenciales de acceso y el filtrado parametrizado de catálogos o listados de registros. Ambas operaciones ilustran por qué la interpolación de texto plano rompe el contrato entre la capa de aplicación y el analizador léxico del motor relacional.

=== Fundamento Teórico

Desde la perspectiva de la teoría de compiladores, el analizador léxico de PostgreSQL particiona la cadena de entrada en _tokens_ terminales (palabras clave reservadas, identificadores, operadores y literales delimitados por comillas simples `'`). Sea $L_"SQL" subset Sigma^*$ el lenguaje de sentencias válidas y $tau: L_"SQL" -> cal(T)$ la función de construcción del árbol sintáctico. Cuando el código de aplicación construye una consulta mediante concatenación:

$ q(u) = q_"pre" || u || q_"post" $

la presencia de caracteres delimitadores legítimos dentro del dominio de los datos (por ejemplo, el apellido `"O'Connor"` o descripciones técnicas con comillas y signos de puntuación) produce una transición prematura fuera del estado `LITERAL` del autómata léxico. Formalmente, el homomorfismo estructural solo se preserva cuando la entrada $u$ nunca atraviesa el lexer SQL, sino que se vincula en el protocolo binario _Extended Query_ de PostgreSQL:

$ "Proto"_"ext"(q_"tpl", u) = ("Parse"(q_"tpl"), "Bind"(1 |-> u), "Execute"()) $

En el modo _Extended Query_, el servidor construye y almacena en caché el árbol de consulta $tau_"tpl"$ una sola vez. Durante la fase `Bind`, el parámetro $u$ se transfiere con su longitud en bytes y su OID de tipo PostgreSQL (`TEXT`, `INT4`, `UUID`), garantizando la propiedad de *invarianza estructural* para toda cadena $u in Sigma^*$:

$ forall u_1, u_2 in Sigma^* : "AST"("Parse"(q_"tpl"), "Bind"(u_1)) = "AST"("Parse"(q_"tpl"), "Bind"(u_2)) $

=== Fronteras de Confianza

En esta arquitectura, la frontera de confianza se sitúa exactamente entre el controlador HTTP de Flask y el adaptador de base de datos `psycopg`. Todo parámetro proveniente de `request.form`, `request.args` o cabeceras HTTP pertenece al dominio no confiable $cal(U)$. Adicionalmente, la verificación de contraseñas no debe delegarse a predicados de igualdad dentro de SQL: la base de datos debe almacenar únicamente resúmenes criptográficos derivados mediante funciones lentas con sal (`Argon2id` o `scrypt`), recuperando el registro del usuario mediante su identificador parametrizado y comparando el resumen en memoria de aplicación en tiempo constante.

#diagram-frame(
  caption: [Separación en tres fases del protocolo binario de consultas preparadas en Flask y PostgreSQL.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Controlador Flask* \ Valida esquema], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    node((1, 0), [*Driver `psycopg`* \ Separa plantilla y tupla], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    node((2, 0), [*PostgreSQL* \ `Parse` / `Bind` / `Exec`], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[`(sql, params)`], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[protocolo\ binario], label-side: top, label-sep: 4pt),
    node((1, 1), [*Verificador Hash* \ Comparación constante], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    edge((2, 0), (1, 1), "->", label: text(size: 7pt)[fila única], label-side: left, label-sep: 4pt),
    edge((1, 1), (0, 0), "->", label: text(size: 7pt)[decisión], label-side: left, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El antipatrón clásico consiste en emplear cadenas formateadas (`f-strings` o `%`) para insertar variables directamente en la sentencia SQL, tanto en la cláusula `WHERE` de autenticación como en el filtrado de listados y en cláusulas estructurales como `ORDER BY`.

#code-block(
  title: "Antipatrón: interpolación directa en Flask y PostgreSQL",
  lang: "python",
  ```python
  # Antipatrón: mezcla de estructura SQL y datos de entrada en el mismo canal léxico
  def authenticate_insecure(conn, username: str, password_hash: str):
      query = (
          f"SELECT id, username, role FROM users "
          f"WHERE username = '{username}' AND password_hash = '{password_hash}'"
      )
      with conn.cursor() as cur:
          cur.execute(query)
          return cur.fetchone()

  def list_catalog_insecure(conn, category: str, sort_col: str):
      query = (
          f"SELECT id, title, category FROM catalog "
          f"WHERE category = '{category}' ORDER BY {sort_col} ASC"
      )
      with conn.cursor() as cur:
          cur.execute(query)
          return cur.fetchall()
  ```
)

=== Verificación de Invariantes

La verificación defensiva en pruebas unitarias no requiere depender de cadenas maliciosas: basta con comprobar dos invariantes deterministas mediante un cursor instrumentado (`RecordingCursor`): (1) la plantilla SQL enviada al controlador es constante e independiente del contenido de los parámetros (incluyendo datos reales con delimitadores como `"O'Connor"`), y (2) los identificadores estructurales de `ORDER BY` (que SQL no permite parametrizar como literales) se validan estrictamente contra una lista blanca de columnas permitidas.

#code-block(
  title: "Pruebas unitarias de invarianza de plantilla y lista blanca (pytest)",
  lang: "python",
  ```python
  import pytest
  from app.repository import fetch_user_by_username, list_catalog_safe

  class RecordingCursor:
      def __init__(self):
          self.calls = []
      def __enter__(self): return self
      def __exit__(self, *args): pass
      def execute(self, sql, params=None):
          self.calls.append((sql, params))
      def fetchone(self): return None
      def fetchall(self): return []

  class RecordingConn:
      def __init__(self): self.cur = RecordingCursor()
      def cursor(self): return self.cur

  def test_username_query_keeps_static_template_with_apostrophe():
      conn = RecordingConn()
      fetch_user_by_username(conn, "O'Connor")
      sql, params = conn.cur.calls[0]
      assert "O'Connor" not in sql
      assert sql.count("%s") == 1
      assert params == ("O'Connor",)

  def test_catalog_rejects_unlisted_sort_column():
      conn = RecordingConn()
      with pytest.raises(ValueError):
          list_catalog_safe(conn, category="books", sort_col="unknown_col")
  ```
)

=== Remediación

La remediación aplica tres principios complementarios: vinculación parametrizada (`%s`) para todos los valores escalares, verificación criptográfica en capa de aplicación mediante `werkzeug.security.check_password_hash` (o `argon2-cffi`) y resolución de identificadores dinámicos mediante un diccionario estático con `psycopg.sql.Identifier`.

#code-block(
  title: "Parche defensivo: consultas parametrizadas e identificadores validados",
  lang: "diff",
  ```diff
  --- a/app/repository.py
  +++ b/app/repository.py
  @@ -1,19 +1,33 @@
  -def authenticate_insecure(conn, username: str, password_hash: str):
  -    query = (
  -        f"SELECT id, username, role FROM users "
  -        f"WHERE username = '{username}' AND password_hash = '{password_hash}'"
  -    )
  +from psycopg import sql
  +from werkzeug.security import check_password_hash
  +
  +ALLOWED_SORT_COLUMNS = {"id": "id", "title": "title", "category": "category"}
  +
  +def fetch_user_by_username(conn, username: str):
  +    query = "SELECT id, username, role, password_hash FROM users WHERE username = %s"
       with conn.cursor() as cur:
  -        cur.execute(query)
  +        cur.execute(query, (username,))
           return cur.fetchone()
  +
  +def authenticate_safe(conn, username: str, plaintext_password: str):
  +    row = fetch_user_by_username(conn, username)
  +    if row is None:
  +        return None
  +    if not check_password_hash(row["password_hash"], plaintext_password):
  +        return None
  +    return {"id": row["id"], "username": row["username"], "role": row["role"]}
  -def list_catalog_insecure(conn, category: str, sort_col: str):
  -    query = (
  -        f"SELECT id, title, category FROM catalog "
  -        f"WHERE category = '{category}' ORDER BY {sort_col} ASC"
  -    )
  +def list_catalog_safe(conn, category: str, sort_col: str = "title"):
  +    if sort_col not in ALLOWED_SORT_COLUMNS:
  +        raise ValueError(f"Unsupported sort column: {sort_col}")
  +    query = sql.SQL(
  +        "SELECT id, title, category FROM catalog WHERE category = %s ORDER BY {} ASC"
  +    ).format(sql.Identifier(ALLOWED_SORT_COLUMNS[sort_col]))
       with conn.cursor() as cur:
  -        cur.execute(query)
  +        cur.execute(query, (category,))
           return cur.fetchall()
  ```
)

#callout(
  kind: "verde",
  title: "Distinción entre Literales y Metadatos Estructurales en SQL",
)[
  Los marcadores de parámetro (`%s`, `$1`, `?`) representan exclusivamente *valores escalares* en hojas del AST. Cuando un diseño legítimo necesita seleccionar dinámicamente nombres de columnas, tablas o direcciones de ordenación (`ASC`/`DESC`), la única construcción formalmente segura es una biyección estática contra una lista blanca enumerada combinada con compositores tipados como `psycopg.sql.Identifier`.
]

== Aislamiento de Errores en Motores Relacionales

El segundo escenario analiza una API construida con FastAPI y PostgreSQL donde los fallos de conversión de tipos y el manejo transparente de excepciones del controlador generan un canal de divulgación de estado interno. Incluso en consultas que solo devuelven códigos de estado o metadatos mínimos, la propagación sin filtrar de mensajes de diagnóstico del motor de base de datos rompe el principio de encapsulación entre capas.

=== Fundamento Teórico

PostgreSQL implementa un sistema de tipos estricto con códigos de estado estandarizados `SQLSTATE` (por ejemplo, `22P02` para `invalid_text_representation` o `22003` para `numeric_value_out_of_range`). Sea $cal(E)_"db"$ el conjunto de excepciones detalladas emitidas por el motor y $cal(E)_"ext"$ el conjunto reducido de respuestas de error que la especificación de la API autoriza exponer al cliente. Definimos la función de proyección de errores:

$ pi_"err": cal(E)_"db" -> cal(E)_"ext" $

Si el controlador aplica la función identidad $pi_"err"(e) = "str"(e)$, la entropía condicional $H(S_"db" | pi_"err"(e))$ cae drásticamente porque las excepciones de conversión de PostgreSQL citan en texto claro el valor evaluado que falló al convertirse al tipo destino (por ejemplo, al convertir texto a entero). La arquitectura defensiva exige dos barreras en serie:

1. *Validación de dominio previa al motor*: restringir el parámetro de entrada mediante un tipo algebraico acotado $x in cal(D)_"valid" subset ZZ$ (validado por Pydantic antes de abrir un cursor), de forma que $forall x in.not cal(D)_"valid"$ la petición termina en capa HTTP con `422 Unprocessable Entity`.
2. *Proyección constante de errores internos*: para cualquier excepción imprevista del motor de persistencia, $pi_"err"(e) = c_"opaco"$ es una función constante respecto al contenido del error de base de datos, logrando una fuga de información nula:

$ I(S_"db" ; pi_"err"(e)) = H(S_"db") - H(S_"db" | c_"opaco") = 0 $

=== Fronteras de Confianza

En FastAPI, la capa de validación basada en Pydantic actúa como un *guardia de tipos en la frontera de red*. Ningún identificador numérico, UUID o enumeración debe cruzar hacia la capa de repositorio como `str` sin tipado. De forma complementaria, un manejador global de excepciones (`@app.exception_handler`) intercepta cualquier `psycopg.Error`, registra el `SQLSTATE`, la consulta parametrizada y un identificador de trazabilidad (`correlation_id`) en el sistema de observabilidad interno, y devuelve al cliente una respuesta opaca conforme a RFC 9457 (`Problem Details`).

=== Diagnóstico del Defecto

En el antipatrón analizado, el endpoint acepta el identificador de recurso como cadena genérica, lo inserta sin parametrizar en una expresión SQL y propaga la representación textual de la excepción al cuerpo JSON de respuesta.

#code-block(
  title: "Antipatrón: tipado débil y exposición de excepciones PostgreSQL",
  lang: "python",
  ```python
  from fastapi import FastAPI, HTTPException
  import psycopg

  app = FastAPI()

  @app.get("/api/invoices/{invoice_id}")
  def get_invoice_insecure(invoice_id: str):
      try:
          with get_db_conn() as conn, conn.cursor() as cur:
              # Antipatrón: tipo str sin validar + concatenación + fuga de error literal
              cur.execute(f"SELECT id, amount, status FROM invoices WHERE id = {invoice_id}")
              row = cur.fetchone()
              if not row:
                  raise HTTPException(status_code=404, detail="Invoice not found")
              return {"id": row[0], "amount": row[1], "status": row[2]}
      except psycopg.Error as exc:
          raise HTTPException(status_code=500, detail=str(exc))
  ```
)

=== Verificación de Invariantes

Las pruebas unitarias verifican ambas invariantes: el rechazo temprano de entradas fuera del dominio entero (`int32` positivo) sin invocar al repositorio, y la opacidad completa de la respuesta HTTP cuando el motor lanza una excepción sintética `psycopg.DataError`.

#code-block(
  title: "Pruebas unitarias de validación tipada y opacidad de errores (pytest)",
  lang: "python",
  ```python
  from fastapi.testclient import TestClient
  import psycopg
  from app.main import app, repo

  client = TestClient(app)

  def test_non_integer_invoice_id_rejected_before_db(monkeypatch):
      called = False
      def fail_if_called(*args, **kwargs):
          nonlocal called
          called = True
      monkeypatch.setattr(repo, "fetch_invoice", fail_if_called)

      resp = client.get("/api/invoices/not-an-integer")
      assert resp.status_code == 422
      assert called is False

  def test_db_exception_returns_opaque_problem_details(monkeypatch):
      def raise_db_error(_invoice_id: int):
          raise psycopg.DataError("internal detail: invalid input syntax for type integer")
      monkeypatch.setattr(repo, "fetch_invoice", raise_db_error)

      resp = client.get("/api/invoices/42")
      assert resp.status_code == 500
      body = resp.json()
      assert "invalid input syntax" not in str(body)
      assert body["title"] == "Internal Database Error"
      assert "correlation_id" in body
  ```
)

=== Remediación

El parche introduce tipos restringidos con `Annotated[int, Path(ge=1, le=2_147_483_647)]`, delegación a una consulta parametrizada pura y un manejador global de excepciones que desacopla completamente los registros de diagnóstico internos de las respuestas públicas.

#code-block(
  title: "Parche defensivo: tipado estricto y manejo opaco de excepciones",
  lang: "diff",
  ```diff
  --- a/app/main.py
  +++ b/app/main.py
  @@ -1,18 +1,36 @@
  -from fastapi import FastAPI, HTTPException
  +import logging
  +import uuid
  +from typing import Annotated
  +from fastapi import FastAPI, HTTPException, Path, Request
  +from fastapi.responses import JSONResponse
   import psycopg
   
   app = FastAPI()
  +logger = logging.getLogger("pukara.db")
  +
  +@app.exception_handler(psycopg.Error)
  +async def handle_database_error(request: Request, exc: psycopg.Error):
  +    corr_id = str(uuid.uuid4())
  +    logger.error("DB error %s on %s [SQLSTATE=%s]", corr_id, request.url.path, exc.sqlstate)
  +    return JSONResponse(
  +        status_code=500,
  +        content={
  +            "title": "Internal Database Error",
  +            "status": 500,
  +            "correlation_id": corr_id,
  +        },
  +    )
   
   @app.get("/api/invoices/{invoice_id}")
  -def get_invoice_insecure(invoice_id: str):
  -    try:
  -        with get_db_conn() as conn, conn.cursor() as cur:
  -            cur.execute(f"SELECT id, amount, status FROM invoices WHERE id = {invoice_id}")
  -            row = cur.fetchone()
  -            if not row:
  -                raise HTTPException(status_code=404, detail="Invoice not found")
  -            return {"id": row[0], "amount": row[1], "status": row[2]}
  -    except psycopg.Error as exc:
  -        raise HTTPException(status_code=500, detail=str(exc))
  +def get_invoice_safe(
  +    invoice_id: Annotated[int, Path(ge=1, le=2_147_483_647)]
  +):
  +    with get_db_conn() as conn, conn.cursor() as cur:
  +        cur.execute(
  +            "SELECT id, amount, status FROM invoices WHERE id = %s",
  +            (invoice_id,),
  +        )
  +        row = cur.fetchone()
  +        if not row:
  +            raise HTTPException(status_code=404, detail="Invoice not found")
  +        return {"id": row[0], "amount": row[1], "status": row[2]}
  ```
)

== Invariancia Observacional en Consultas

El tercer caso de estudio analiza un servicio REST escrito en Node.js con Express y SQLite (`better-sqlite3`). En endpoints de consulta pública —como verificadores de disponibilidad, buscadores de artículos o seguimiento de pedidos— la respuesta HTTP suele reducirse a un indicador binario (encontrado o ausente). Cuando el motor de consultas concatena cadenas sin parametrizar y refleja cualquier diferencia booleana en el estado HTTP o en el tamaño del cuerpo, el servicio se convierte en un oráculo de inferencia booleana.

=== Fundamento Teórico

Modelemos el servidor como una función determinista de observación $cal(O): cal(R) -> cal(Y)$, donde cada petición $r in cal(R)$ produce una tupla observable $y = ("status", "len"("body"), "headers") in cal(Y)$. Si una consulta interpolada permite introducir un predicado booleano arbitrario $P(S_"db")$ sobre el estado interno $S_"db"$, la observación $cal(O)(r)$ particiona el espacio de estados en dos clases de equivalencia distinguibles:

$ cal(O)(r) = cases(y_1 & "si" P(S_"db") = "verdadero", y_0 & "si" P(S_"db") = "falso") $

Bajo una estrategia de búsqueda binaria sobre el código numérico de cada carácter de una cadena secreta de longitud $N$ perteneciente a un alfabeto finito $Sigma$, cada petición reduce el espacio de hipótesis a la mitad, aportando exactamente $1$ bit de información mutua. En consecuencia, el coste de reconstrucción completa queda acotado por:

$ Q_"min"(N, Sigma) = N dot ceil(log_2 |Sigma|) in cal(O)(N dot log_2 |Sigma|) $

Para anular completamente este canal, la consulta SQL debe ser compilada por `sqlite3_prepare_v2` con marcadores posicionales `?`, haciendo imposible inyectar predicados condicionales adicionales en el AST de SQLite. Además, la capa HTTP debe preservar *invariancia observacional* ante errores de validación o registros inexistentes, evitando respuestas diferenciales que filtren metadatos internos.

=== Fronteras de Confianza

En SQLite integrado dentro del proceso Node.js, la ausencia de latencia de red entre aplicación y motor hace que la velocidad de evaluación de consultas sea extremadamente alta (miles de sentencias por segundo). Por ello, la frontera de validación en Express debe constar de dos capas consecutivas: primero un esquema estricto de entrada (`zod`) que valide formato, longitud y conjunto de caracteres del identificador (`slug`), y segundo sentencias compiladas una sola vez mediante `db.prepare(...)` vinculadas en tiempo de ejecución.

#diagram-frame(
  caption: [Cadena defensiva en Express y SQLite: validación sintáctica de esquema antes de vincular parámetros en `sqlite3_prepare_v2`.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Petición Express* \ Parámetro `slug`], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    node((1, 0), [*Validador `zod`* \ Regla `^[a-z0-9-]+$`], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    node((2, 0), [*`db.prepare(? )`* \ AST fijo en SQLite], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[texto], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[dato\ validado], label-side: top, label-sep: 4pt),
    node((1, 1), [*Respuesta Uniforme* \ `400` / `404` opaco], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    edge((1, 0), (1, 1), "->", label: text(size: 7pt)[rechazo], label-side: right, label-sep: 4pt),
    edge((2, 0), (1, 1), "->", label: text(size: 7pt)[sin filas], label-side: left, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El antipatrón analizado construye la sentencia SQL mediante plantillas literales de JavaScript (`` `... ${slug} ...` ``) y ejecuta la cadena dinámica directamente sobre SQLite.

#code-block(
  title: "Antipatrón: plantilla literal sin parametrizar en Express y SQLite",
  lang: "javascript",
  ```javascript
  // Antipatrón: interpolación directa en SQLite y fuga de detalles de fallo
  app.get("/api/articles/exists", (req, res) => {
    const slug = String(req.query.slug || "");
    try {
      const sql = `SELECT id FROM articles WHERE slug = '${slug}' LIMIT 1`;
      const row = db.prepare(sql).get();
      return res.status(200).json({ exists: Boolean(row) });
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });
  ```
)

=== Verificación de Invariantes

Las pruebas automatizadas con `jest` verifican que el repositorio compila la sentencia parametrizada una única vez con el marcador `?`, que los identificadores fuera del patrón permitido son rechazados antes de consultar la base de datos y que el cuerpo de respuesta ante entradas con caracteres especiales no altera la estructura de la consulta.

#code-block(
  title: "Pruebas unitarias de parametrización e invariancia en Jest",
  lang: "javascript",
  ```javascript
  const { createArticleService } = require("../src/articles");

  describe("ArticleService defensive invariants", () => {
    test("uses static prepared statement with positional placeholder", () => {
      const preparedSql = [];
      const boundParams = [];
      const mockDb = {
        prepare: (sql) => {
          preparedSql.push(sql);
          return {
            get: (param) => {
              boundParams.push(param);
              return undefined;
            },
          };
        },
      };

      const service = createArticleService(mockDb);
      expect(service.articleExists("clean-architecture-2026")).toBe(false);
      expect(preparedSql).toEqual([
        "SELECT id FROM articles WHERE slug = ? LIMIT 1",
      ]);
      expect(boundParams).toEqual(["clean-architecture-2026"]);
    });

    test("rejects malformed slugs before reaching SQLite", () => {
      const mockDb = { prepare: jest.fn(() => ({ get: jest.fn() })) };
      const service = createArticleService(mockDb);
      expect(() => service.articleExists("invalid slug with spaces")).toThrow(
        "INVALID_SLUG"
      );
    });
  });
  ```
)

=== Remediación

El parche precompila la sentencia SQL fuera del manejador de petición, aplica un esquema estricto con `zod` y unifica las respuestas de error sin revelar mensajes del motor SQLite.

#code-block(
  title: "Parche defensivo: sentencia precompilada y validación de esquema",
  lang: "diff",
  ```diff
  --- a/src/routes/articles.js
  +++ b/src/routes/articles.js
  @@ -1,13 +1,22 @@
  +const { z } = require("zod");
  +
  +const SlugSchema = z.string().min(1).max(120).regex(/^[a-z0-9-]+$/);
  +const findArticleStmt = db.prepare(
  +  "SELECT id FROM articles WHERE slug = ? LIMIT 1"
  +);
  +
   app.get("/api/articles/exists", (req, res) => {
  -  const slug = String(req.query.slug || "");
  +  const parsed = SlugSchema.safeParse(req.query.slug);
  +  if (!parsed.success) {
  +    return res.status(400).json({ error: "Invalid slug format" });
  +  }
     try {
  -    const sql = `SELECT id FROM articles WHERE slug = '${slug}' LIMIT 1`;
  -    const row = db.prepare(sql).get();
  +    const row = findArticleStmt.get(parsed.data);
       return res.status(200).json({ exists: Boolean(row) });
  -  } catch (err) {
  -    return res.status(500).json({ error: err.message });
  +  } catch (_err) {
  +    return res.status(500).json({ error: "Internal storage error" });
     }
   });
  ```
)

== Mitigación de Canales Temporales SQL

El cuarto caso de estudio aborda el caso más sutil de fuga de información en bases de datos relacionales: el *canal lateral temporal*. En esta arquitectura basada en FastAPI y PostgreSQL, el endpoint devuelve siempre la misma respuesta HTTP `202 Accepted` (por ejemplo, en un flujo asíncrono de auditoría o recuperación de sesión), pero la combinación de consultas no parametrizadas, ausencia de límites de tiempo de ejecución y privilegios excesivos en el rol de conexión permite que diferencias controladas en la latencia del motor sean observables estadísticamente.

=== Fundamento Teórico

La latencia total percibida por el cliente en una transacción HTTP respaldada por PostgreSQL obedece a la descomposición estocástica:

$ T = T_"net" + T_"app" + Delta_"db" $

donde $T_"net"$ modela la latencia de red (con media $mu_"net"$ y desviación estándar $sigma_"net"$), $T_"app"$ corresponde al tiempo de procesamiento de FastAPI y $Delta_"db"$ al tiempo de evaluación en PostgreSQL. Si una consulta mal construida permitiese invocar funciones de espera o consultas pesadas condicionadas a un predicado interno, aparecería una separación bimodal $E[Delta_"db" | P = 1] - E[Delta_"db" | P = 0] = delta_"cond" > 0$. La defensa en profundidad actúa sobre tres frentes ortogonales:

1. *Erradicación sintáctica*: la parametrización nativa impide introducir subconsultas o llamadas a funciones en el árbol de consulta, garantizando que $Delta_"db"$ dependa únicamente de un plan indexado $cal(O)(log R)$ sobre $R$ filas.
2. *Acotación estricta de tiempo*: configurar `statement_timeout` $= tau_"max"$ y `lock_timeout` $= tau_"lock"$ en el pool de conexiones impone una cota dura $Delta_"db" <= tau_"max"$ en el lado del servidor, cancelando automáticamente cualquier ejecución anómala.
3. *Principio de mínimo privilegio*: el rol de aplicación dispone únicamente de permisos `SELECT`/`INSERT`/`UPDATE` sobre las tablas estrictamente necesarias, sin privilegios de superusuario (`NOSUPERUSER`), sin acceso a esquemas administrativos y con permisos revocados sobre funciones innecesarias.

=== Fronteras de Confianza

En este diseño, el pool de conexiones (`psycopg_pool.ConnectionPool`) configura parámetros de sesión inmutables al abrir cada conexión física hacia PostgreSQL mediante la cláusula `options`. Asimismo, la lógica del endpoint emplea un objeto DTO validado por Pydantic para normalizar la entrada antes de la búsqueda indexada, asegurando tiempos de ejecución predecibles y acotados.

=== Diagnóstico del Defecto

El antipatrón combina tres defectos frecuentes en despliegues apresurados: concatenación de un parámetro de búsqueda en SQL, conexión con el rol propietario (`postgres`) y ausencia de límites de tiempo de consulta.

#code-block(
  title: "Antipatrón: consulta sin parametrizar, rol privilegiado y sin timeout",
  lang: "python",
  ```python
  import psycopg
  from fastapi import FastAPI

  app = FastAPI()

  # Antipatrón: rol privilegiado y sin statement_timeout
  DSN_INSECURE = "postgresql://postgres:secret@db:5432/pukara"

  @app.post("/api/audit/ping", status_code=202)
  def record_audit_ping_insecure(trace_code: str):
      with psycopg.connect(DSN_INSECURE) as conn, conn.cursor() as cur:
          cur.execute(
              f"SELECT id FROM audit_sessions WHERE trace_code = '{trace_code}'"
          )
          _ = cur.fetchone()
      return {"status": "accepted"}
  ```
)

=== Verificación de Invariantes

Las pruebas unitarias verifican que la configuración del pool impone `statement_timeout` y `lock_timeout`, que las consultas se ejecutan exclusivamente mediante marcadores `%s` y que las verificaciones de arranque comprueban que el rol conectado no tiene bandera de superusuario.

#code-block(
  title: "Pruebas unitarias de límites temporales y mínimo privilegio (pytest)",
  lang: "python",
  ```python
  from app.db import build_conninfo, assert_least_privilege_role, lookup_trace_session

  def test_conninfo_enforces_statement_and_lock_timeouts():
      conninfo = build_conninfo("postgresql://app_reader@db:5432/pukara")
      assert "statement_timeout=1500" in conninfo
      assert "lock_timeout=500" in conninfo

  def test_startup_guard_rejects_superuser_role():
      class FakeCursor:
          def __enter__(self): return self
          def __exit__(self, *args): pass
          def execute(self, _sql): pass
          def fetchone(self): return (True,)
      class FakeConn:
          def cursor(self): return FakeCursor()

      try:
          assert_least_privilege_role(FakeConn())
          assert False, "Expected RuntimeError for superuser role"
      except RuntimeError as exc:
          assert "least-privilege" in str(exc)

  def test_lookup_trace_session_uses_parameter_binding():
      captured = []
      class SpyCursor:
          def __enter__(self): return self
          def __exit__(self, *args): pass
          def execute(self, sql, params): captured.append((sql, params))
          def fetchone(self): return None
      class SpyConn:
          def cursor(self): return SpyCursor()

      lookup_trace_session(SpyConn(), "trc-90210")
      assert captured == [
          ("SELECT id FROM audit_sessions WHERE trace_code = %s LIMIT 1", ("trc-90210",))
      ]
  ```
)

=== Remediación

El parche sustituye el DSN privilegiado por un rol dedicado (`app_audit_ro`), añade opciones de sesión `statement_timeout` y `lock_timeout`, valida el formato de `trace_code` con Pydantic y aplica consultas parametrizadas.

#code-block(
  title: "Parche defensivo: timeouts de sesión, rol acotado y parametrización",
  lang: "diff",
  ```diff
  --- a/app/audit.py
  +++ b/app/audit.py
  @@ -1,14 +1,29 @@
  +import os
   import psycopg
  -from fastapi import FastAPI
  +from fastapi import FastAPI, Query
  +from typing import Annotated
   
   app = FastAPI()
  -DSN_INSECURE = "postgresql://postgres:secret@db:5432/pukara"
  +
  +def build_conninfo(base_dsn: str) -> str:
  +    opts = "-c statement_timeout=1500 -c lock_timeout=500"
  +    sep = "&" if "?" in base_dsn else "?"
  +    return f"{base_dsn}{sep}options={opts}"
  +
  +def assert_least_privilege_role(conn) -> None:
  +    with conn.cursor() as cur:
  +        cur.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
  +        is_super = cur.fetchone()[0]
  +        if is_super:
  +            raise RuntimeError("Database connection must use a least-privilege role")
   
   @app.post("/api/audit/ping", status_code=202)
  -def record_audit_ping_insecure(trace_code: str):
  -    with psycopg.connect(DSN_INSECURE) as conn, conn.cursor() as cur:
  -        cur.execute(
  -            f"SELECT id FROM audit_sessions WHERE trace_code = '{trace_code}'"
  -        )
  +def record_audit_ping_safe(
  +    trace_code: Annotated[str, Query(pattern=r"^[a-zA-Z0-9_-]{4,64}$")]
  +):
  +    dsn = build_conninfo(os.environ["DATABASE_APP_DSN"])
  +    with psycopg.connect(dsn) as conn, conn.cursor() as cur:
  +        cur.execute(
  +            "SELECT id FROM audit_sessions WHERE trace_code = %s LIMIT 1",
  +            (trace_code,),
  +        )
           _ = cur.fetchone()
       return {"status": "accepted"}
  ```
)

#callout(
  kind: "naranja",
  title: "Defensa en Profundidad en PostgreSQL",
)[
  El ajuste `statement_timeout` no sustituye jamás a las consultas preparadas: su papel es actuar como *disyuntor de disponibilidad y contención* ante planes degenerados, bloqueos imprevistos o consultas analíticas costosas. Combinado con roles dedicados (`NOSUPERUSER NOCREATEDB NOCREATEROLE`) e índices B-Tree sobre columnas de búsqueda, garantiza latencias predecibles y aislamiento de privilegios.
]

== Tipado Estricto en Bases Documentales

El quinto caso de estudio examina un servicio documental en Node.js con Express y MongoDB. A diferencia de SQL, donde la inyección ocurre al concatenar texto plano en una gramática de cadenas, en almacenes documentales la consulta misma se representa como un árbol de objetos JSON/BSON. En consecuencia, la frontera crítica se desplaza desde el analizador léxico de texto hacia el *deserializador JSON* (`express.json()`) y la validación de tipos antes de construir el documento de filtro.

=== Fundamento Teórico

Sea $cal(S) = "String" union "Number" union "Boolean"$ el conjunto de tipos escalares primitivos y $cal(D)_"BSON"$ el álgebra inductiva de documentos BSON definida por diccionarios finitos $m: "Key" -> cal(S) union cal(D)_"BSON"$. MongoDB reserva el conjunto de claves prefijadas con el símbolo de dólar $cal(K)_"op" = { k in "Key" | k[0] = #sym.dollar }$ (como `$eq`, `$ne`, `$gt`, `$in`, `$regex` o `$where`) para denotar *operadores del árbol de consulta*.

Si un controlador construye un filtro asumiendo que el campo de entrada $x$ pertenece a $cal(S)$, pero acepta directamente el resultado sin tipar de `JSON.parse`:

$ "filter"(x) = {"username": x} $

entonces cualquier valor $x in cal(D)_"BSON"$ con claves en $cal(K)_"op"$ promueve silenciosamente un nodo hoja escalar a un subárbol operador dentro del motor de consultas. La invariante formal de seguridad requiere una función total de validación de esquema $V: "JSON" -> cal(S) union {bot}$ que garantice:

$ forall x in "dom"(V) : V(x) != bot ==> V(x) in cal(S) and V(x) in.not cal(D)_"BSON" $

Complementariamente, envolver explícitamente el escalar validado en `{"$eq": V(x)}` fija el nodo operador del árbol BSON independientemente del valor suministrado.

=== Fronteras de Confianza

La frontera de confianza se establece inmediatamente después del middleware `express.json()` mediante un validador estricto (`zod` o JSON Schema con `additionalProperties: false`). Todo cuerpo entrante es proyectado a un DTO tipado que rechaza objetos anidados, arreglos donde se espera un escalar y claves reservadas que comiencen por `$` o contengan el delimitador de ruta `.`.

#diagram-frame(
  caption: [Validación estricta de tipos primitivos entre el deserializador JSON de Express y el driver de MongoDB.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*`express.json()`* \ Árbol JSON arbitrario], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    node((1, 0), [*Esquema `zod`* \ Exige escalar `string`], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    node((2, 0), [*Filtro MongoDB* \ `{ field: { $eq: v } }`], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[cuerpo\ crudo], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[escalar\ puro], label-side: top, label-sep: 4pt),
    node((1, 1), [*HTTP `400`* \ Rechaza objetos BSON], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    edge((1, 0), (1, 1), "->", label: text(size: 7pt)[tipo\ inválido], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

En el antipatrón analizado, el manejador pasa propiedades de `req.body` directamente a `collection.findOne(...)` sin verificar que sean cadenas primitivas.

#code-block(
  title: "Antipatrón: paso directo de req.body a filtro MongoDB",
  lang: "javascript",
  ```javascript
  // Antipatrón: ausencia de validación de tipo primitivo antes de construir filtro BSON
  app.post("/api/directory/lookup", async (req, res) => {
    const { email, department } = req.body;
    const record = await db.collection("employees").findOne({
      email: email,
      department: department,
    });
    if (!record) return res.status(404).json({ error: "Not found" });
    return res.status(200).json({ name: record.name, role: record.role });
  });
  ```
)

=== Verificación de Invariantes

Las pruebas unitarias con `jest` validan dos propiedades: el rechazo de cualquier valor no primitivo (objetos o claves con prefijo `$`) antes de invocar la colección, y la construcción de filtros explícitos con `$eq` cuando los datos cumplen el esquema.

#code-block(
  title: "Pruebas unitarias de validación de tipos BSON en Jest",
  lang: "javascript",
  ```javascript
  const { LookupSchema, buildSafeFilter } = require("../src/directory");

  describe("MongoDB primitive schema invariants", () => {
    test("rejects nested objects where primitive strings are required", () => {
      const result = LookupSchema.safeParse({
        email: { "$eq": "ana@pukara.edu" },
        department: "engineering",
      });
      expect(result.success).toBe(false);
    });

    test("builds explicit $eq filter for validated scalar inputs", () => {
      const parsed = LookupSchema.parse({
        email: "ana@pukara.edu",
        department: "engineering",
      });
      expect(buildSafeFilter(parsed)).toEqual({
        email: { $eq: "ana@pukara.edu" },
        department: { $eq: "engineering" },
      });
    });
  });
  ```
)

=== Remediación

El parche valida la entrada con `zod` en modo estricto (`.strict()`), encapsula la comparación con `$eq` y proyecta explícitamente solo los campos autorizados en la consulta de MongoDB.

#code-block(
  title: "Parche defensivo: esquema estricto zod y operadores $eq explícitos",
  lang: "diff",
  ```diff
  --- a/src/routes/directory.js
  +++ b/src/routes/directory.js
  @@ -1,10 +1,22 @@
  +const { z } = require("zod");
  +
  +const LookupSchema = z.object({
  +  email: z.string().trim().email().max(160),
  +  department: z.string().trim().min(2).max(64).regex(/^[a-zA-Z0-9_-]+$/),
  +}).strict();
  +
   app.post("/api/directory/lookup", async (req, res) => {
  -  const { email, department } = req.body;
  -  const record = await db.collection("employees").findOne({
  -    email: email,
  -    department: department,
  -  });
  +  const parsed = LookupSchema.safeParse(req.body);
  +  if (!parsed.success) {
  +    return res.status(400).json({ error: "Invalid lookup payload" });
  +  }
  +  const { email, department } = parsed.data;
  +  const record = await db.collection("employees").findOne(
  +    { email: { $eq: email }, department: { $eq: department } },
  +    { projection: { _id: 0, name: 1, role: 1 } }
  +  );
     if (!record) return res.status(404).json({ error: "Not found" });
     return res.status(200).json({ name: record.name, role: record.role });
   });
  ```
)

== Acotación de Complejidad en GraphQL

El sexto caso de estudio analiza un servidor GraphQL implementado con FastAPI, Strawberry y SQLite. Dado que GraphQL expone un único endpoint (`POST /graphql`) donde el cliente define libremente la proyección del grafo, la seguridad no puede delegarse únicamente al enrutamiento HTTP tradicional: requiere análisis estático del AST GraphQL antes de ejecutar cualquier _resolver_, control de operaciones en lote (_batching_) y verificación de autorización granular por campo.

=== Fundamento Teórico

Un esquema GraphQL define un multigrafo dirigido tipado $G_S = (V_S, E_S)$ donde los vértices son tipos de objeto y las aristas son campos (posiblemente listas con cardinalidad media $b$). Toda consulta del cliente corresponde a un árbol de selección $Q$ enraizado en el tipo `Query`. Si $G_S$ contiene ciclos (por ejemplo, `Team -> members -> teams`) y el árbol $Q$ alcanza profundidad $d$, el coste acumulado de resolución crece exponencialmente:

$ W(Q) = sum_(v in Q) w(v) dot product_(u in "anc"(v)) "mult"(u), quad "con" W_"ciclo"(b, d) = sum_(k=0)^d b^k = (b^(d+1) - 1) / (b - 1) $

En un servidor defensivo, todo documento GraphQL entrante debe satisfacer tres predicados estáticos de admisión antes de pasar a la fase de ejecución:

$ "depth"(Q) <= D_"max" and "aliases"(Q) <= A_"max" and W(Q) <= W_"max" $

Además, si el transporte HTTP acepta arreglos de operaciones en lote $B = [Q_1, dots, Q_M]$, la cota global debe aplicarse sobre el lote completo: $|B| <= M_"max"$ y $sum_(i=1)^M W(Q_i) <= W_"batch"$. Finalmente, el acceso a cada campo sensible $f$ exige evaluar un predicado de autorización $"authz"("ctx", f) in {"permitir", "denegar"}$ directamente en el _resolver_, evitando suponer que el control en la raíz protege subgrafos alcanzables por otras aristas.

=== Fronteras de Confianza

En este diseño, la tubería de ejecución de Strawberry incorpora extensiones de validación sobre el AST (`QueryDepthLimiter`, `MaxAliasesLimiter` y un analizador de coste ponderado) junto con clases `BasePermission` en cada campo privilegiado y desactivación de introspección en entornos de producción.

#diagram-frame(
  caption: [Tubería de admisión estática y autorización por resolver en FastAPI + Strawberry GraphQL.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Documento GraphQL* \ Lote $|B| <= M_"max"$], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    node((1, 0), [*Análisis AST* \ Profundidad y Coste], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    node((2, 0), [*Resolvers + RBAC* \ `BasePermission`], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[parse], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[admitido], label-side: top, label-sep: 4pt),
    node((1, 1), [*Rechazo Estático* \ Sin consultar SQLite], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    edge((1, 0), (1, 1), "->", label: text(size: 7pt)[$W(Q) > W_"max"$], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El antipatrón expone un esquema con relaciones recursivas sin límite de profundidad ni coste, permite lotes ilimitados y carece de verificación de permisos en campos de auditoría interna.

#code-block(
  title: "Antipatrón: esquema GraphQL sin límites AST ni permisos por campo",
  lang: "python",
  ```python
  import strawberry

  @strawberry.type
  class Member:
      id: int
      name: str
      @strawberry.field
      def team(self) -> "Team":
          return load_team_for_member(self.id)

  @strawberry.type
  class Team:
      id: int
      name: str
      @strawberry.field
      def members(self) -> list[Member]:
          return load_members(self.id)

  @strawberry.type
  class Query:
      @strawberry.field
      def teams(self) -> list[Team]:
          return load_all_teams()
      @strawberry.field
      def audit_records(self) -> list[str]:
          # Antipatrón: campo privilegiado sin BasePermission
          return load_audit_records()

  schema_insecure = strawberry.Schema(query=Query)
  ```
)

=== Verificación de Invariantes

Las pruebas unitarias verifican que las consultas que superan la profundidad máxima son bloqueadas en fase de validación sin tocar SQLite, y que un contexto sin rol `admin` recibe un error de autorización al solicitar `auditRecords`.

#code-block(
  title: "Pruebas unitarias de límites de profundidad y permisos GraphQL (pytest)",
  lang: "python",
  ```python
  from app.graphql_schema import schema_safe

  def test_excessive_nesting_depth_is_rejected_statically():
      deep_query = """
      query {
        teams {
          members {
            team {
              members {
                team { id }
              }
            }
          }
        }
      }
      """
      result = schema_safe.execute_sync(deep_query, context_value={"role": "viewer"})
      assert result.errors is not None
      assert "depth" in result.errors[0].message.lower()

  def test_audit_records_requires_admin_permission():
      res_viewer = schema_safe.execute_sync(
          "{ auditRecords }", context_value={"role": "viewer"}
      )
      assert res_viewer.errors is not None
      assert "not authorized" in res_viewer.errors[0].message.lower()
  ```
)

=== Remediación

El parche añade las extensiones `QueryDepthLimiter(max_depth=4)`, `MaxAliasesLimiter(max_alias_count=10)`, `MaxTokensLimiter(max_token_count=300)` y una clase `IsAdminPermission(BasePermission)` aplicada al campo protegido, además de restringir el tamaño máximo de lote en el enrutador GraphQL.

#code-block(
  title: "Parche defensivo: límites AST, control de batching y permisos por resolver",
  lang: "diff",
  ```diff
  --- a/app/graphql_schema.py
  +++ b/app/graphql_schema.py
  @@ -1,4 +1,12 @@
   import strawberry
  +from strawberry.extensions import QueryDepthLimiter, MaxAliasesLimiter, MaxTokensLimiter
  +from strawberry.permission import BasePermission
  +
  +class IsAdminPermission(BasePermission):
  +    message = "User is not authorized to access audit records"
  +    def has_permission(self, source, info, **kwargs) -> bool:
  +        return info.context.get("role") == "admin"
  @@ -22,7 +30,15 @@
   @strawberry.type
   class Query:
       @strawberry.field
       def teams(self, limit: int = 20) -> list[Team]:
  -        return load_all_teams()
  -    @strawberry.field
  +        safe_limit = max(1, min(limit, 50))
  +        return load_all_teams(limit=safe_limit)
  +    @strawberry.field(permission_classes=[IsAdminPermission])
       def audit_records(self) -> list[str]:
           return load_audit_records()
   
  -schema_insecure = strawberry.Schema(query=Query)
  +schema_safe = strawberry.Schema(
  +    query=Query,
  +    extensions=[
  +        QueryDepthLimiter(max_depth=4),
  +        MaxAliasesLimiter(max_alias_count=10),
  +        MaxTokensLimiter(max_token_count=300),
  +    ],
  +)
  ```
)

#callout(
  kind: "morado",
  title: "Paginación Obligatoria y Mitigación del Problema N+1",
)[
  Limitar la profundidad del AST no basta si una sola lista devuelve miles de elementos sin paginar. Toda arista de cardinalidad múltiple en GraphQL debe exigir argumentos acotados (`limit <= 50`) y respaldarse con `DataLoader` para agrupar consultas SQLite por lote y prevenir el colapso por consultas $N+1$.
]

== Seguridad en WebSockets y gRPC

El séptimo y último caso de estudio traslada el análisis de fronteras de confianza hacia protocolos persistentes y binarios modernos: canales bidireccionales WebSocket (`RFC 6455`) en Node.js (`ws`) y llamadas a procedimientos remotos gRPC sobre HTTP/2 con serialización Protocol Buffers en Python (`grpcio`). Aunque ambos eliminan las ambigüedades léxicas de SQL, introducen fallos estructurales propios en el establecimiento de sesión (_handshake_), la exposición de metadatos de servicio y la autenticación por mensaje.

=== Fundamento Teórico

En WebSocket, el establecimiento de conexión ocurre mediante una petición HTTP `GET` con cabeceras `Connection: Upgrade` y `Upgrade: websocket`. A diferencia de las peticiones `fetch` o `XMLHttpRequest`, el modelo de seguridad del navegador *no aplica verificación CORS* sobre el _handshake_ WebSocket y adjunta automáticamente las credenciales ambientales (cookies). Por tanto, el servidor debe validar un predicado estricto sobre la cabecera `Origin` y el portador de sesión antes de responder `101 Switching Protocols`:

$ "Admit"_"WS"(o_"req", t_"req") <==> (o_"req" in cal(O)_"allow") and "VerifyToken"(t_"req") = "ok" $

donde $cal(O)_"allow"$ es una lista blanca exacta de orígenes autorizados (esquema, anfitrión y puerto) sin coincidencias parciales ni expresiones laxas.

En gRPC sobre HTTP/2, el contrato de servicio se define mediante mensajes tipados en Protocol Buffers (`proto3`). Si un servicio expone el módulo de reflexión (`grpc.reflection.v1alpha`) en producción junto con un canal sin cifrar (`add_insecure_port`), cualquier cliente en la red puede enumerar descriptores de paquetes, métodos y tipos Protobuf sin autenticación. La arquitectura defensiva exige *autenticación mutua TLS* (mTLS) donde tanto el servidor como el cliente presentan certificados firmados por una autoridad interna $cal(A)_"CA"$, combinada con un interceptor que verifica credenciales por cada RPC y la desactivación estricta de reflexión en entornos productivos:

$ "Admit"_"gRPC"(C_"client", m_"meta", "env") <==> "ValidCA"(C_"client", cal(A)_"CA") and "Authz"(m_"meta") and ("env" = "prod" ==> "reflect" = "off") $

=== Fronteras de Confianza

En esta arquitectura, la puerta de enlace WebSocket intercepta el evento de bajo nivel `httpServer.on("upgrade", ...)` antes de transferir el descriptor de socket a `WebSocketServer`, validando origen, token firmado y esquema de mensajes JSON entrantes. En paralelo, el microservicio gRPC carga credenciales X.509 con `require_client_auth=True`, registra un `grpc.ServerInterceptor` para validar tokens de servicio por invocación y omite el registro del servicio de reflexión en producción.

#diagram-frame(
  caption: [Validación en el handshake `Upgrade` de WebSocket y autenticación mutua mTLS + interceptor en gRPC.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Cliente Web / RPC* \ `Origin` o Cert X.509], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    node((1, 0), [*Guardia Transporte* \ `Origin` / mTLS], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    node((2, 0), [*Servicio WS / gRPC* \ Interceptor + Esquema], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[handshake], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[canal\ verificado], label-side: top, label-sep: 4pt),
    node((1, 1), [*Cierre Inmediato* \ `403` / `UNAUTHENTICATED`], stroke: 0.8pt, corner-radius: 4pt, inset: 6pt),
    edge((1, 0), (1, 1), "->", label: text(size: 7pt)[origen o\ cert inválido], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El antipatrón ilustra la configuración insegura en ambos extremos: un servidor WebSocket que acepta cualquier origen entrante y un servidor gRPC sin TLS con reflexión habilitada incondicionalmente.

#code-block(
  title: "Antipatrón: WebSocket sin verificación de Origin y gRPC sin mTLS ni control de reflexión",
  lang: "python",
  ```python
  # Antipatrón gRPC en Python: canal en claro, sin interceptor y reflexión abierta
  from concurrent import futures
  import grpc
  from grpc_reflection.v1alpha import reflection

  def serve_grpc_insecure(servicer, service_name: str):
      server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
      register_servicer(servicer, server)
      reflection.enable_server_reflection((service_name, reflection.SERVICE_NAME), server)
      server.add_insecure_port("[::]:50051")
      server.start()
      return server
  ```
)

=== Verificación de Invariantes

Las pruebas unitarias verifican ambas políticas: el rechazo de orígenes no incluidos en la lista blanca durante el _handshake_ WebSocket y la validación de que el constructor gRPC exige mTLS, interceptor de autenticación y reflexión desactivada en producción.

#code-block(
  title: "Pruebas unitarias de políticas de origen WebSocket y hardening gRPC (pytest)",
  lang: "python",
  ```python
  import pytest
  from app.transport_guard import validate_ws_origin, build_grpc_policy

  def test_ws_origin_requires_exact_allowlist_match():
      allowlist = {"https://app.pukara.edu", "https://admin.pukara.edu"}
      assert validate_ws_origin("https://app.pukara.edu", allowlist) is True
      assert validate_ws_origin("https://app.pukara.edu.external.example", allowlist) is False
      assert validate_ws_origin(None, allowlist) is False

  def test_grpc_production_policy_enforces_mtls_and_disables_reflection():
      policy = build_grpc_policy(env="production", require_client_auth=True, enable_reflection=False)
      assert policy.mtls_enabled is True
      assert policy.reflection_enabled is False

      with pytest.raises(ValueError):
          build_grpc_policy(env="production", require_client_auth=False, enable_reflection=True)
  ```
)

=== Remediación

El parche implementa la validación exacta de `Origin` y token durante el evento `upgrade` en Node.js y configura mTLS con `grpc.ssl_server_credentials`, interceptor de metadatos y bloqueo de reflexión en producción en Python.

#code-block(
  title: "Parche defensivo: lista blanca Origin en WS y mTLS sin reflexión en gRPC",
  lang: "diff",
  ```diff
  --- a/src/ws_gateway.js
  +++ b/src/ws_gateway.js
  @@ -1,6 +1,18 @@
  -const wss = new WebSocketServer({ server: httpServer });
  +const ALLOWED_ORIGINS = new Set(["https://app.pukara.edu"]);
  +const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });
  +
  +httpServer.on("upgrade", (req, socket, head) => {
  +  const origin = req.headers.origin;
  +  const token = req.headers["sec-websocket-protocol"];
  +  if (!origin || !ALLOWED_ORIGINS.has(origin) || !verifySessionToken(token)) {
  +    socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
  +    socket.destroy();
  +    return;
  +  }
  +  wss.handleUpgrade(req, socket, head, (ws) => wss.emit("connection", ws, req));
  +});
  --- a/app/grpc_server.py
  +++ b/app/grpc_server.py
  @@ -1,8 +1,19 @@
  -def serve_grpc_insecure(servicer, service_name: str):
  -    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
  +def serve_grpc_secure(servicer, tls_bundle, env: str = "production"):
  +    if env == "production" and not tls_bundle.root_ca_pem:
  +        raise ValueError("mTLS root CA certificate is required in production")
  +    creds = grpc.ssl_server_credentials(
  +        [(tls_bundle.server_key_pem, tls_bundle.server_cert_pem)],
  +        root_certificates=tls_bundle.root_ca_pem,
  +        require_client_auth=True,
  +    )
  +    server = grpc.server(
  +        futures.ThreadPoolExecutor(max_workers=8),
  +        interceptors=[TokenAuthInterceptor()],
  +    )
       register_servicer(servicer, server)
  -    reflection.enable_server_reflection((service_name, reflection.SERVICE_NAME), server)
  -    server.add_insecure_port("[::]:50051")
  +    # Reflexión deshabilitada explícitamente en producción
  +    server.add_secure_port("[::]:50051", creds)
       server.start()
       return server
  ```
)

#callout(
  kind: "cian",
  title: "Síntesis Arquitectónica del Capítulo IV (Ch'uya)",
)[
  A través de los siete casos de estudio analizados emerge una ley de conservación común para cualquier motor de datos o protocolo API: *la seguridad de la interpretación exige separar formalmente gramática, tipo y presupuesto de recursos antes de evaluar la entrada*. Consultas preparadas con AST inmutable, proyección constante de errores, tiempos de ejecución acotados, validación estricta de escalares frente a operadores BSON, límites estáticos en grafos GraphQL y autenticación mutua en canales persistentes constituyen en conjunto un sistema defensivo verificable mediante pruebas automatizadas deterministas.
]
