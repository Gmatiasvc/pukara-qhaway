#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "II",
  quechua: "Rikch'ay",
  quechua-meaning: "Reconocimiento e identidad verificable",
  title: "Autenticación Criptográfica",
  summary: "Fundamentos matemáticos de la teoría de la información, derivación de claves resistente a memoria, verificación en tiempo constante, integridad de tokens de identidad, generación pseudoaleatoria segura y cifrado autenticado en arquitecturas web modernas.",
  accent: rgb("#155e75"),
)

== Teoría de la Información Aplicada

En ingeniería de seguridad de software, la autenticación constituye la frontera primaria que separa a un agente anónimo de una identidad verificada dentro de un sistema distribuido. En quechua, _Rikch'ay_ alude al acto de reconocer la apariencia, el rostro y la identidad genuina de quien se presenta ante la fortaleza. Desde la perspectiva formal de la criptografía aplicada, verificar una identidad sin exponer secretos persistidos exige garantizar propiedades matemáticas verificables bajo un modelo de adversario realista: confidencialidad de credenciales en reposo, resistencia a búsqueda exhaustiva sin conexión, ausencia de canales laterales en tiempo de ejecución e integridad criptográfica en los artefactos de sesión emitidos tras la autenticación.

Gran parte de las fallas críticas de autenticación observadas en producción no provienen de rupturas criptoanalíticas sobre primitivas estandarizadas como `AES` o `SHA-256`, sino del acoplamiento incorrecto entre teoría de la información, selección de funciones de derivación de claves (_Key Derivation Functions_, KDF), gestión de aleatoriedad y diseño de protocolos. Esta sección establece el aparato matemático que rige los seis casos de estudio del capítulo sobre autenticación criptográfica en entornos de auditoría controlados.

=== Medidas de Entropía y Espacio Efectivo de Credenciales

Sea $cal(K)$ el conjunto finito de todos los secretos posibles generados por un mecanismo de emisión (una contraseña humana, una clave simétrica o un token de sesión). Cuando un secreto se construye seleccionando de manera independiente y uniforme $L$ símbolos de un alfabeto finito $Sigma$ de cardinalidad $|Sigma|$, el espacio de búsqueda posee tamaño $|cal(K)| = |Sigma|^L$. La *entropía de Hartley* $H_0(cal(K))$ cuantifica el número máximo de bits de incertidumbre en ese escenario ideal:

$ H_0 (cal(K)) = log_2 |cal(K)| = L dot log_2 |Sigma| $

Sin embargo, las contraseñas elegidas por usuarios humanos rara vez siguen una distribución uniforme. Patrones léxicos, sustituciones deterministas de caracteres y reutilización corporativa concentran la masa de probabilidad en un subconjunto reducido de $cal(K)$. Sea $X$ una variable aleatoria discreta que toma valores $x_1, x_2, dots, x_n in cal(K)$ con probabilidades $p_i = PP[X = x_i]$ tales que $sum_(i=1)^n p_i = 1$. La *entropía de Shannon* mide la incertidumbre media por observación:

$ H(X) = - sum_(i=1)^n p_i log_2 p_i $

En ingeniería defensiva, la entropía promedio puede resultar excesivamente optimista cuando existe una fracción pequeña de valores altamente probables. Para acotar el riesgo del peor caso frente a un intento de adivinación óptimo, se emplea la *min-entropía* $H_infinity (X)$, definida a partir de la probabilidad del evento más frecuente:

$ H_infinity (X) = - log_2 (max_(1 lt.eq i lt.eq n) p_i) $

Se cumple siempre la desigualdad fundamental $0 lt.eq H_infinity (X) lt.eq H(X) lt.eq H_0 (cal(K))$. La igualdad se alcanza únicamente cuando $X$ es uniforme sobre $cal(K)$. En presencia de reglas de mutación morfológica (por ejemplo, capitalización inicial, sufijos numéricos de año o sustituciones predecibles), un diccionario base $cal(D)$ transformado mediante un conjunto de reglas $cal(R)$ induce un espacio efectivo de prueba acotado por $|cal(D)| dot |cal(R)|$, muy inferior a $|Sigma|^L$. Si una organización exige contraseñas de longitud $L = 10$ sobre un alfabeto de $|Sigma| = 94$ caracteres ASCII imprimibles, la entropía de Hartley sugiere $H_0 approx 65.5$ bits; no obstante, si el usuario aplica una palabra de un léxico de $10^5$ términos seguida de cuatro dígitos, la entropía efectiva desciende a $log_2 (10^5 dot 10^4) approx 29.9$ bits.

#callout(kind: "azul", title: "Interpretación operacional de la min-entropía")[
  Mientras la entropía de Shannon describe el número esperado de preguntas binarias necesarias para identificar una muestra típica de $X$, la min-entropía $H_infinity (X)$ fija la cota superior de probabilidad de acierto en un único intento: $max_i p_i = 2^(-H_infinity (X))$. En el diseño de tokens de sesión, claves API y _salts_ criptográficos, el requisito mínimo estandarizado exige $H_infinity (X) gt.eq 128$ bits generados por un CSPRNG del sistema operativo.
]

=== Paradoja del Cumpleaños y Colisiones en Salts y Tokens

La unicidad de identificadores aleatorios, _salts_ de contraseñas y _nonces_ de cifrado autenticado está gobernada por la *paradoja del cumpleaños*. Supongamos que un generador uniforme emite $n$ valores independientes de $k$ bits (espacio de tamaño $N = 2^k$). La probabilidad de que todos los valores sean distintos es el producto $product_(j=0)^(n-1) (1 - j / 2^k)$. Empleando la aproximación $1 - u approx exp(-u)$ para $u << 1$, la probabilidad $p(n)$ de observar al menos una colisión entre los $n$ elementos satisface:

$ p(n) = 1 - product_(j=0)^(n-1) (1 - frac(j, 2^k)) approx 1 - exp (- frac(n (n - 1), 2 dot 2^k)) $

Despejando el número de muestras $n$ necesario para alcanzar una probabilidad de colisión objetivo $p in (0, 1)$, obtenemos el umbral cuadrático característico:

$ n approx sqrt(2^(k + 1) dot ln (frac(1, 1 - p))) $

Para $p = 0.5$, este umbral se simplifica a $n approx 1.177 dot 2^(k / 2)$. Las consecuencias arquitectónicas son inmediatas: un _salt_ o identificador de $k = 32$ bits alcanza un $50%$ de probabilidad de colisión con apenas $n approx 77,163$ registros, volumen trivial en una base de datos de producción. En contraste, con un _salt_ uniforme de $k = 128$ bits (16 bytes), incluso almacenando $n = 10^9$ usuarios distintos la probabilidad de colisión resulta menor que $1.5 times 10^(-21)$, eliminando la viabilidad de reutilización accidental y de tablas precalculadas compartidas.

=== Coste Computacional y Derivación de Claves Resistente a Memoria

Cuando una tabla de credenciales se filtra a causa de una falla de almacenamiento o control de acceso, la seguridad restante depende de la asimetría entre la tasa de verificación legítima en el servidor y la tasa máxima de evaluación $R$ (en hashes por segundo, `"H/s"`) alcanzable por hardware especializado (GPUs masivamente paralelas o ASICs). Si un espacio efectivo de candidatos tiene cardinalidad $|cal(K)_"eff"|$ y los candidatos se evalúan en orden uniforme sin repetición, el tiempo esperado para recuperar un secreto tras recorrer el $50%$ del espacio es:

$ EE[T_"crack"] = frac(|cal(K)_"eff"|, 2 dot R) $

Las funciones hash criptográficas de propósito general (`MD5`, `SHA-1`, `SHA-256`) fueron diseñadas explícitamente para maximizar velocidad y minimizar huella de memoria en hardware. En arquitecturas GPU modernas, $R$ supera $10^(10) "H/s"$ para `SHA-256` sin iteración, lo cual reduce el tiempo esperado de búsqueda sobre espacios de $32$ bits a fracciones de segundo. Para contrarrestar esta asimetría, las funciones de derivación de claves para contraseñas incorporan tres mecanismos complementarios:

1. *Sal única por credencial (`salt`):* Concatena al menos 16 bytes aleatorios por registro, garantizando que contraseñas idénticas produzcan digests distintos y anulando el precomputo global.
2. *Factor de trabajo temporal (`t` o `iterations`):* Obliga a encadenar miles de rondas secuenciales no paralelizables por cada candidato evaluado.
3. *Resistencia a memoria (`memory-hardness`):* Exige llenar y acceder pseudoaleatoriamente a una matriz de RAM de tamaño $m$ durante la derivación, penalizando arquitecturas GPU y ASIC cuyo ancho de banda y memoria local por núcleo son limitados.

En `PBKDF2-HMAC-SHA256`, la derivación encadena $c$ iteraciones de `HMAC` sobre cada bloque de salida $T_i = U_1 plus.o U_2 plus.o dots.c plus.o U_c$ donde $U_j = "PRF"(P, U_(j-1))$, por lo que su coste temporal escala linealmente con $c$ mientras su huella de memoria permanece constante ($cal(O)(1)$), haciéndolo vulnerable a aceleración en ASICs. En `bcrypt`, la expansión de clave `Eksblowfish` fija $2^("cost")$ rondas sobre un estado de memoria fijo de $4 "KiB"$, dificultando parcialmente las GPUs antiguas pero manteniendo un uso de RAM insuficiente frente a FPGAs actuales.

Finalmente, *Argon2id* (RFC 9106, ganador de la _Password Hashing Competition_) combina protección frente a canales laterales dependientes de la contraseña en la primera mitad de la primera pasada (`Argon2i`, indexación independiente de datos) con resistencia máxima a compromisos tiempo-memoria en las pasadas posteriores (`Argon2d`, indexación dependiente de datos). Su coste integrado en área-tiempo (AT, _Area-Time complexity_) sobre una memoria de $m$ bloques de $1 "KiB"$, $t$ iteraciones y $p$ carriles de paralelismo satisface:

$ C_"Argon2id" (m, t, p) prop t dot m quad "con latencia de verificación" quad T_"verify" approx frac(t dot m, p dot B_"mem") $

donde $B_"mem"$ representa el ancho de banda efectivo de memoria del procesador defensor. La siguiente tabla contrasta las primitivas empleadas a lo largo del capítulo y sus parámetros defensivos de referencia recomendados por OWASP y NIST SP 800-63B.

#figure(
  caption: [Comparativa estructural de funciones de resumen y derivación de claves para credenciales.],
  table(
    columns: (1.25fr, 0.9fr, 1.05fr, 1.3fr, 1.2fr),
    stroke: 0.5pt + rgb("#cbd5e1"),
    inset: 6pt,
    align: left,
    fill: (_, row) => if row == 0 { rgb("#f1f5f9") } else if calc.odd(row) { white } else { rgb("#f8fafc") },
    table.header(
      [*Primitiva*], [*Salt nativa*], [*Memoria RAM*], [*Coste típico*], [*Estado defensivo*],
    ),
    [`MD5` / `SHA-1`], [No], [$cal(O)(1)$], [1 pasada], [Obsoleto e inseguro],
    [`SHA-256` puro], [No], [$cal(O)(1)$], [1 pasada], [Solo integridad, no KDF],
    [`PBKDF2-HMAC-SHA256`], [Sí], [$cal(O)(1)$], [$c gt.eq 600,000$], [Aceptable bajo FIPS],
    [`bcrypt`], [Sí (128 b)], [$4 "KiB"$ fija], [`cost` $gt.eq 12$], [Válido (límite 72 bytes)],
    [`Argon2id`], [Sí (128 b)], [$m gt.eq 19 "MiB"$], [$t gt.eq 2, p = 1$], [Recomendado estándar],
  ),
)

=== Comparación en Tiempo Constante y Canales Laterales Temporales

La seguridad de una rutina de autenticación no depende únicamente de la fortaleza matemática del secreto, sino de la independencia entre el tiempo de ejecución y el contenido del secreto. Consideremos una comparación estándar de dos cadenas de longitud $L$, $A = (a_0, dots, a_(L-1))$ y $B = (b_0, dots, b_(L-1))$, implementada con retorno temprano (`==` en Python o `===` en JavaScript). Si $A$ y $B$ coinciden en exactamente $k$ bytes iniciales antes de diferir en la posición $k$, el número de comparaciones elementales ejecutadas es $k + 1$, generando una duración de ejecución:

$ T_"eq" (k) = T_"base" + (k + 1) dot delta_"byte" + epsilon $

donde $delta_"byte"$ es el incremento temporal por byte procesado y $epsilon$ modela el ruido estocástico del planificador del sistema operativo y de la red local. En un entorno LAN aislado, donde la varianza $sigma^2$ del ruido de red es reducida, un evaluador que repite $M$ mediciones por candidato logra comprimir el error estándar de la media proporcionalmente a $sigma / sqrt(M)$. La razón señal-ruido (_Signal-to-Noise Ratio_, SNR) para distinguir $k + 1$ bytes coincidentes frente a $k$ bytes crece según:

$ "SNR"(M) = frac(delta_"byte" dot sqrt(M), sigma) $

Cuando $"SNR"(M)$ supera el umbral de significancia estadística, la complejidad de recuperación de un token de $L$ símbolos sobre un alfabeto $Sigma$ colapsa desde búsqueda exponencial $cal(O)(|Sigma|^L)$ hasta descubrimiento secuencial lineal $cal(O)(L dot |Sigma|)$. La mitigación estructural exige una función de comparación en tiempo constante (`hmac.compare_digest` en Python, `crypto.timingSafeEqual` en Node.js) que acumula el OR bit a bit de las diferencias XOR sobre la totalidad de los $L$ bytes sin ramificaciones condicionales dependientes de datos:

$ d = op("OR", limits: #true)_(i=0)^(L-1) (a_i plus.o b_i), quad "retornando" quad (d = 0) $

En esta formulación, el tiempo de ejecución $T_"cmp" = T_"base" + L dot delta_"byte"$ es estrictamente independiente de $k$, anulando por construcción la dependencia estadística entre latencia y prefijo coincidente.

=== Generadores Pseudoaleatorios (PRNG) frente a CSPRNG

Todo token de recuperación de contraseña, identificador de sesión o _nonce_ criptográfico requiere impredictibilidad hacia adelante y hacia atrás (_forward and backward secrecy_). Sin embargo, las bibliotecas estándar incluyen generadores estadísticos rápidos como el _Mersenne Twister_ (`MT19937`), predeterminado en el módulo `random` de Python. `MT19937` evoluciona un vector de estado interno de $n = 624$ palabras de $32$ bits (totalizando $19,937$ bits efectivos) mediante una relación de recurrencia lineal sobre el cuerpo finito $FF_2$:

$ x_(k+n) = x_(k+m) plus.o ((x_k^u | x_(k+1)^l) dot A) $

donde $m = 397$, $x_k^u$ denota el bit más significativo, $x_(k+1)^l$ los 31 bits inferiores y $A$ es una matriz compañera de $32 times 32$ sobre $FF_2$. Cada salida de 32 bits se obtiene aplicando una transformación de atemperado (_tempering_) $y_k = T(x_k)$ compuesta exclusivamente por desplazamientos y operaciones XOR con máscaras constantes, la cual es biyectiva e invertible en tiempo constante. En consecuencia, observar $624$ salidas consecutivas de 32 bits permite invertir $T^(-1)(y_k)$ para reconstruir el estado interno completo y predecir el 100% de las salidas futuras y pasadas. Además, cuando el generador se inicializa con una semilla de baja entropía como la marca temporal Unix (`int(time.time())`), el espacio de búsqueda de estados iniciales se reduce a unas pocas decenas de miles de valores por día.

Un generador criptográficamente seguro (*CSPRNG*), como `getrandom(2)` en el kernel Linux (expuesto vía `secrets` en Python o `crypto.randomBytes` en Node.js), extrae entropía física del entorno y mantiene un estado interno procesado por primitivas no lineales unidireccionales (como `ChaCha20` o `BLAKE2s`), garantizando que ninguna secuencia polinomial de observaciones permita distinguir sus salidas del ruido uniforme ideal con ventaja no despreciable.

=== Modos de Operación en Cifrado por Bloques y Cifrado Autenticado

Sea $E_K : {0, 1}^b arrow.r {0, 1}^b$ una permutación pseudoaleatoria (por ejemplo `AES` con tamaño de bloque $b = 128$ bits, es decir 16 bytes) y $D_K = E_K^(-1)$ su inversa. Para cifrar mensajes de longitud arbitraria divididos en bloques $P_1, P_2, dots, P_m$, el modo de operación define cómo se encadenan las invocaciones a $E_K$:

- *Electronic Codebook (`AES-ECB`):* Aplica $C_i = E_K(P_i)$ de forma independiente a cada bloque. Al ser determinista y carecer de vector de inicialización, bloques de texto claro idénticos producen bloques cifrados idénticos ($P_i = P_j arrow.r.double C_i = C_j$), preservando estructura estadística y permitiendo el reordenamiento o sustitución arbitraria de bloques (_block shuffling_) sin detectar alteraciones.
- *Cipher Block Chaining (`AES-CBC`):* Introduce un vector de inicialización aleatorio $"IV" = C_0$ y define cifrado y descifrado mediante:

$ C_i = E_K (P_i plus.o C_(i-1)), quad P_i = D_K (C_i) plus.o C_(i-1) $

Dado que `AES-CBC` exige que la longitud del mensaje sea múltiplo de $B = 16$ bytes, se aplica relleno `PKCS#7`, añadiendo $v in {1, dots, 16}$ bytes cada uno con valor hexadecimal igual a $v$. Crucialmente, `AES-CBC` proporciona confidencialidad pasiva pero *no garantiza integridad*. Si un servicio devuelve señales distinguibles entre un error de relleno `PKCS#7` inválido y un error de lógica de aplicación posterior al descifrado, expone un *oráculo de relleno* (_Padding Oracle_). Modificando el byte $j$ del bloque previo $C'_(i-1)[j]$ hasta que el oráculo acepte el relleno válido $v$, el evaluador deduce el estado intermedio $I_i[j] = D_K(C_i)[j] = C'_(i-1)[j] plus.o v$ y recupera el texto claro original $P_i[j] = I_i[j] plus.o C_(i-1)[j]$. El número máximo de consultas por bloque de 16 bytes es lineal:

$ Q_"max" ("bloque") = 16 times 256 = 4,096 quad "consultas," quad Q_"avg" ("bloque") approx 16 times 128 = 2,048 $

#callout(kind: "morado", title: "Principio de Cifrado Autenticado (AEAD)")[
  Ningún esquema moderno de cookies, tokens cifrados o almacenamiento de secretos debe emplear modos sin autenticación como `ECB` o `CBC` aislado. La ingeniería criptográfica contemporánea adopta primitivas *AEAD* (_Authenticated Encryption with Associated Data_), como `AES-256-GCM` o `ChaCha20-Poly1305`, que vinculan el texto cifrado, el _nonce_ y los metadatos asociados mediante una etiqueta de autenticación verificada en tiempo constante _antes_ de devolver cualquier byte descifrado.
]


== Almacenamiento Seguro de Credenciales

El almacenamiento de credenciales mediante funciones de resumen criptográfico rápidas sin sal (`MD5` o `SHA-1`) constituye uno de los antipatrones históricos más persistentes en sistemas heredados. En el primer caso de estudio sobre almacenamiento de credenciales (implementado sobre Python Flask y SQLite), se estudia formalmente por qué un resumen determinista sin aleatoriedad por registro destruye la confidencialidad masiva de una base de datos y cómo diseñar una migración progresiva sin interrumpir la disponibilidad de cuentas activas.

=== Fundamento Teórico

Sea $H : {0, 1}^* arrow.r {0, 1}^d$ una función hash determinista sin sal (con $d = 128$ bits para `MD5` o $d = 160$ bits para `SHA-1`). El mapeo $p arrow.r.bar H(p)$ exhibe dos debilidades estructurales cuando se aplica a un catálogo de $N$ usuarios:

1. *Equivalencia observable de credenciales:* Si dos usuarios $u_i$ y $u_j$ seleccionan la misma contraseña $p$, sus registros almacenados son idénticos ($H(p_i) = H(p_j)$), filtrando reutilización interna sin siquiera invertir $H$.
2. *Amortización global del precomputo:* Un evaluador puede precalcular tablas de búsqueda o tablas arcoíris (_time-memory trade-off_ de Hellman) sobre un espacio de candidatos $cal(K)_"eff"$ una sola vez. El producto entre la memoria almacenada $M$ y el tiempo de consulta $T$ satisface la cota clásica $M dot T^(1/2) approx |cal(K)_"eff"|$, de modo que la verificación simultánea contra $N$ cuentas cuesta $cal(O)(1)$ evaluaciones adicionales por usuario en lugar de escalar linealmente con $N$.

Al introducir una sal criptográfica independiente $s_i in {0, 1}^(128)$ generada mediante un CSPRNG por cada credencial y sustituir $H$ por una función de derivación de claves `"KDF"(p_i, s_i; theta)` con parámetros de coste $theta$, cada usuario ocupa un dominio matemático disjunto. Por la paradoja del cumpleaños establecida previamente, la probabilidad de que dos registros entre $N$ usuarios compartan sal es acotada por $p_"col" lt.eq N^2 / 2^(129)$. En consecuencia, el coste de búsqueda sobre $N$ cuentas crece de manera estrictamente proporcional a $N$:

$ C_"total" (N) = N dot frac(|cal(K)_"eff"|, 2) dot C_"KDF" (theta) $

=== Fronteras de Confianza

En esta arquitectura, el servidor Flask recibe credenciales en el borde HTTP sobre TLS y consulta la tabla `users` en SQLite. La frontera de confianza crítica se sitúa entre la capa de aplicación y el archivo de base de datos persistente: el modelo de amenazas asume que un respaldo o instantánea de SQLite podría quedar expuesto en reposo, por lo que la tabla `users` no debe contener secretos recuperables ni resúmenes comparables entre filas.

#diagram-frame(caption: [Flujo de verificación y migración progresiva de credenciales en Flask y SQLite.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.75pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.8pt + rgb("#475569"),
    node((0, 0), align(center)[*Cliente HTTPS* \ #text(size: 7.5pt)[`POST /auth/login`]], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), width: 32mm, inset: 6pt),
    node((1, 0), align(center)[*Servicio Flask* \ #text(size: 7.5pt)[Verificador KDF]], fill: rgb("#f3f6fb"), stroke: 0.8pt + rgb("#1e3a8a"), width: 34mm, inset: 6pt),
    node((2, 0), align(center)[*SQLite `users`* \ #text(size: 7.5pt)[`phc_hash` versionado]], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), width: 34mm, inset: 6pt),
    node((1, 1), align(center)[*Migración Lazy* \ #text(size: 7.5pt)[Rehash `scrypt` + sal]], fill: rgb("#fcf6f3"), stroke: 0.8pt + rgb("#9a3412"), width: 34mm, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[credencial], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", label: text(size: 7pt)[SELECT], label-side: top, label-sep: 4pt),
    edge((1, 0), (1, 1), "->", label: text(size: 7pt)[si prefijo\ legacy], label-side: right, label-sep: 4pt),
    edge((1, 1), (2, 0), "->", label: text(size: 7pt)[UPDATE], label-side: left, label-sep: 4pt),
  )
]

#callout(kind: "verde", title: "Formato autodescriptivo en base de datos")[
  Almacenar el algoritmo, los parámetros de coste, la sal codificada en Base64 y el derivado en una única cadena estructurada (formato PHC, por ejemplo `$scrypt$n=32768,r=8,p=1$<salt>$<hash>`) evita columnas paralelas desincronizadas y permite elevar parámetros de coste en futuras rotaciones sin migraciones destructivas del esquema SQL.
]

=== Diagnóstico del Defecto

El antipatrón presente en la versión inicial deriva directamente la clave mediante `hashlib.md5` sin sal ni iteraciones y compara cadenas con el operador `==`:

#code-block(title: "src/auth/app.py (antipatrón inseguro sin sal)", lang: "python", ```python
import hashlib
import sqlite3
from flask import Flask, jsonify, request

app = Flask(__name__)

def legacy_digest(password: str) -> str:
    # Antipatrón: MD5 determinista sin sal ni factor de trabajo
    return hashlib.md5(password.encode("utf-8")).hexdigest()

@app.post("/auth/register")
def register():
    data = request.get_json(force=True)
    digest = legacy_digest(data["password"])
    with sqlite3.connect("auth.db") as conn:
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (data["username"], digest),
        )
    return jsonify({"status": "created"}), 201

@app.post("/auth/login")
def login():
    data = request.get_json(force=True)
    with sqlite3.connect("auth.db") as conn:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE username = ?",
            (data["username"],),
        ).fetchone()
    if row and row[0] == legacy_digest(data["password"]):
        return jsonify({"authenticated": True}), 200
    return jsonify({"authenticated": False}), 401
```)

=== Verificación de Invariantes

La verificación defensiva automatizada mediante `pytest` valida tres invariantes criptográficas irrenunciables antes de aprobar cualquier cambio en el repositorio: unicidad probabilística para contraseñas idénticas, longitud mínima de sal de 128 bits y actualización transparente de registros heredados tras una autenticación legítima.

#code-block(title: "tests/test_salted_kdf.py (verificación de invariantes)", lang: "python", ```python
import base64
from app.security import hash_password, verify_and_upgrade

def test_identical_passwords_produce_distinct_salted_hashes():
    h1 = hash_password("Pukara#2026!Seguro")
    h2 = hash_password("Pukara#2026!Seguro")
    assert h1 != h2
    assert h1.startswith("scrypt$32768$8$1$")
    salt_b64 = h1.split("$")[4]
    assert len(base64.b64decode(salt_b64)) >= 16

def test_legacy_record_upgrades_transparently_on_valid_login():
    legacy = "legacy-sha1$5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"
    ok, upgraded = verify_and_upgrade("password", legacy)
    assert ok is True
    assert upgraded is not None and upgraded.startswith("scrypt$")
```)

=== Remediación

La remediación sustituye `MD5` por `hashlib.scrypt` con parámetros resistentes a memoria (`n=32768`, `r=8`, `p=1`), sal única de 16 bytes proveniente de `os.urandom` y comparación en tiempo constante con `hmac.compare_digest`. Para entornos con cuentas activas heredadas, se encapsula una estrategia de migración perezosa (_lazy rehashing_) que invalida el prefijo antiguo en el primer inicio de sesión correcto y fija una fecha límite de caducidad para cuentas inactivas.

#code-block(title: "Parche defensivo: derivación scrypt con sal única y migración segura", lang: "diff", ```diff
--- a/src/auth/app.py
+++ b/src/auth/app.py
@@ -1,19 +1,46 @@
+import base64
 import hashlib
+import hmac
+import os
 import sqlite3
 from flask import Flask, jsonify, request
 
 app = Flask(__name__)
+SCRYPT_N, SCRYPT_R, SCRYPT_P, DK_LEN = 32768, 8, 1, 32
 
-def legacy_digest(password: str) -> str:
-    # Antipatrón: MD5 determinista sin sal ni factor de trabajo
-    return hashlib.md5(password.encode("utf-8")).hexdigest()
+def hash_password(password: str) -> str:
+    salt = os.urandom(16)
+    dk = hashlib.scrypt(
+        password.encode("utf-8"),
+        salt=salt,
+        n=SCRYPT_N,
+        r=SCRYPT_R,
+        p=SCRYPT_P,
+        maxmem=64 * 1024 * 1024,
+        dklen=DK_LEN,
+    )
+    return (
+        f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}$"
+        f"{base64.b64encode(salt).decode()}$"
+        f"{base64.b64encode(dk).decode()}"
+    )
+
+def verify_password(password: str, stored: str) -> bool:
+    parts = stored.split("$")
+    if len(parts) != 6 or parts[0] != "scrypt":
+        return False
+    n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
+    salt = base64.b64decode(parts[4])
+    expected = base64.b64decode(parts[5])
+    candidate = hashlib.scrypt(
+        password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
+        maxmem=64 * 1024 * 1024, dklen=len(expected),
+    )
+    return hmac.compare_digest(candidate, expected)
 
 @app.post("/auth/register")
 def register():
     data = request.get_json(force=True)
-    digest = legacy_digest(data["password"])
+    digest = hash_password(data["password"])
     with sqlite3.connect("auth.db") as conn:
         conn.execute(
             "INSERT INTO users (username, password_hash) VALUES (?, ?)",
@@ -28,6 +55,6 @@
             "SELECT password_hash FROM users WHERE username = ?",
             (data["username"],),
         ).fetchone()
-    if row and row[0] == legacy_digest(data["password"]):
+    if row and verify_password(data["password"], row[0]):
         return jsonify({"authenticated": True}), 200
     return jsonify({"authenticated": False}), 401
```)

== Derivación Resistente a Memoria

En plataformas con exposición directa a clientes automatizados e integraciones máquina-a-máquina, coexisten dos planos de autenticación con requisitos criptográficos distintos: contraseñas humanas de entropía moderada y claves API de alta entropía. El segundo caso de estudio (FastAPI y PostgreSQL) aborda simultáneamente la calibración de `Argon2id` para maximizar el coste de búsqueda fuera de línea y la eliminación de canales laterales temporales en la validación de claves API.

=== Fundamento Teórico

De acuerdo con la especificación RFC 9106, `Argon2id` parametriza su ejecución mediante la tupla $(m, t, p)$, donde $m$ es la memoria asignada en kibibytes, $t$ el número de pasadas sobre la matriz de memoria y $p$ el grado de paralelismo en carriles. La primera mitad de la primera pasada emplea direccionamiento independiente de los datos (`Argon2i`) para mitigar fugas por caché de CPU, mientras que los segmentos restantes emplean direccionamiento dependiente de los datos (`Argon2d`) para penalizar compromisos tiempo-memoria en aceleradores hardware.

El diseñador debe calibrar $(m, t, p)$ sujeto a dos restricciones opuestas: garantizar una latencia defensiva mínima $T_"verify" in [150 "ms", 400 "ms"]$ en el servidor de producción sin inducir denegación de servicio bajo concurrencia máxima $lambda_"max"$ (solicitudes por segundo). Si el servidor dispone de $M_"srv"$ bytes de RAM reservados para autenticación y $C_"cpu"$ núcleos dedicados, la capacidad concurrente segura $K_"conc"$ está acotada por:

$ K_"conc" = min (floor(frac(M_"srv", m)), floor(frac(C_"cpu", p))), quad lambda_"max" lt.eq frac(K_"conc", T_"verify") $

Por otra parte, para claves API generadas con al menos $256$ bits de entropía uniforme, el uso de `Argon2id` en cada petición HTTP resultaría innecesario y degradaría el rendimiento. En este plano basta persistir un resumen `SHA-256` o `HMAC-SHA256` con clave de servidor (_pepper_) y validar mediante comparación en tiempo constante (`hmac.compare_digest`), garantizando que la diferencia temporal media $Delta T(k)$ para cualquier prefijo coincidente de longitud $k$ satisfaga $Delta T(k) = 0$ y que la razón señal-ruido del canal lateral se anule idénticamente.

=== Fronteras de Confianza

En este diseño, FastAPI separa estrictamente el flujo interactivo de inicio de sesión del flujo de acceso programático mediante un semáforo acotado de concurrencia (`asyncio.Semaphore`) que aísla la memoria consumida por `Argon2id` y un servicio dedicado de verificación de encabezados `X-API-Key` sobre PostgreSQL.

#diagram-frame(caption: [Separación de planos de autenticación en FastAPI y PostgreSQL.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.75pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.8pt + rgb("#475569"),
    node((0, 0), align(center)[*Usuario Web* \ #text(size: 7.5pt)[Contraseña humana]], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), width: 32mm, inset: 6pt),
    node((1, 0), align(center)[*FastAPI + Pool* \ #text(size: 7.5pt)[`Argon2id` acotado]], fill: rgb("#f3f6fb"), stroke: 0.8pt + rgb("#1e3a8a"), width: 34mm, inset: 6pt),
    node((2, 0), align(center)[*PostgreSQL* \ #text(size: 7.5pt)[`users.phc_hash`]], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), width: 32mm, inset: 6pt),
    node((0, 1), align(center)[*Cliente API* \ #text(size: 7.5pt)[`X-API-Key`]], fill: rgb("#fcf6f3"), stroke: 0.8pt + rgb("#9a3412"), width: 32mm, inset: 6pt),
    node((1, 1), align(center)[*Verificador MAC* \ #text(size: 7.5pt)[`compare_digest`]], fill: rgb("#f6f4fb"), stroke: 0.8pt + rgb("#4c1d95"), width: 34mm, inset: 6pt),
    node((2, 1), align(center)[*PostgreSQL* \ #text(size: 7.5pt)[`api_keys.hmac`]], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), width: 32mm, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[login], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", label: text(size: 7pt)[SELECT], label-side: top, label-sep: 4pt),
    edge((0, 1), (1, 1), "->", label: text(size: 7pt)[header], label-side: bottom, label-sep: 4pt),
    edge((1, 1), (2, 1), "<->", label: text(size: 7pt)[por `key_id`], label-side: bottom, label-sep: 4pt),
  )
]

#callout(kind: "azul", title: "Mitigación de enumeración temporal de usuarios")[
  Si el servidor ejecuta `Argon2id` únicamente cuando `SELECT` devuelve una fila, la diferencia entre responder en $2 "ms"$ (usuario inexistente) y $220 "ms"$ (usuario existente) expone un oráculo de enumeración de cuentas. Ejecutar una verificación sintética contra un hash _dummy_ precalculado iguala ambas ramas de latencia.
]

=== Diagnóstico del Defecto

En el antipatrón analizado, las contraseñas emplean un resumen `SHA-256` con sal pero sin coste de memoria, mientras que la verificación de `X-API-Key` realiza una comparación directa con retorno temprano sobre texto plano almacenado en PostgreSQL:

#code-block(title: "src/auth/verifier.py (antipatrón sin resistencia a memoria ni tiempo constante)", lang: "python", ```python
import hashlib
from fastapi import Depends, Header, HTTPException

def insecure_verify_password(password: str, salt: str, expected_hex: str) -> bool:
    # Antipatrón: SHA-256 rápido O(1) en memoria y comparación '=='
    digest = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return digest == expected_hex

async def verify_api_key(
    x_api_key: str = Header(...),
    db=Depends(get_db),
):
    key_id, _, secret = x_api_key.partition(".")
    record = await db.fetchrow(
        "SELECT raw_secret FROM api_keys WHERE key_id = $1 AND active = TRUE",
        key_id,
    )
    # Antipatrón: secreto en claro en BD y retorno temprano con '=='
    if not record or record["raw_secret"] != secret:
        raise HTTPException(status_code=401, detail="Invalid API key")
    return key_id
```)

=== Verificación de Invariantes

La batería `pytest` comprueba que el generador `Argon2id` cumple los umbrales de memoria y pasadas definidos por la política institucional, solicita _rehash_ automático si los parámetros se endurecen y verifica la validación en tiempo constante sobre el HMAC del secreto API.

#code-block(title: "tests/test_argon2_timing.py (pruebas unitarias defensivas)", lang: "python", ```python
import hmac
import hashlib
from app.auth import ph, hash_user_password, verify_user_password, compute_api_hmac

def test_argon2id_meets_owasp_memory_and_time_floors():
    encoded = hash_user_password("Clave#Investigacion2026")
    assert encoded.startswith("$argon2id$v=19$m=65536,t=3,p=1$")
    assert verify_user_password("Clave#Investigacion2026", encoded) is True
    assert verify_user_password("ClaveIncorrecta", encoded) is False

def test_api_key_hmac_verification_is_exact_and_constant_time():
    pepper = b"server-only-kms-derived-32-byte!"
    stored_mac = compute_api_hmac(pepper, "key_01", "s3cr3t_256bit_token_value")
    valid_mac = compute_api_hmac(pepper, "key_01", "s3cr3t_256bit_token_value")
    prefix_mac = compute_api_hmac(pepper, "key_01", "s3cr3t_256bit_token_valuX")
    assert hmac.compare_digest(stored_mac, valid_mac) is True
    assert hmac.compare_digest(stored_mac, prefix_mac) is False
```)

=== Remediación

La remediación incorpora `argon2-cffi` configurado con `memory_cost=65536` ($64 "MiB"$), `time_cost=3` y `parallelism=1`, ejecuta verificación sintética frente a usuarios ausentes y sustituye el almacenamiento en claro de claves API por resúmenes `HMAC-SHA256` validados con `hmac.compare_digest`.

#code-block(title: "Parche defensivo: Argon2id calibrado y verificación HMAC en tiempo constante", lang: "diff", ```diff
--- a/src/auth/verifier.py
+++ b/src/auth/verifier.py
@@ -1,19 +1,45 @@
+import asyncio
 import hashlib
+import hmac
+import os
+from argon2 import PasswordHasher, Type
+from argon2.exceptions import VerifyMismatchError
 from fastapi import Depends, Header, HTTPException
 
-def insecure_verify_password(password: str, salt: str, expected_hex: str) -> bool:
-    # Antipatrón: SHA-256 rápido O(1) en memoria y comparación '=='
-    digest = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
-    return digest == expected_hex
+ph = PasswordHasher(
+    time_cost=3, memory_cost=65536, parallelism=1,
+    hash_len=32, salt_len=16, type=Type.ID,
+)
+DUMMY_HASH = ph.hash("dummy-constant-latency-guard")
+ARGON2_SEMAPHORE = asyncio.Semaphore(4)
+API_PEPPER = os.environ["API_KEY_PEPPER"].encode("utf-8")
+
+async def verify_user_password(password: str, stored_hash: str | None) -> bool:
+    target = stored_hash or DUMMY_HASH
+    async with ARGON2_SEMAPHORE:
+        try:
+            matched = await asyncio.to_thread(ph.verify, target, password)
+        except VerifyMismatchError:
+            return False
+    return bool(matched and stored_hash is not None)
+
+def compute_api_hmac(pepper: bytes, key_id: str, secret: str) -> str:
+    msg = f"{key_id}:{secret}".encode("utf-8")
+    return hmac.new(pepper, msg, hashlib.sha256).hexdigest()
 
 async def verify_api_key(
     x_api_key: str = Header(...),
     db=Depends(get_db),
 ):
     key_id, sep, secret = x_api_key.partition(".")
+    if not sep or not key_id or not secret:
+        raise HTTPException(status_code=401, detail="Invalid API key")
     record = await db.fetchrow(
-        "SELECT raw_secret FROM api_keys WHERE key_id = $1 AND active = TRUE",
+        "SELECT secret_hmac FROM api_keys WHERE key_id = $1 AND active = TRUE",
         key_id,
     )
-    # Antipatrón: secreto en claro en BD y retorno temprano con '=='
-    if not record or record["raw_secret"] != secret:
+    expected = record["secret_hmac"] if record else "0" * 64
+    candidate = compute_api_hmac(API_PEPPER, key_id, secret)
+    if not (record and hmac.compare_digest(candidate, expected)):
         raise HTTPException(status_code=401, detail="Invalid API key")
     return key_id
```)

== Validación Estricta de Tokens JWT

Los _JSON Web Tokens_ (RFC 7519) trasladan el estado de identidad al cliente mediante aserciones firmadas criptográficamente. Cuando un servidor delega la elección del algoritmo de verificación a un campo no autenticado dentro de la propia cabecera del token, o firma tokens con secretos simétricos de baja entropía, la frontera de autenticación colapsa por completo. El tercer caso de estudio (Node.js, Express y Redis) analiza estos dos fallos estructurales y formaliza el diseño de un verificador de lista blanca estricta con revocación respaldada por caché.

=== Fundamento Teórico

Un token JWS compacto (RFC 7515) es una tupla codificada en Base64URL sin relleno $T = (E_H, E_P, E_S)$ separada por puntos, donde $E_H$ serializa la cabecera JSON (incluyendo `"alg"`), $E_P$ serializa las reclamaciones (`sub`, `iss`, `aud`, `exp`, `jti`) y $E_S$ representa la etiqueta de autenticación sobre el mensaje $M = E_H || "." || E_P$. Bajo `HS256`, la firma es un código de autenticación de mensajes con clave compartida:

$ S = "HMAC-SHA256" (K, M) = "SHA256" ((K plus.o "opad") || "SHA256" ((K plus.o "ipad") || M)) $

Dos propiedades matemáticas determinan la solidez del esquema:

1. *Inmutabilidad del algoritmo esperado:* La cabecera $E_H$ forma parte de la entrada no confiable recibida desde la red. Si el verificador confía en el valor `"alg"` declarado en $E_H$ y acepta el identificador `"none"` (definido en RFC 7515 únicamente para estructuras no aseguradas), la ecuación de verificación se reduce a aceptar $E_S = epsilon$ sin evaluar ninguna primitiva criptográfica. Por lo tanto, el conjunto de algoritmos permitidos $cal(A)_"allow"$ debe fijarse explícitamente del lado del servidor con $"none" in.not cal(A)_"allow"$.
2. *Requisito mínimo de entropía del secreto $K$:* Por RFC 7518 sección 3.2, la clave simétrica de `HS256` debe poseer una longitud mínima igual al tamaño de salida de `SHA-256` ($|K| gt.eq 256$ bits) y min-entropía uniforme $H_infinity (K) gt.eq 256$ bits. Debido a que la validación de un token capturado puede ejecutarse completamente fuera de línea sobre $(M, S)$, un secreto textual predecible o corto (por ejemplo, una palabra corporativa con $H_infinity (K) approx 30$ bits) reduce el tiempo esperado de recuperación de $K$ —y con ello la capacidad de emitir tokens arbitrarios— a segundos en hardware convencional.

=== Fronteras de Confianza

En esta arquitectura, el middleware de Express intercepta el encabezado `Authorization: Bearer <token>`, valida estrictamente la lista blanca `algorithms: ["HS256"]`, comprueba las reclamaciones temporales y de audiencia (`iss`, `aud`, `exp`) y consulta Redis para confirmar que el identificador único `jti` no ha sido revocado tras un cierre de sesión o rotación de privilegios.

#diagram-frame(caption: [Validación en lista blanca de algoritmos JWT y control de revocación `jti` en Express y Redis.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.75pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.8pt + rgb("#475569"),
    node((0, 0), align(center)[*Cliente SPA* \ #text(size: 7.5pt)[`Bearer <JWT>`]], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), width: 32mm, inset: 6pt),
    node((1, 0), align(center)[*Middleware Express* \ #text(size: 7.5pt)[`algorithms: [HS256]`]], fill: rgb("#f3f6fb"), stroke: 0.8pt + rgb("#1e3a8a"), width: 36mm, inset: 6pt),
    node((2, 0), align(center)[*Redis Store* \ #text(size: 7.5pt)[`revoked:jti:<id>`]], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), width: 32mm, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[token], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", label: text(size: 7pt)[EXISTS `jti`], label-side: top, label-sep: 4pt),
  )
]

#callout(kind: "rojo", title: "Fallo cerrado en el arranque frente a secretos débiles")[
  La validación de entropía del secreto `HMAC` nunca debe delegarse a convenciones documentales. El servicio debe rechazar arrancar (_fail-closed_) si la clave inyectada desde el gestor de secretos tiene menos de 32 bytes aleatorios (256 bits) o coincide con valores por defecto de desarrollo. Asimismo, invocar `jwt.decode()` sin verificación criptográfica únicamente es admisible para telemetría no confiable, jamás para decisiones de control de acceso.
]

=== Diagnóstico del Defecto

El antipatrón analizado combina tres defectos críticos: un secreto embebido de baja entropía, una rama de compatibilidad heredada que confía en `jwt.decode()` cuando el encabezado declara `"alg": "none"`, y la ausencia de consulta de revocación en Redis.

#code-block(title: "src/middleware/auth.js (antipatrón JWT inseguro)", lang: "javascript", ```javascript
const jwt = require("jsonwebtoken");

// Antipatrón: secreto débil y embebido (< 256 bits de entropía)
const JWT_SECRET = process.env.JWT_SECRET || "pukara-dev-secret";

function insecureAuthMiddleware(req, res, next) {
  const auth = req.headers.authorization || "";
  const token = auth.replace(/^Bearer\s+/i, "");
  const decodedHeader = jwt.decode(token, { complete: true });

  // Antipatrón: aceptar 'alg: none' omitiendo la firma criptográfica
  if (decodedHeader && decodedHeader.header.alg === "none") {
    req.user = decodedHeader.payload;
    return next();
  }
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    return next();
  } catch {
    return res.status(401).json({ error: "Invalid token" });
  }
}
```)

=== Verificación de Invariantes

Las pruebas unitarias defensivas en `jest` verifican de manera determinista que el middleware rechace tokens sin firma (`alg: none`), bloquee la inicialización con claves cortas y niegue el paso a identificadores `jti` marcados como revocados en Redis.

#code-block(title: "tests/auth.jwt.test.js (verificación defensiva con Jest)", lang: "javascript", ```javascript
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const { loadHmacKey, createAuthMiddleware } = require("../src/middleware/auth");

test("rechaza arrancar si el secreto HMAC tiene menos de 256 bits", () => {
  expect(() => loadHmacKey("clave-corta-123")).toThrow(/256-bit/i);
});

test("rechaza estructuralmente cualquier token con cabecera alg:none", async () => {
  const key = crypto.randomBytes(32);
  const redis = { get: jest.fn().mockResolvedValue(null) };
  const middleware = createAuthMiddleware({ key, redis, issuer: "pukara.local", audience: "api" });

  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ sub: "admin", jti: "1" })).toString("base64url");
  const req = { headers: { authorization: `Bearer ${header}.${payload}.` } };
  const res = { status: jest.fn().mockReturnThis(), json: jest.fn() };
  const next = jest.fn();

  await middleware(req, res, next);
  expect(res.status).toHaveBeenCalledWith(401);
  expect(next).not.toHaveBeenCalled();
});
```)

=== Remediación

El parche elimina la bifurcación `jwt.decode`, impone una clave binaria de al menos 32 bytes verificada en el arranque, restringe `algorithms` exclusivamente a `["HS256"]`, valida `issuer`, `audience` y `jti` obligatorios, y consulta Redis en modo _fail-closed_ para honrar revocaciones inmediatas.

#code-block(title: "Parche defensivo: lista blanca HS256, clave de 256 bits y revocación Redis", lang: "diff", ```diff
--- a/src/middleware/auth.js
+++ b/src/middleware/auth.js
@@ -1,22 +1,40 @@
 const jwt = require("jsonwebtoken");
 
-// Antipatrón: secreto débil y embebido (< 256 bits de entropía)
-const JWT_SECRET = process.env.JWT_SECRET || "pukara-dev-secret";
+function loadHmacKey(hexSecret) {
+  if (!hexSecret || !/^[0-9a-f]{64,}$/i.test(hexSecret)) {
+    throw new Error("JWT_SECRET_HEX must provide at least 256-bit hex entropy");
+  }
+  return Buffer.from(hexSecret, "hex");
+}
 
-function insecureAuthMiddleware(req, res, next) {
-  const auth = req.headers.authorization || "";
-  const token = auth.replace(/^Bearer\s+/i, "");
-  const decodedHeader = jwt.decode(token, { complete: true });
-
-  // Antipatrón: aceptar 'alg: none' omitiendo la firma criptográfica
-  if (decodedHeader && decodedHeader.header.alg === "none") {
-    req.user = decodedHeader.payload;
-    return next();
-  }
-  try {
-    req.user = jwt.verify(token, JWT_SECRET);
-    return next();
-  } catch {
-    return res.status(401).json({ error: "Invalid token" });
-  }
+function createAuthMiddleware({ key, redis, issuer, audience }) {
+  return async function authMiddleware(req, res, next) {
+    const auth = req.headers.authorization || "";
+    if (!auth.startsWith("Bearer ")) {
+      return res.status(401).json({ error: "Missing bearer token" });
+    }
+    const token = auth.slice(7).trim();
+    try {
+      const claims = jwt.verify(token, key, {
+        algorithms: ["HS256"],
+        issuer,
+        audience,
+        clockTolerance: 5,
+      });
+      if (typeof claims.jti !== "string" || claims.jti.length < 16) {
+        return res.status(401).json({ error: "Missing jti claim" });
+      }
+      const revoked = await redis.get(`revoked:jti:${claims.jti}`);
+      if (revoked) {
+        return res.status(401).json({ error: "Token revoked" });
+      }
+      req.user = claims;
+      return next();
+    } catch {
+      return res.status(401).json({ error: "Invalid token" });
+    }
+  };
 }
+
+module.exports = { loadHmacKey, createAuthMiddleware };
```)

== Gestión de Claves Asimétricas JWKS

En arquitecturas de microservicios donde un proveedor de identidad central (IdP) emite tokens consumidos por múltiples servidores de recursos, compartir un secreto simétrico `HS256` amplía peligrosamente la superficie de confianza: cualquier servicio consumidor comprometido podría firmar tokens válidos para toda la plataforma. La criptografía asimétrica (`RS256` o `EdDSA`) resuelve esta asimetría separando la capacidad de firma ($K_"priv"$) de la capacidad de verificación ($K_"pub"$). El cuarto caso de estudio (FastAPI y PyJWT) examina cómo una API de verificación sin tipado estricto rompe esta separación mediante confusión de algoritmos y abuso del parámetro `kid`.

=== Fundamento Teórico

En `RS256` (`RSASSA-PKCS1-v1_5` sobre `SHA-256`), el emisor firma el resumen $h = "SHA256"(M)$ con su exponente privado $d$ módulo $n$ generando $S = h^d mod n$, y los verificadores comprueban $S^e mod n = "EMSA"(h)$ usando la clave pública $(n, e)$ distribuida públicamente en un documento *JWKS* (_JSON Web Key Set_, RFC 7517). La seguridad depende de mantener una separación de tipos estricta entre dominios criptográficos:

$ "Dom"("RS256") = cal(K)_"RSA-pub", quad "Dom"("HS256") = cal(K)_"HMAC-sym", quad "Dom"("RS256") inter "Dom"("HS256") = emptyset $

Cuando un verificador lee el algoritmo desde el encabezado no confiable y pasa los bytes PEM de $K_"pub"$ directamente a una rutina polimórfica que admite tanto `RS256` como `HS256`, viola la disjunción de dominios: el algoritmo `HS256` interpreta la secuencia pública de bytes de $K_"pub"$ como si fuese una clave secreta simétrica $K_"sym"$. Dado que $K_"pub"$ es accesible por diseño, la infalsificabilidad existencial bajo mensaje elegido (_EUF-CMA_) cae a cero.

Un segundo vector surge en el parámetro de cabecera `kid` (_Key ID_), diseñado para soportar la rotación sin interrupciones de pares de claves en el conjunto JWKS. Si el servidor resuelve `kid` interpolándolo en rutas del sistema de archivos, consultas SQL o descargando direcciones dinámicas desde campos `jku`/`x5u` controlados por el cliente, transforma un metadato de selección de clave en un punto de inyección o solicitud falsificada desde el servidor (SSRF). Formalmente, la resolución de clave debe restringirse a una función parcial sobre un mapa en memoria prevalidado:

$ "ResolveKey" (k_"id") = cases(K_i & "si" k_"id" in cal(I)_"pinned" and "kty"(K_i) = "RSA" and "alg"(K_i) = "RS256", bot & "en caso contrario") $

=== Fronteras de Confianza

En este diseño, FastAPI obtiene periódicamente el conjunto JWKS exclusivamente desde la URL interna fijada por configuración (`JWKS_URI`), ignora por completo los campos `jku`, `x5u` y `jwk` incrustados en tokens entrantes, y exige que `kid` satisfaga el patrón estricto `^[A-Za-z0-9_-]{8,64}$` antes de realizar una búsqueda en diccionario sobre objetos `RSAPublicKey` tipados.

#diagram-frame(caption: [Separación asimétrica `RS256` y resolución de claves JWKS fijada en FastAPI y PyJWT.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.75pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.8pt + rgb("#475569"),
    node((0, 0), align(center)[*IdP Emisor* \ #text(size: 7.5pt)[Firma con $K_"priv"$]], fill: rgb("#f6f4fb"), stroke: 0.8pt + rgb("#4c1d95"), width: 32mm, inset: 6pt),
    node((1, 0), align(center)[*FastAPI Resource* \ #text(size: 7.5pt)[`algorithms=[RS256]`]], fill: rgb("#f3f6fb"), stroke: 0.8pt + rgb("#1e3a8a"), width: 36mm, inset: 6pt),
    node((2, 0), align(center)[*Caché JWKS* \ #text(size: 7.5pt)[Mapa `kid` $arrow.r$ `RSA`]], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), width: 34mm, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[JWT `RS256`], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", label: text(size: 7pt)[lookup `kid`], label-side: top, label-sep: 4pt),
  )
]

#callout(kind: "cian", title: "Rechazo de cabeceras dinámicas jku, x5u y jwk")[
  La especificación JWS contempla cabeceras opcionales para incrustar claves públicas (`jwk`) o apuntar a ubicaciones remotas (`jku`, `x5u`). En servidores de recursos, confiar en cualquiera de estos campos transfiere la raíz de confianza al emisor del token. La rotación de claves debe realizarse únicamente publicando la nueva clave pública bajo un nuevo `kid` en el extremo JWKS fijado por el administrador y manteniendo ambas claves activas durante una ventana de solapamiento superior al `exp` máximo.
]

=== Diagnóstico del Defecto

El antipatrón analizado combina una lista permisiva de algoritmos (`["RS256", "HS256"]`) con la construcción insegura de rutas a partir del campo no confiable `kid` de la cabecera JWT:

#code-block(title: "src/auth/jwt_verifier.py (antipatrón de confusión de algoritmo y kid inseguro)", lang: "python", ```python
import os
import jwt
from fastapi import HTTPException

KEYS_DIR = "/srv/jwt/keys"

def insecure_verify_rs256(token: str) -> dict:
    header = jwt.get_unverified_header(token)
    kid = header.get("kid", "default.pem")
    # Antipatrón 1: interpolación directa de kid no validado en ruta de archivo
    key_path = os.path.join(KEYS_DIR, kid)
    with open(key_path, "rb") as fh:
        key_bytes = fh.read()
    try:
        # Antipatrón 2: mezcla algoritmo asimétrico y simétrico sobre bytes PEM
        return jwt.decode(token, key_bytes, algorithms=["RS256", "HS256"])
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
```)

=== Verificación de Invariantes

La verificación unitaria en `pytest` valida la separación estricta de tipos criptográficos, asegurando que una clave pública RSA jamás sea aceptada como secreto `HS256` y que cualquier `kid` fuera del formato permitido o ausente del registro JWKS falle de inmediato.

#code-block(title: "tests/test_jwks_kid.py (verificación de separación asimétrica)", lang: "python", ```python
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from app.jwt_verifier import StrictJWKSVerifier, TokenVerificationError

def _generate_rsa_pair():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return priv, priv.public_key()

def test_valid_rs256_accepted_and_hs256_with_public_pem_rejected():
    priv, pub = _generate_rsa_pair()
    verifier = StrictJWKSVerifier(
        pinned_keys={"idp_key_2026_01": pub}, issuer="idp.pukara", audience="orders-api"
    )
    valid = jwt.encode(
        {"sub": "u-42", "iss": "idp.pukara", "aud": "orders-api"},
        priv, algorithm="RS256", headers={"kid": "idp_key_2026_01"},
    )
    assert verifier.verify(valid)["sub"] == "u-42"

    pub_pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    mismatched = jwt.encode(
        {"sub": "u-42", "iss": "idp.pukara", "aud": "orders-api"},
        pub_pem, algorithm="HS256", headers={"kid": "idp_key_2026_01"},
    )
    with pytest.raises(TokenVerificationError):
        verifier.verify(mismatched)

def test_traversal_or_unknown_kid_rejected():
    _, pub = _generate_rsa_pair()
    verifier = StrictJWKSVerifier(
        pinned_keys={"idp_key_2026_01": pub}, issuer="idp.pukara", audience="orders-api"
    )
    for bad_kid in ["../etc/passwd", "idp_key_2026_01;DROP", "unknown_kid_99"]:
        header = {"alg": "RS256", "typ": "JWT", "kid": bad_kid}
        with pytest.raises(TokenVerificationError):
            verifier.resolve_public_key(header)
```)

=== Remediación

El parche encapsula la verificación en `StrictJWKSVerifier`: inspecciona la cabecera únicamente para validar la ausencia de campos dinámicos prohibidos (`jku`, `x5u`, `jwk`), exige coincidencia de `kid` con `^[A-Za-z0-9_-]{8,64}$`, obtiene un objeto tipado `RSAPublicKey` desde el mapa JWKS fijado y fija `algorithms=["RS256"]` con validación obligatoria de `iss`, `aud` y `exp`.

#code-block(title: "Parche defensivo: separación RS256 tipada y mapa JWKS fijado", lang: "diff", ```diff
--- a/src/auth/jwt_verifier.py
+++ b/src/auth/jwt_verifier.py
@@ -1,18 +1,43 @@
-import os
+import re
 import jwt
-from fastapi import HTTPException
+from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
 
-KEYS_DIR = "/srv/jwt/keys"
+KID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
+FORBIDDEN_HEADERS = frozenset({"jku", "x5u", "jwk", "x5c"})
 
-def insecure_verify_rs256(token: str) -> dict:
-    header = jwt.get_unverified_header(token)
-    kid = header.get("kid", "default.pem")
-    # Antipatrón 1: interpolación directa de kid no validado en ruta de archivo
-    key_path = os.path.join(KEYS_DIR, kid)
-    with open(key_path, "rb") as fh:
-        key_bytes = fh.read()
-    try:
-        # Antipatrón 2: mezcla algoritmo asimétrico y simétrico sobre bytes PEM
-        return jwt.decode(token, key_bytes, algorithms=["RS256", "HS256"])
-    except jwt.PyJWTError as exc:
-        raise HTTPException(status_code=401, detail=str(exc))
+class TokenVerificationError(Exception):
+    pass
+
+class StrictJWKSVerifier:
+    def __init__(self, pinned_keys: dict[str, RSAPublicKey], issuer: str, audience: str):
+        self._keys = dict(pinned_keys)
+        self._issuer = issuer
+        self._audience = audience
+
+    def resolve_public_key(self, header: dict) -> RSAPublicKey:
+        if FORBIDDEN_HEADERS.intersection(header.keys()):
+            raise TokenVerificationError("Dynamic key headers are forbidden")
+        if header.get("alg") != "RS256":
+            raise TokenVerificationError("Unsupported algorithm")
+        kid = header.get("kid")
+        if not isinstance(kid, str) or not KID_PATTERN.match(kid):
+            raise TokenVerificationError("Invalid kid format")
+        key = self._keys.get(kid)
+        if not isinstance(key, RSAPublicKey):
+            raise TokenVerificationError("Unknown signing key")
+        return key
+
+    def verify(self, token: str) -> dict:
+        try:
+            header = jwt.get_unverified_header(token)
+            pub_key = self.resolve_public_key(header)
+            return jwt.decode(
+                token,
+                pub_key,
+                algorithms=["RS256"],
+                issuer=self._issuer,
+                audience=self._audience,
+                options={"require": ["sub", "iss", "aud", "exp"]},
+            )
+        except jwt.PyJWTError as exc:
+            raise TokenVerificationError("Signature or claims invalid") from exc
```)

== Entropía y Ciclo de Vida de Sesiones

Una sesión web persistente y un enlace de restablecimiento de contraseña son, desde la perspectiva criptográfica, *tokens portadores* (_bearer tokens_): quien posee el valor obtiene la capacidad asociada sin presentar factores adicionales. Su seguridad depende de dos propiedades independientes: la impredictibilidad estadística de los bits emitidos y la renovación atómica del identificador cada vez que cambia el nivel de privilegio del sujeto. El quinto caso de estudio (Python Flask y Redis) aborda ambos controles.

=== Fundamento Teórico

Como se demostró en la sección inicial, los generadores pseudoaleatorios no criptográficos como `MT19937` (expuesto por el módulo `random` de Python) evolucionan de forma lineal sobre $FF_2$, permitiendo reconstruir su estado interno a partir de observaciones previas o enumerar semillas basadas en el reloj del sistema (`int(time.time())`). Para tokens portadores de sesión y recuperación, el requisito formal exige extraer al menos $k = 256$ bits desde el CSPRNG del sistema operativo (`secrets.token_urlsafe(32)`), logrando una min-entropía uniforme $H_infinity (S) = 256$ bits y una probabilidad de adivinación por intento de $2^(-256)$.

En segundo lugar, modelamos el ciclo de vida de la sesión como una máquina de estados finitos sobre un almacén Redis con transiciones $(sigma_"anon", s_0) arrow.r (sigma_"auth", s_1)$. La vulnerabilidad de *fijación de sesión* (_Session Fixation_) ocurre cuando el servidor conserva el identificador preautenticado ($s_1 = s_0$). El invariante defensivo obligatorio tras toda autenticación exitosa o cambio de rol exige:

$ s_1 arrow.l.bar "CSPRNG"(256), quad s_1 != s_0, quad "Redis.DEL"(s_0), quad "Redis.SETEX"(s_1, T_"ttl", u) $

Adicionalmente, los tokens de recuperación de contraseña nunca deben almacenarse en claro en Redis ni en bases de datos SQL: el servidor emite el valor crudo $r$ hacia el canal verificado del usuario, pero persiste únicamente $h_r = "SHA256"(r)$ con tiempo de vida breve ($T_"reset" lt.eq 900 "s"$) y consumo atómico (`GETDEL`) para impedir su reutilización.

=== Fronteras de Confianza

En este diseño, Flask delega el estado de sesión exclusivamente a Redis (sin serializar privilegios en cookies firmadas de larga vida) y transmite el identificador mediante una cookie con prefijo `__Host-sid` protegida por las banderas `HttpOnly`, `Secure` y `SameSite=Lax`.

#callout(kind: "naranja", title: "Prefijo __Host- y fronteras de cookie en navegador")[
  Nombrar la cookie de sesión como `__Host-sid` obliga a los navegadores conformes con RFC 6265bis a aceptar el encabezado `Set-Cookie` únicamente cuando incluye `Secure`, `Path=/` y omite el atributo `Domain`. Esta restricción evita que un subdominio comprometido inyecte cookies preestablecidas sobre el dominio raíz para inducir fijación de sesión.
]

=== Diagnóstico del Defecto

El antipatrón analizado inicializa `random.Random` con la marca temporal entera para generar tokens de recuperación y reutiliza la cookie `sid` recibida antes de autenticar al usuario sin destruir la clave anterior en Redis:

#code-block(title: "src/auth/sessions.py (antipatrón PRNG predecible y fijación de sesión)", lang: "python", ```python
import random
import time
from flask import Flask, jsonify, make_response, request

app = Flask(__name__)

def insecure_reset_token(user_id: str) -> str:
    # Antipatrón: MT19937 inicializado con reloj Unix de baja entropía
    rng = random.Random(int(time.time()))
    return f"{user_id}-{rng.getrandbits(64):016x}"

@app.post("/login")
def insecure_login():
    user = authenticate(request.get_json(force=True))
    if not user:
        return jsonify({"error": "unauthorized"}), 401
    # Antipatrón: conserva el sid aportado por el cliente antes de autenticar
    sid = request.cookies.get("sid") or f"sid-{random.randint(100000, 999999)}"
    redis_client.setex(f"sess:{sid}", 3600, user["id"])
    resp = make_response(jsonify({"status": "ok"}))
    resp.set_cookie("sid", sid)
    return resp
```)

=== Verificación de Invariantes

La verificación unitaria defensiva valida tres propiedades: entropía CSPRNG mínima de 256 bits en cada token emitido, eliminación atómica del identificador previo en Redis durante el inicio de sesión y consumo único del resumen `SHA-256` del token de recuperación.

#code-block(title: "tests/test_csprng_session.py (pruebas unitarias de sesión)", lang: "python", ```python
import hashlib
from app.sessions import issue_reset_token, consume_reset_token, rotate_session

def test_reset_token_uses_256bit_csprng_and_is_single_use(fake_redis):
    raw1 = issue_reset_token(fake_redis, "user-17")
    raw2 = issue_reset_token(fake_redis, "user-17")
    assert raw1 != raw2 and len(raw1) >= 43
    digest = hashlib.sha256(raw1.encode("utf-8")).hexdigest()
    assert fake_redis.get(f"reset:{digest}") == "user-17"
    assert fake_redis.get(f"reset:{raw1}") is None
    assert consume_reset_token(fake_redis, raw1) == "user-17"
    assert consume_reset_token(fake_redis, raw1) is None

def test_login_rotates_session_id_and_invalidates_preauth_sid(fake_redis):
    fake_redis.setex("sess:preauth-fixed-id", 600, "anon")
    new_sid = rotate_session(fake_redis, old_sid="preauth-fixed-id", user_id="user-17")
    assert new_sid != "preauth-fixed-id" and len(new_sid) >= 43
    assert fake_redis.get("sess:preauth-fixed-id") is None
    assert fake_redis.get(f"sess:{new_sid}") == "user-17"
```)

=== Remediación

El parche sustituye `random` por `secrets.token_urlsafe(32)`, almacena únicamente el resumen `SHA-256` de los tokens de recuperación con consumo atómico (`getdel`) y regenera obligatoriamente el identificador de sesión al autenticar, destruyendo cualquier sesión previa asociada a la cookie entrante.

#code-block(title: "Parche defensivo: CSPRNG con secrets y rotación atómica en Redis", lang: "diff", ```diff
--- a/src/auth/sessions.py
+++ b/src/auth/sessions.py
@@ -1,22 +1,42 @@
-import random
-import time
+import hashlib
+import secrets
 from flask import Flask, jsonify, make_response, request
 
 app = Flask(__name__)
+COOKIE_NAME = "__Host-sid"
 
-def insecure_reset_token(user_id: str) -> str:
-    # Antipatrón: MT19937 inicializado con reloj Unix de baja entropía
-    rng = random.Random(int(time.time()))
-    return f"{user_id}-{rng.getrandbits(64):016x}"
+def issue_reset_token(r, user_id: str, ttl_seconds: int = 900) -> str:
+    raw_token = secrets.token_urlsafe(32)
+    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
+    r.setex(f"reset:{token_hash}", ttl_seconds, user_id)
+    return raw_token
+
+def consume_reset_token(r, raw_token: str) -> str | None:
+    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
+    return r.getdel(f"reset:{token_hash}")
+
+def rotate_session(r, old_sid: str | None, user_id: str, ttl: int = 3600) -> str:
+    if old_sid:
+        r.delete(f"sess:{old_sid}")
+    new_sid = secrets.token_urlsafe(32)
+    r.setex(f"sess:{new_sid}", ttl, user_id)
+    return new_sid
 
 @app.post("/login")
-def insecure_login():
+def secure_login():
     user = authenticate(request.get_json(force=True))
     if not user:
         return jsonify({"error": "unauthorized"}), 401
-    # Antipatrón: conserva el sid aportado por el cliente antes de autenticar
-    sid = request.cookies.get("sid") or f"sid-{random.randint(100000, 999999)}"
-    redis_client.setex(f"sess:{sid}", 3600, user["id"])
+    old_sid = request.cookies.get(COOKIE_NAME)
+    new_sid = rotate_session(redis_client, old_sid=old_sid, user_id=user["id"])
     resp = make_response(jsonify({"status": "ok"}))
-    resp.set_cookie("sid", sid)
+    resp.set_cookie(
+        COOKIE_NAME, new_sid,
+        httponly=True, secure=True, samesite="Lax", path="/", max_age=3600,
+    )
     return resp
```)

== Cifrado Autenticado de Cookies

Cuando una aplicación web persiste estado cifrado directamente en cookies del cliente (por ejemplo, preferencias autenticadas o identificadores de contexto en arquitecturas sin estado), la confidencialidad aislada resulta insuficiente. Todo byte almacenado en el navegador está bajo control total del usuario y puede ser mutado arbitrariamente antes de reenviarse al servidor. El sexto caso de estudio (FastAPI y `cryptography`) demuestra la transición desde modos por bloques sin integridad (`AES-ECB` y `AES-CBC`) hacia cifrado autenticado con datos asociados (`AES-256-GCM`).

=== Fundamento Teórico

Como se formuló en el marco teórico inicial, `AES-ECB` filtra igualdad entre bloques y admite reordenamiento sin detección, mientras que `AES-CBC` con relleno `PKCS#7` sin autenticación previa abre un oráculo de relleno que degrada la confidencialidad en un promedio de $2,048$ consultas por bloque de 16 bytes. La causa raíz es conceptual: se pretende verificar validez estructural de un texto claro descifrado sin haber autenticado primero el texto cifrado (*Encrypt-then-MAC* o construcción *AEAD* integrada).

El estándar `AES-256-GCM` (NIST SP 800-38D) combina cifrado en modo contador (`AES-256-CTR`, que elimina por completo el relleno `PKCS#7`) con una función hash universal polinomial (`GHASH`) sobre el cuerpo finito $FF_(2^(128))$ que produce una etiqueta de autenticación $T$ de 128 bits. Para una clave simétrica $K in {0, 1}^(256)$, un _nonce_ único $N in {0, 1}^(96)$, un mensaje claro $P$ y datos asociados en claro $"AAD"$:

$ (C, T) = "AEAD-Enc"_K (N, P, "AAD"), quad "AEAD-Dec"_K (N, C, T, "AAD") in {P, bot} $

La rutina `"AEAD-Dec"` recalcula $T'$ sobre $(N, C, "AAD")$ y compara $T'$ con $T$ en tiempo constante _antes_ de emitir cualquier byte de $P$. Si difiere un solo bit en el _nonce_, el texto cifrado, la etiqueta o los datos asociados, la operación retorna inmediatamente $bot$ (`InvalidTag`). Adicionalmente, la seguridad de `GCM` exige estricta unicidad del par $(K, N)$: reutilizar $N$ bajo la misma clave $K$ filtra $P_1 plus.o P_2 = C_1 plus.o C_2$ y permite derivar la subclave de autenticación $H = E_K(0^(128))$. Con _nonces_ aleatorios de 96 bits generados por CSPRNG, la cota de cumpleaños en NIST SP 800-38D fija un límite máximo de $2^(32)$ cifrados por clave antes de rotar $K$.

=== Fronteras de Confianza

En esta arquitectura, FastAPI encapsula el cifrado de cookies en un módulo `AEADCookieCodec` respaldado por `cryptography.hazmat.primitives.ciphers.aead.AESGCM`. Cada cookie serializa la tupla `v1.<nonce_b64>.<ct_and_tag_b64>` y vincula el nombre de la cookie y la versión del esquema dentro del parámetro `AAD`.

#diagram-frame(caption: [Cifrado autenticado `AES-256-GCM` con enlace de datos asociados `AAD` en FastAPI.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.75pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.8pt + rgb("#475569"),
    node((0, 0), align(center)[*Cliente HTTPS* \ #text(size: 7.5pt)[Cookie `v1.N.C||T`]], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), width: 32mm, inset: 6pt),
    node((1, 0), align(center)[*FastAPI AEAD* \ #text(size: 7.5pt)[`AESGCM.decrypt`]], fill: rgb("#f6f4fb"), stroke: 0.8pt + rgb("#4c1d95"), width: 34mm, inset: 6pt),
    node((2, 0), align(center)[*Contexto App* \ #text(size: 7.5pt)[JSON verificado]], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), width: 32mm, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[+ `AAD` fijo], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[solo si\ $T = T'$], label-side: top, label-sep: 4pt),
  )
]

#callout(kind: "morado", title: "Vinculación contextual mediante Datos Asociados (AAD)")[
  Incluir el nombre de la cookie, la versión del protocolo y el identificador de clave en `AAD` (por ejemplo, `b"v1:session_ctx"`) garantiza que un texto cifrado válido emitido para una cookie no pueda trasplantarse a otra cookie distinta del mismo servicio, aun cuando compartan la misma clave maestra en el gestor de secretos.
]

=== Diagnóstico del Defecto

El antipatrón analizado emplea `AES-CBC` con relleno `PKCS#7` sin MAC y devuelve códigos de estado HTTP diferenciados para errores de relleno frente a errores de parseo JSON, exponiendo un oráculo de relleno directamente sobre la frontera HTTP:

#code-block(title: "src/auth/cookie_crypto.py (antipatrón AES-CBC con oráculo de relleno)", lang: "python", ```python
import base64
import json
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from fastapi import HTTPException

def insecure_decrypt_cookie(raw_cookie: str, key: bytes) -> dict:
    blob = base64.urlsafe_b64decode(raw_cookie)
    iv, ct = blob[:16], blob[16:]
    # Antipatrón 1: AES-CBC sin verificación de integridad (MAC)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    padded = dec.update(ct) + dec.finalize()
    try:
        unpadder = padding.PKCS7(128).unpadder()
        plain = unpadder.update(padded) + unpadder.finalize()
    except ValueError:
        # Antipatrón 2: mensaje y código distinguible que expone oráculo de relleno
        raise HTTPException(status_code=400, detail="Invalid PKCS7 padding")
    try:
        return json.loads(plain.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(status_code=403, detail="Malformed session JSON")
```)

=== Verificación de Invariantes

Las pruebas unitarias defensivas en `pytest` comprueban que el nuevo códec `AES-256-GCM` rechaza de forma uniforme cualquier alteración de un solo bit en el _nonce_, el texto cifrado o la etiqueta, impide la sustitución de `AAD` y produce _nonces_ distintos en cada cifrado.

#code-block(title: "tests/test_aead_gcm.py (verificación de invariantes AEAD)", lang: "python", ```python
import os
import pytest
from app.cookie_crypto import AEADCookieCodec, CookieIntegrityError

def test_aead_roundtrip_and_distinct_nonces():
    codec = AEADCookieCodec(os.urandom(32))
    c1 = codec.seal({"uid": "u-9", "role": "auditor"}, aad=b"v1:session_ctx")
    c2 = codec.seal({"uid": "u-9", "role": "auditor"}, aad=b"v1:session_ctx")
    assert c1 != c2
    assert codec.open(c1, aad=b"v1:session_ctx") == {"uid": "u-9", "role": "auditor"}

def test_tampering_ciphertext_or_aad_raises_uniform_error():
    codec = AEADCookieCodec(os.urandom(32))
    token = codec.seal({"uid": "u-9"}, aad=b"v1:session_ctx")
    version, nonce_b64, body_b64 = token.split(".")
    mutated = bytearray(body_b64.encode("ascii"))
    mutated[0] = ord("A") if mutated[0] != ord("A") else ord("B")
    tampered = f"{version}.{nonce_b64}.{mutated.decode('ascii')}"
    with pytest.raises(CookieIntegrityError):
        codec.open(tampered, aad=b"v1:session_ctx")
    with pytest.raises(CookieIntegrityError):
        codec.open(token, aad=b"v1:other_cookie")
```)

=== Remediación

El parche reemplaza `AES-CBC` y `PKCS7` por `AESGCM` con clave de 256 bits, _nonce_ aleatorio de 96 bits (`os.urandom(12)`) por operación, verificación obligatoria de `AAD` y una excepción única `CookieIntegrityError` traducida a una respuesta HTTP uniforme `401 Unauthorized` sin revelar detalles internos de fallo.

#code-block(title: "Parche defensivo: migración completa a AES-256-GCM con AAD", lang: "diff", ```diff
--- a/src/auth/cookie_crypto.py
+++ b/src/auth/cookie_crypto.py
@@ -1,23 +1,38 @@
 import base64
 import json
-from cryptography.hazmat.primitives import padding
-from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
+import os
+from cryptography.exceptions import InvalidTag
+from cryptography.hazmat.primitives.ciphers.aead import AESGCM
 from fastapi import HTTPException
 
-def insecure_decrypt_cookie(raw_cookie: str, key: bytes) -> dict:
-    blob = base64.urlsafe_b64decode(raw_cookie)
-    iv, ct = blob[:16], blob[16:]
-    # Antipatrón 1: AES-CBC sin verificación de integridad (MAC)
-    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
-    dec = cipher.decryptor()
-    padded = dec.update(ct) + dec.finalize()
-    try:
-        unpadder = padding.PKCS7(128).unpadder()
-        plain = unpadder.update(padded) + unpadder.finalize()
-    except ValueError:
-        # Antipatrón 2: mensaje y código distinguible que expone oráculo de relleno
-        raise HTTPException(status_code=400, detail="Invalid PKCS7 padding")
-    try:
-        return json.loads(plain.decode("utf-8"))
-    except (UnicodeDecodeError, json.JSONDecodeError):
-        raise HTTPException(status_code=403, detail="Malformed session JSON")
+class CookieIntegrityError(Exception):
+    pass
+
+class AEADCookieCodec:
+    def __init__(self, key: bytes):
+        if len(key) != 32:
+            raise ValueError("AES-256-GCM requires a 32-byte key")
+        self._aead = AESGCM(key)
+
+    def seal(self, payload: dict, aad: bytes) -> str:
+        nonce = os.urandom(12)
+        plain = json.dumps(payload, separators=(",", ":")).encode("utf-8")
+        ct_and_tag = self._aead.encrypt(nonce, plain, aad)
+        n_b64 = base64.urlsafe_b64encode(nonce).decode("ascii")
+        c_b64 = base64.urlsafe_b64encode(ct_and_tag).decode("ascii")
+        return f"v1.{n_b64}.{c_b64}"
+
+    def open(self, raw_cookie: str, aad: bytes) -> dict:
+        try:
+            version, n_b64, c_b64 = raw_cookie.split(".", 2)
+            if version != "v1":
+                raise CookieIntegrityError("Unsupported cookie version")
+            nonce = base64.urlsafe_b64decode(n_b64)
+            ct_and_tag = base64.urlsafe_b64decode(c_b64)
+            if len(nonce) != 12 or len(ct_and_tag) < 16:
+                raise CookieIntegrityError("Malformed envelope")
+            plain = self._aead.decrypt(nonce, ct_and_tag, aad)
+            return json.loads(plain.decode("utf-8"))
+        except (ValueError, InvalidTag, UnicodeDecodeError, json.JSONDecodeError) as exc:
+            raise CookieIntegrityError("Invalid or tampered cookie") from exc
+
+def decrypt_cookie_or_401(codec: AEADCookieCodec, raw_cookie: str, aad: bytes) -> dict:
+    try:
+        return codec.open(raw_cookie, aad=aad)
+    except CookieIntegrityError:
+        raise HTTPException(status_code=401, detail="Invalid session cookie")
```)
