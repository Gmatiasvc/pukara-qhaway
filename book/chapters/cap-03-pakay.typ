#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "III",
  quechua: "Pakay",
  quechua-meaning: "Resguardo y custodia criptográfica de secretos",
  title: "Integridad Criptográfica",
  summary: "Construcción formal de códigos de autenticación de mensajes frente a vulnerabilidades de extensión de longitud, requisitos algebraicos de unicidad de nonces en AES-GCM y ECDSA, arquitectura de cifrado por sobres mediante KMS y rotación continua de credenciales sin interrupción de servicio.",
  accent: rgb("#155e75"),
)

== Principios de Custodia Criptográfica

La ingeniería criptográfica aplicada en sistemas distribuidos modernos no consiste en diseñar primitivas matemáticas desde cero, sino en componer estándares auditados respetando estrictamente sus precondiciones algebraicas, sus fronteras de confianza y el ciclo de vida operativo de cada material de clave. En la tradición quechua, el verbo _pakay_ alude tanto al acto de resguardar un bien valioso como a la disciplina de mantenerlo fuera del alcance de miradas no autorizadas. Trasladado a la arquitectura de software contemporánea, este principio exige que la seguridad de un servicio no descanse nunca en el secretismo del algoritmo ni en convenciones implícitas entre microservicios, sino en invariantes verificables que resistan compromisos parciales de la infraestructura.

Un error recurrente en el diseño de plataformas backend consiste en confundir *confidencialidad* con *integridad* y *autenticidad*. Cifrar un mensaje sin autenticar tanto el texto cifrado como los metadatos de contexto permite manipulaciones deterministas sobre el flujo de bits sin necesidad de conocer la clave secreta. En el formalismo de seguridad demostrable, un esquema robusto de protección de datos en tránsito o en reposo debe satisfacer simultáneamente indistinguibilidad bajo ataques de texto plano elegido (`IND-CPA`) e integridad de textos cifrados (`INT-CTXT`), cuya conjunción implica indistinguibilidad frente a textos cifrados elegidos (`IND-CCA2`). Por su parte, los mecanismos de verificación de origen sin confidencialidad deben garantizar infalsificabilidad existencial bajo mensajes elegidos (`EUF-CMA`).

#callout(kind: "azul", title: "Principio de Kerckhoffs y Separación de Claves")[
  El principio de Kerckhoffs establece que un criptosistema debe permanecer seguro incluso si el adversario conoce todos los detalles de su diseño, exceptuando únicamente la clave secreta. En ingeniería de producción, este axioma impone una regla complementaria denominada *separación de dominios de clave*: una misma clave criptográfica nunca debe reutilizarse para propósitos distintos (por ejemplo, firmar tokens de sesión y cifrar registros de base de datos), ni debe residir indefinidamente en memoria de aplicación sin mecanismos de aislamiento y rotación automatizada.
]

La custodia criptográfica integral abarca cuatro planos interdependientes que articulan el presente capítulo: la construcción formal de códigos de autenticación de mensajes resistentes a extensiones estructurales, el cumplimiento estricto de unicidad de nonces en cifrado autenticado y firmas sobre curvas elípticas, la jerarquización de claves mediante cifrado por sobres gestionado por un servicio de custodia (`KMS`), y la rotación continua de credenciales sin interrumpir las solicitudes en curso.

#figure(
  caption: [Resumen de propiedades criptográficas, invariantes críticos y mecanismos defensivos analizados en el capítulo.],
  table(
    columns: (1.1fr, 1.2fr, 1.35fr, 1.35fr),
    inset: 6pt,
    align: left + horizon,
    stroke: 0.5pt + rgb("#cbd5e1"),
    fill: (_, row) => if row == 0 { rgb("#f2f8fa") } else { white },
    [*Dominio*], [*Primitiva Recomendada*], [*Invariante Crítico*], [*Fallo por Incumplimiento*],
    [Autenticación de mensajes], [`HMAC-SHA256` + `compare_digest`], [Independencia del estado interno frente a sufijos arbitrarios], [Falsificación por extensión de longitud en hashes Merkle-Damgård],
    [Cifrado autenticado], [`AES-256-GCM` o `AES-GCM-SIV`], [Unicidad absoluta del par $(K, N)$ en cada invocación], [Recuperación de flujo de clave y subclave `GHASH` $H$],
    [Firmas digitales], [`Ed25519` o `ECDSA` RFC 6979], [Escalares efímeros $k$ únicos e impredecibles], [Derivación algebraica exacta de la clave privada $d$],
    [Custodia en reposo], [Cifrado por sobres (`KMS` + `DEK`)], [Aislamiento físico de `KEK` y vinculación por `AAD`], [Exposición global ante fuga de clave y trasplante de registros],
    [Ciclo de vida], [Anillo dual (`active` / `previous`)], [Versionado explícito por `key_id` y drenaje verificable], [Corte de servicio al rotar o validez indefinida de secretos],
  ),
)

El análisis sistemático de cada uno de estos dominios demuestra que las fallas criptográficas de alto impacto rara vez derivan de una ruptura matemática de `AES`, `SHA-256` o `Curve25519`. Casi siempre emergen en la capa de integración: concatenaciones ingenuas de secretos, generadores deterministas mal inicializados, llaves maestras incrustadas en variables de entorno o despliegues sin estrategia de transición entre versiones de clave.

== Extensión de Longitud en Construcciones Hash

=== Fundamento Teórico

Las funciones hash criptográficas de la familia `SHA-2` (como `SHA-256` y `SHA-512`), al igual que sus predecesoras `MD5` y `SHA-1`, se construyen mediante la iteración de *Merkle-Damgård*. Este diseño transforma una función de compresión de entrada fija en una función capaz de procesar mensajes de longitud arbitraria dividiendo la entrada en bloques de tamaño constante (512 bits en `SHA-256`, 1024 bits en `SHA-512`) y actualizando una variable de encadenamiento interna tras cada bloque. Al finalizar el último bloque, el compresor devuelve el estado interno completo como salida final del resumen criptográfico, sin aplicar ninguna transformación truncadora ni etapa de finalización irreversible adicional.

Esta propiedad estructural es completamente inofensiva cuando la función hash se emplea para calcular huellas de integridad sobre datos públicos sin clave secreta. Sin embargo, cuando un desarrollador intenta construir un código de autenticación de mensajes (`MAC`) mediante la construcción de *prefijo secreto* `SHA-256(k || m)`, la ausencia de una etapa de finalización opaca destruye la propiedad de función pseudoaleatoria (`PRF`). Dado que la salida publicada equivale exactamente al estado interno de la máquina de Merkle-Damgård al concluir el procesamiento del bloque acolchado que contiene `k || m`, cualquier entidad que conozca el resumen válido y la longitud en bytes de la clave $k$ puede inicializar el motor hash en ese estado exacto y continuar comprimiendo bloques adicionales sin necesitar conocimiento alguno del secreto $k$.

Para resolver esta debilidad estructural de manera independiente de la arquitectura interna del hash subyacente, Bellare, Canetti y Krawczyk formalizaron el estándar `HMAC` (RFC 2104). La construcción envuelve la función hash en dos invocaciones anidadas con claves derivadas distintas, garantizando que el estado interno de la invocación interior jamás quede expuesto directamente en la etiqueta final y demostrando seguridad `PRF` incluso bajo supuestos más débiles que la resistencia a colisiones del compresor. Cabe destacar que la familia `SHA-3` (`Keccak`), basada en construcción de esponja con capacidad oculta no expuesta en la fase de extracción, no padece extensión de longitud por diseño; no obstante, `HMAC` y `KMAC` siguen constituyendo los estándares normativos para autenticación con clave simétrica debido a su estandarización universal y separación explícita de dominios.

=== Modelo Matemático

Sea $f: {0, 1}^b times {0, 1}^n -> {0, 1}^n$ la función de compresión subyacente de un esquema Merkle-Damgård, donde $b$ denota el tamaño de bloque (512 bits para `SHA-256`) y $n$ el tamaño del estado interno (256 bits). Antes de iniciar la iteración, cualquier cadena de bits $x$ se somete a una función de relleno inyectivo (*MD-strengthening*) definida como:

$ "pad"(x) = x thin "||" thin 1 thin "||" thin 0^r thin "||" thin "len"(x)_64 $

donde $r >= 0$ es el menor entero tal que $|"pad"(x)| equiv 0 mod b$, y $"len"(x)_64$ representa la longitud en bits de $x$ codificada en 64 bits en orden *big-endian*. Particionando $"pad"(x)$ en $t$ bloques $(B_1, B_2, ..., B_t)$ de $b$ bits cada uno, el estado evoluciona desde el vector inicial constante $h_0 = "IV"$ mediante la recurrencia:

$ h_i = f(h_(i-1), B_i) quad "para" i = 1, 2, ..., t $

El resumen final es simplemente $H(x) = h_t$. Consideremos ahora una construcción de prefijo secreto $T = H(k thin "||" thin m)$ para una clave secreta $k$ y un mensaje $m$. Si se define un mensaje extendido $m' = m thin "||" thin "suf"(k, m) thin "||" thin w$, donde $"suf"(k, m)$ coincide exactamente con los bits de relleno añadidos por $"pad"(k thin "||" thin m)$ y $w$ es un sufijo arbitrario, la estructura iterativa implica la siguiente identidad exacta:

$ H(k thin "||" thin m') = f^*(T, B'_(t+1), ..., B'_(t+u)) $

donde $f^*$ denota la aplicación iterada de $f$ comenzando en el estado $T = h_t$ sobre los bloques que resultan de aplicar el relleno global correspondiente a la nueva longitud total $|k thin "||" thin m'|$. En consecuencia, la etiqueta auténtica de $m'$ resulta computable en tiempo $O(|w|)$ conociendo únicamente $(m, T, |k|)$ y con $k in.not "conocimiento del verificador externo"$. La condición de infalsificabilidad `EUF-CMA` queda violada de forma determinista.

En contraste, el estándar `HMAC` parametriza una clave normalizada $K' in {0, 1}^b$ (obtenida rellenando $K$ con ceros a la derecha si $|K| <= b$, o aplicando $H(K)$ seguida de ceros si $|K| > b$) y dos constantes de bloque de relleno fijas $"ipad" = "0x36"^(b/8)$ y $"opad" = "0x5c"^(b/8)$. El código de autenticación se define mediante la doble invocación anidada:

$ "HMAC"_K(m) = H((K' plus.o "opad") thin "||" thin H((K' plus.o "ipad") thin "||" thin m)) $

Dado que la salida externa $H((K' plus.o "opad") thin "||" thin y)$ procesa siempre una entrada interior $y$ de tamaño fijo $n$ y utiliza la clave derivada $K' plus.o "opad"$ como prefijo del bloque exterior, conocer $"HMAC"_K(m)$ no revela el estado interno de $H((K' plus.o "ipad") thin "||" thin m)$. Bajo la demostración de Bellare (2006), si la función de compresión $f$ se comporta como una función pseudoaleatoria cuando se indexa mediante su vector de estado, entonces `HMAC` constituye una `PRF` y un `MAC` seguro en el sentido `EUF-CMA` con ventaja adversarial acotada por $O(q^2 / 2^n)$ tras $q$ consultas.

#diagram-frame(caption: [Contraste estructural entre la exposición del estado interno en Merkle-Damgård con prefijo secreto y el aislamiento en doble capa de HMAC.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#334155"),
    edge-stroke: 0.7pt + rgb("#475569"),
    node((0, 0), [*Prefijo secreto*\ `k || m || pad`], fill: rgb("#fbf4f6"), stroke: 0.8pt + rgb("#881337"), corner-radius: 3pt, inset: 6pt),
    node((1, 0), [*Compresión MD*\ $h_t = f^*("IV", B_1 ... B_t)$], fill: rgb("#fbf4f6"), stroke: 0.8pt + rgb("#881337"), corner-radius: 3pt, inset: 6pt),
    node((2, 0), [*Estado expuesto*\ $T = h_t$ reanudable], fill: rgb("#fbf4f6"), stroke: 0.8pt + rgb("#881337"), corner-radius: 3pt, inset: 6pt),
    edge((0, 0), (1, 0), "->"),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[sin cierre], label-side: top, label-sep: 4pt),

    node((0, 1), [*Entrada HMAC*\ `(K' xor ipad) || m`], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), corner-radius: 3pt, inset: 6pt),
    node((1, 1), [*Hash interno*\ $y = H("inner")$], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), corner-radius: 3pt, inset: 6pt),
    node((2, 1), [*Hash externo*\ $H((K' plus.o "opad") thin "||" thin y)$], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), corner-radius: 3pt, inset: 6pt),
    edge((0, 1), (1, 1), "->"),
    edge((1, 1), (2, 1), "->", label: text(size: 7pt)[estado\ oculto], label-side: bottom, label-sep: 4pt),
  )
]

=== Fronteras de Confianza

En arquitecturas orientadas a microservicios y puertas de enlace API, las etiquetas de autenticación cruzan fronteras de confianza explícitas: enlaces firmados de descarga temporal, notificaciones _webhook_ provenientes de proveedores externos, cabeceras de autorización entre servicios internos y cookies firmadas almacenadas en el navegador del cliente. El componente emisor y el componente verificador comparten el secreto simétrico $K$, pero el canal de transporte y el almacenamiento intermedio se consideran completamente no confiables.

Un error arquitectónico frecuente consiste en autenticar únicamente un subconjunto de los campos de la solicitud o concatenar parámetros sin delimitadores canónicos (por ejemplo, `usuario + rol` donde `"ab" + "c"` colisiona con `"a" + "bc"`). Además, la verificación de la etiqueta recibida frente a la etiqueta recalculada constituye en sí misma una frontera susceptible a canales laterales temporales: si el operador de igualdad `==` aborta en el primer byte discrepante, un observador capaz de medir diferencias de latencia estadística puede inferir bytes válidos de la etiqueta de manera incremental. En consecuencia, toda rutina de verificación debe exigir simultáneamente una primitiva `MAC` resistente a extensión, serialización canónica no ambigua y comparación en tiempo constante.

=== Diagnóstico del Defecto

El siguiente fragmento representa un antipatrón clásico encontrado en servicios de autorización de URLs firmadas y pasarelas de eventos. El servicio concatena una clave secreta como prefijo de la cadena de consulta y calcula un resumen directo con `hashlib.sha256`, validando posteriormente la firma mediante el operador estándar de igualdad de cadenas en Python.

#code-block(
  lang: "python",
  title: "signing_legacy.py — Antipatrón de prefijo secreto con SHA-256",
  ```python
  import hashlib
  from urllib.parse import parse_qsl

  class LegacyUrlSigner:
      def __init__(self, secret_key: bytes) -> None:
          self._secret = secret_key

      def sign_query(self, query_bytes: bytes) -> str:
          # Defecto 1: construcción de prefijo secreto sobre Merkle-Damgard
          digest = hashlib.sha256(self._secret + query_bytes).hexdigest()
          return digest

      def verify_query(self, query_bytes: bytes, provided_sig: str) -> bool:
          expected = self.sign_query(query_bytes)
          # Defecto 2: comparación de cadenas susceptible a canal temporal
          return expected == provided_sig

      def parse_verified_params(
          self, query_bytes: bytes, provided_sig: str
      ) -> dict[str, str]:
          if not self.verify_query(query_bytes, provided_sig):
              raise ValueError("Firma inválida")
          # Defecto 3: parse_qsl sobrescribe claves repetidas con el último valor
          decoded = query_bytes.decode("latin-1")
          return dict(parse_qsl(decoded, keep_blank_values=True))
  ```,
)

La causa raíz combina tres vulnerabilidades acopladas. En primer lugar, `hashlib.sha256(self._secret + query_bytes)` implementa literalmente la construcción vulnerable $H(k thin "||" thin m)$, exponiendo el estado interno de Merkle-Damgård. En segundo lugar, `expected == provided_sig` introduce una fuga de temporización dependiente del prefijo coincidente. En tercer lugar, el analizador `dict(parse_qsl(...))` aplica semántica de _último parámetro gana_ sobre claves duplicadas, amplificando el impacto de cualquier sufijo añadido sobre el mensaje firmado.

=== Verificación de Invariantes

Para validar de forma automatizada que el subsistema de autenticación cumple las propiedades `EUF-CMA`, rechazo de alteraciones y normalización determinista, la suite defensiva en `pytest` verifica la integridad sobre cargas canónicas, el rechazo ante cualquier mutación o extensión de bytes, la invariancia frente a diferencias de longitud de firma y la independencia respecto a `hashlib.sha256` directo.

#code-block(
  lang: "python",
  title: "test_mac_integrity.py — Pruebas defensivas de autenticación de mensajes",
  ```python
  import hashlib
  import hmac
  import pytest
  from app.security.signing import SecureUrlSigner

  SECRET = b"pakay-test-signing-key-32-bytes!"

  def test_hmac_differs_from_secret_prefix_hash() -> None:
      signer = SecureUrlSigner(SECRET)
      payload = b"resource=report-2026&role=reader"
      tag = signer.sign_query(payload)
      prefix_hash = hashlib.sha256(SECRET + payload).hexdigest()
      assert tag != prefix_hash
      assert tag == hmac.new(SECRET, payload, hashlib.sha256).hexdigest()

  def test_rejects_appended_or_mutated_payload() -> None:
      signer = SecureUrlSigner(SECRET)
      original = b"resource=report-2026&role=reader"
      tag = signer.sign_query(original)
      assert signer.verify_query(original, tag) is True
      assert signer.verify_query(original + b"&role=admin", tag) is False
      assert signer.verify_query(original + b"\x80\x00&role=admin", tag) is False

  def test_rejects_duplicate_keys_and_malformed_signatures() -> None:
      signer = SecureUrlSigner(SECRET)
      ambiguous = b"role=reader&role=admin"
      tag = signer.sign_query(ambiguous)
      with pytest.raises(ValueError, match="duplicado"):
          signer.parse_verified_params(ambiguous, tag)
      assert signer.verify_query(b"role=reader", tag[:32]) is False
      assert signer.verify_query(b"role=reader", "not-hex-signature") is False
  ```,
)

=== Remediación

La corrección definitiva sustituye el prefijo secreto por `hmac.new` instanciado con `hashlib.sha256`, reemplaza la comparación estándar por `hmac.compare_digest` (que opera en tiempo constante sobre cadenas ASCII o secuencias de bytes de igual longitud) y exige estricto rechazo ante parámetros duplicados y codificación `UTF-8` válida antes de aceptar la carga autenticada.

#code-block(
  lang: "diff",
  title: "signing_legacy.py — Migración a HMAC-SHA256 y comparación en tiempo constante",
  ```diff
  --- a/app/security/signing.py
  +++ b/app/security/signing.py
  @@ -1,22 +1,33 @@
   import hashlib
  +import hmac
   from urllib.parse import parse_qsl
   
  -class LegacyUrlSigner:
  +class SecureUrlSigner:
       def __init__(self, secret_key: bytes) -> None:
  +        if len(secret_key) < 32:
  +            raise ValueError("La clave HMAC debe tener al menos 256 bits")
           self._secret = secret_key
   
       def sign_query(self, query_bytes: bytes) -> str:
  -        digest = hashlib.sha256(self._secret + query_bytes).hexdigest()
  -        return digest
  +        return hmac.new(self._secret, query_bytes, hashlib.sha256).hexdigest()
   
       def verify_query(self, query_bytes: bytes, provided_sig: str) -> bool:
  +        if not isinstance(provided_sig, str) or len(provided_sig) != 64:
  +            return False
           expected = self.sign_query(query_bytes)
  -        return expected == provided_sig
  +        return hmac.compare_digest(expected, provided_sig.lower())
   
       def parse_verified_params(
           self, query_bytes: bytes, provided_sig: str
       ) -> dict[str, str]:
           if not self.verify_query(query_bytes, provided_sig):
               raise ValueError("Firma inválida")
  -        decoded = query_bytes.decode("latin-1")
  -        return dict(parse_qsl(decoded, keep_blank_values=True))
  +        decoded = query_bytes.decode("utf-8", errors="strict")
  +        pairs = parse_qsl(decoded, keep_blank_values=True, strict_parsing=True)
  +        result: dict[str, str] = {}
  +        for key, value in pairs:
  +            if key in result:
  +                raise ValueError(f"Parámetro duplicado no permitido: {key}")
  +            result[key] = value
  +        return result
  ```,
)

#callout(kind: "rojo", title: "Comparación en Tiempo Constante y Canonicidad de Entrada")[
  Migrar a `HMAC-SHA256` resuelve la vulnerabilidad de extensión de longitud, pero resulta insuficiente si el verificador conserva una comparación con `==` o acepta representaciones ambiguas de entrada. En protocolos binarios o estructurados, todo campo variable debe serializarse con prefijo de longitud o mediante un formato canónico estricto antes de invocar `hmac.new`, evitando que dos estructuras semánticamente distintas produzcan la misma secuencia de bytes autenticada.
]

== Unicidad de Nonces en Cifrado y Firmas

=== Fundamento Teórico

Un *nonce* (_number used once_) es un valor público que parametriza una invocación criptográfica para garantizar que la misma clave secreta nunca produzca el mismo estado interno en dos operaciones distintas. A diferencia de una clave secreta, el nonce no requiere confidencialidad y suele transmitirse en texto claro junto al texto cifrado o derivarse de manera determinista a partir de información compartida. Sin embargo, su requisito de unicidad bajo una misma clave es una precondición matemática absoluta en la mayoría de los esquemas contemporáneos de cifrado autenticado y firmas digitales.

En el cifrado autenticado `AES-GCM` (*Galois/Counter Mode*, NIST SP 800-38D), la confidencialidad se logra mediante el modo contador (`CTR`), que convierte el cifrador de bloques `AES` en un cifrador de flujo aditivo, mientras que la autenticidad se calcula mediante un código de autenticación polinomial universal (`GHASH`) evaluado sobre el cuerpo finito $FF_(2^(128))$. La reutilización de un solo nonce $N$ bajo la misma clave $K$ produce una falla catastrófica doble: cancela el flujo de clave revelando el `XOR` de ambos textos planos y expone la subclave de autenticación $H$, permitiendo forjar etiquetas válidas para cualquier mensaje arbitrario mientras siga activa la clave $K$.

Un colapso algebraico análogo ocurre en las firmas digitales sobre curvas elípticas basadas en `ECDSA` (*Elliptic Curve Digital Signature Algorithm*, FIPS 186-5). Cada firma depende de un escalar efímero $k$ que debe elegirse uniformemente al azar y permanecer estrictamente secreto e irrepetible. Si dos mensajes distintos se firman con el mismo escalar $k$ —o incluso si $k$ presenta un sesgo de pocos bits derivado de un generador defectuoso—, el sistema de ecuaciones lineales resultante sobre $ZZ_n$ permite despejar directamente tanto el escalar efímero $k$ como la clave privada permanente $d$ con aritmética modular elemental. Por ello, la ingeniería moderna reemplaza la aleatoriedad en tiempo de firma por derivación determinista criptográfica conforme a *RFC 6979* o migra directamente a `Ed25519` (RFC 8032), donde el escalar se deriva internamente mediante un hash criptográfico de la clave privada y el mensaje.

=== Modelo Matemático

Consideremos en primer término la estructura algebraica de `AES-GCM` sobre el cuerpo finito $FF_(2^(128)) tilde.equiv FF_2[x] / (x^(128) + x^7 + x^2 + x + 1)$, donde la adición corresponde a la operación bit a bit `XOR` ($plus.o$) y la multiplicación se realiza módulo el polinomio irreducible $g(x)$. Dada una clave $K$, un nonce de 96 bits $N$, datos asociados autenticados $A$ y bloques de texto plano $P_1, ..., P_m$, el bloque contador inicial es $J_0 = N thin "||" thin 0^(31) thin "||" thin 1$. El cifrado y la etiqueta de autenticación se calculan como:

$ C_j = P_j plus.o E_K("inc"_32(J_0, j)), quad T = "GHASH"_H(A, C) plus.o E_K(J_0) $

donde la subclave de autenticación es $H = E_K(0^(128))$ y el polinomio universal `GHASH` evalúa la secuencia de bloques $X_1, ..., X_L$ (formada por $A$, $C$ y el bloque de longitudes codificadas $"len"(A)_64 thin "||" thin "len"(C)_64$) mediante:

$ "GHASH"_H(A, C) = sum_(j=1)^L X_j dot H^(L - j + 1) quad "en" FF_(2^(128)) $

Si la misma pareja $(K, N)$ se emplea para cifrar dos mensajes distintos $(A_1, P_1)$ y $(A_2, P_2)$, el valor de contador $J_0$ y la máscara final $E_K(J_0)$ son idénticos en ambas ejecuciones. En primer lugar, la confidencialidad colapsa de inmediato porque el flujo de clave se cancela:

$ C_1 plus.o C_2 = (P_1 plus.o E_K("inc"_32(J_0, 1))) plus.o (P_2 plus.o E_K("inc"_32(J_0, 1))) = P_1 plus.o P_2 $

En segundo lugar, al sumar las dos etiquetas $T_1$ y $T_2$ en característica 2, la máscara secreta $E_K(J_0)$ también desaparece por completo:

$ T_1 plus.o T_2 = "GHASH"_H(A_1, C_1) plus.o "GHASH"_H(A_2, C_2) = sum_(j=1)^L (X_(1,j) plus.o X_(2,j)) dot H^(L - j + 1) $

Esta igualdad define una ecuación polinomial de grado $L$ en una sola incógnita $H in FF_(2^(128))$ cuyos coeficientes son completamente públicos. Dado que la factorización de polinomios sobre cuerpos finitos mediante el algoritmo de Cantor-Zassenhaus tiene complejidad polinomial, las raíces candidatas de $H$ se determinan de forma eficiente. Una vez conocida $H$, se despeja también la máscara $E_K(J_0) = T_1 plus.o "GHASH"_H(A_1, C_1)$, invalidando de forma irreversible la propiedad `INT-CTXT` para toda la vida útil de la clave $K$ (fenómeno conocido en la literatura como el _ataque prohibido_ de Joux).

En el dominio de firmas digitales, consideremos `ECDSA` sobre un subgrupo cíclico de curva elíptica de orden primo $n$ con punto generador $G$, clave privada $d in {1, ..., n - 1}$ y clave pública $Q = d G$. Para firmar un resumen criptográfico truncado $z = H(m)$, el firmante selecciona un escalar efímero $k in {1, ..., n - 1}$, calcula el punto $R = k G = (x_R, y_R)$ y emite el par $(r, s)$ definido por:

$ r = x_R mod n, quad s = k^(-1)(z + r d) mod n $

Supongamos ahora que dos mensajes distintos con resúmenes $z_1 != z_2$ se firman empleando el mismo escalar efímero $k_1 = k_2 = k$. Dado que el punto $R = k G$ depende exclusivamente de $k$, ambas firmas exhiben idéntico componente $r$, lo que resulta inmediatamente detectable mediante inspección pública de firmas. Restando las congruencias de $s_1$ y $s_2$ módulo $n$, el término $r d$ se cancela:

$ s_1 - s_2 equiv k^(-1)(z_1 + r d) - k^(-1)(z_2 + r d) equiv k^(-1)(z_1 - z_2) mod n $

Como $n$ es primo y $s_1 != s_2 mod n$, existe el inverso multiplicativo $(s_1 - s_2)^(-1) mod n$, permitiendo despejar el escalar efímero $k$ de manera exacta:

$ k = (z_1 - z_2)(s_1 - s_2)^(-1) mod n $

Sustituyendo $k$ en la primera ecuación de firma, la clave privada a largo plazo $d$ queda determinada de forma cerrada sin necesidad de resolver el problema del logaritmo discreto sobre la curva elíptica:

$ d = r^(-1)(s_1 k - z_1) mod n $

La eliminación estructural de esta clase de fallos se obtiene mediante dos estándares complementarios: *RFC 6979*, que sustituye la generación aleatoria de $k$ en `ECDSA` por una derivación determinista $k = "HMAC-DRBG"(d, z)$ que vincula únicamente cada mensaje a un escalar irrepetible sin requerir entropía externa en tiempo de firma; y `Ed25519` (RFC 8032), donde el escalar $r$ se computa determinísticamente como $r = H("prefix" thin "||" thin m) mod ell$ sobre la curva Edwards retorcida `Curve25519`, integrando además protección contra maleabilidad de firmas y fórmulas completas en tiempo constante.

#diagram-frame(caption: [Consecuencia algebraica de la reutilización de nonces frente a la arquitectura defensiva basada en unicidad garantizada y firmas deterministas.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#334155"),
    edge-stroke: 0.7pt + rgb("#475569"),
    node((0, 0), [*Nonce reutilizado*\ $(K, N)$ o escalar $k$], fill: rgb("#fbf4f6"), stroke: 0.8pt + rgb("#881337"), corner-radius: 3pt, inset: 6pt),
    node((1, 0), [*Colapso AES-GCM*\ Cancelación de $E_K(J_0)$\ Raíz de $H in FF_(2^(128))$], fill: rgb("#fbf4f6"), stroke: 0.8pt + rgb("#881337"), corner-radius: 3pt, inset: 6pt),
    node((2, 0), [*Colapso ECDSA*\ $k = (z_1 - z_2)(s_1 - s_2)^(-1)$\ Exposición de $d$], fill: rgb("#fbf4f6"), stroke: 0.8pt + rgb("#881337"), corner-radius: 3pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[AEAD], label-side: top, label-sep: 4pt),
    edge((0, 0), (2, 0), "->", label: text(size: 7pt)[firma], bend: 26deg, label-side: auto, label-sep: 4pt),

    node((0, 1), [*Diseño defensivo*\ Separación por operación], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), corner-radius: 3pt, inset: 6pt),
    node((1, 1), [*AES-GCM / SIV*\ Nonce CSPRNG 96 bits\ Límite $<= 2^(32)$ msgs], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), corner-radius: 3pt, inset: 6pt),
    node((2, 1), [*Ed25519 / RFC 6979*\ Escalar determinista\ Sin RNG en firma], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), corner-radius: 3pt, inset: 6pt),
    edge((0, 1), (1, 1), "->", label: text(size: 7pt)[cifrado], label-side: bottom, label-sep: 4pt),
    edge((0, 1), (2, 1), "->", label: text(size: 7pt)[firma], bend: -26deg, label-side: auto, label-sep: 4pt),
  )
]

=== Fronteras de Confianza

El mantenimiento de la unicidad de nonces suele romperse en las fronteras operativas entre procesos sin estado, entornos virtualizados y reinicios de contenedores. Cuando múltiples réplicas horizontales de un microservicio comparten la misma clave `AES-GCM` y generan nonces mediante un contador secuencial en memoria que comienza en cero tras cada despliegue, dos instancias distintas producen colisiones inmediatas de $(K, N)$ desde la primera solicitud concurrente. Del mismo modo, restaurar una instantánea de máquina virtual retrocede el estado interno de generadores pseudoaleatorios en espacio de usuario (`PRNG`), repitiendo secuencias completas de nonces y escalares efímeros.

Incluso al utilizar un generador criptográficamente seguro del sistema operativo (`CSPRNG`, como `getrandom` en Linux expuesto vía `os.urandom`), los nonces aleatorios de 96 bits están sujetos a la paradoja del cumpleaños: tras $q$ cifrados bajo la misma clave, la probabilidad de colisión se aproxima a $q^2 / 2^(97)$. Por ello, NIST SP 800-38D impone un límite estricto de $2^(32)$ invocaciones por clave con nonces aleatorios de 96 bits (manteniendo el riesgo de colisión por debajo de $2^(-32)$). Cuando un entorno no puede garantizar límites de invocación ni ausencia de clonación de estado, la arquitectura debe adoptar construcciones resistentes al mal uso de nonces como `AES-GCM-SIV` (RFC 8452) o derivar una clave única por mensaje mediante `HKDF` / cifrado por sobres.

=== Diagnóstico del Defecto

El siguiente antipatrón de servicio criptográfico ilustra un fallo recurrente en despliegues distribuidos: un contador volátil en memoria reinicializado a cero en cada instancia de proceso para construir nonces de `AES-GCM`, sin límite de invocaciones ni soporte de firmas deterministas auditadas.

#code-block(
  lang: "python",
  title: "crypto_service_legacy.py — Antipatrón de nonce reiniciable en AES-GCM",
  ```python
  import struct
  from cryptography.hazmat.primitives.ciphers.aead import AESGCM

  class LegacyCryptoService:
      def __init__(self, key_256: bytes) -> None:
          self._aead = AESGCM(key_256)
          # Defecto 1: contador volátil en memoria; colisiona entre réplicas o reinicios
          self._counter = 0

      def _next_nonce(self) -> bytes:
          self._counter += 1
          return struct.pack(">I", 0) + struct.pack(">Q", self._counter)

      def encrypt_record(self, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
          nonce = self._next_nonce()
          ciphertext = self._aead.encrypt(nonce, plaintext, aad)
          return nonce, ciphertext

      def decrypt_record(self, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
          return self._aead.decrypt(nonce, ciphertext, aad)
  ```,
)

Cuando dos trabajadores de un clúster instancian `LegacyCryptoService` con la misma clave `key_256` cargada desde configuración, ambos producen exactamente el nonce `0x000000000000000000000001` en su primera operación. A partir de ese instante, ambos textos cifrados comparten $J_0$, exponiendo el `XOR` de los datos cifrados y la ecuación polinomial para $H$. Adicionalmente, el servicio no impone ningún techo de invocaciones ni integra firmas deterministas auditadas para la autenticación asimétrica de comprobantes.

=== Verificación de Invariantes

La suite defensiva en `pytest` verifica cinco invariantes operativos: que dos instancias independientes con la misma clave produzcan nonces distintos de 96 bits para el mismo texto plano, que las longitudes de clave y nonce sean validadas estrictamente, que el servicio bloquee nuevas invocaciones al alcanzar el límite seguro de uso por clave, que cualquier alteración del texto cifrado o `AAD` dispare `InvalidTag`, y que las firmas asimétricas mediante `Ed25519` sean deterministas e inmunes a agotamiento de entropía en tiempo de firma.

#code-block(
  lang: "python",
  title: "test_nonce_invariants.py — Pruebas defensivas de unicidad y determinismo",
  ```python
  import os
  import pytest
  from cryptography.exceptions import InvalidTag
  from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
  from app.security.crypto_service import HardenedCryptoService

  def test_independent_instances_generate_distinct_nonces() -> None:
      key = os.urandom(32)
      svc_a = HardenedCryptoService(key, Ed25519PrivateKey.generate())
      svc_b = HardenedCryptoService(key, Ed25519PrivateKey.generate())
      nonce_a, ct_a = svc_a.encrypt_record(b"saldo=1500", b"tenant:alpha")
      nonce_b, ct_b = svc_b.encrypt_record(b"saldo=1500", b"tenant:alpha")
      assert len(nonce_a) == 12 and len(nonce_b) == 12
      assert nonce_a != nonce_b
      assert ct_a != ct_b
      assert svc_a.decrypt_record(nonce_b, ct_b, b"tenant:alpha") == b"saldo=1500"

  def test_rejects_tampered_ciphertext_or_mismatched_aad() -> None:
      svc = HardenedCryptoService(os.urandom(32), Ed25519PrivateKey.generate())
      nonce, ct = svc.encrypt_record(b"documento-confidencial", b"doc:42")
      with pytest.raises(InvalidTag):
          svc.decrypt_record(nonce, ct, b"doc:99")
      corrupted = bytearray(ct)
      corrupted[-1] ^= 0x01
      with pytest.raises(InvalidTag):
          svc.decrypt_record(nonce, bytes(corrupted), b"doc:42")

  def test_enforces_invocation_ceiling_and_deterministic_ed25519() -> None:
      signing_key = Ed25519PrivateKey.generate()
      svc = HardenedCryptoService(os.urandom(32), signing_key, max_ops=2)
      svc.encrypt_record(b"m1", b"ctx")
      svc.encrypt_record(b"m2", b"ctx")
      with pytest.raises(RuntimeError, match="rotación obligatoria"):
          svc.encrypt_record(b"m3", b"ctx")
      sig_1 = svc.sign_receipt(b"tx-001")
      sig_2 = svc.sign_receipt(b"tx-001")
      assert sig_1 == sig_2
      assert svc.verify_receipt(b"tx-001", sig_1) is True
  ```,
)

=== Remediación

El parche reemplaza el contador reiniciable por nonces de 96 bits obtenidos directamente del `CSPRNG` del sistema (`os.urandom(12)`), introduce un umbral explícito de operaciones por clave para forzar rotación preventiva antes de acercarse a la cota de cumpleaños, y adopta `Ed25519` para firmas digitales deterministas conforme a RFC 8032.

#code-block(
  lang: "diff",
  title: "crypto_service_legacy.py — Nonces CSPRNG por operación y firmas Ed25519",
  ```diff
  --- a/app/security/crypto_service.py
  +++ b/app/security/crypto_service.py
  @@ -1,19 +1,45 @@
  -import struct
  +import os
  +from cryptography.exceptions import InvalidSignature
  +from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
   from cryptography.hazmat.primitives.ciphers.aead import AESGCM
   
  -class LegacyCryptoService:
  -    def __init__(self, key_256: bytes) -> None:
  +MAX_RANDOM_GCM_INVOCATIONS = 1 << 30
  +
  +class HardenedCryptoService:
  +    def __init__(
  +        self,
  +        key_256: bytes,
  +        signing_key: Ed25519PrivateKey,
  +        max_ops: int = MAX_RANDOM_GCM_INVOCATIONS,
  +    ) -> None:
  +        if len(key_256) != 32:
  +            raise ValueError("AES-256-GCM requiere exactamente 32 bytes de clave")
           self._aead = AESGCM(key_256)
  -        self._counter = 0
  -
  -    def _next_nonce(self) -> bytes:
  -        self._counter += 1
  -        return struct.pack(">I", 0) + struct.pack(">Q", self._counter)
  +        self._signing_key = signing_key
  +        self._verify_key = signing_key.public_key()
  +        self._max_ops = max_ops
  +        self._ops_count = 0
   
       def encrypt_record(self, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
  -        nonce = self._next_nonce()
  +        if self._ops_count >= self._max_ops:
  +            raise RuntimeError("Límite de invocaciones alcanzado: rotación obligatoria")
  +        nonce = os.urandom(12)
           ciphertext = self._aead.encrypt(nonce, plaintext, aad)
  +        self._ops_count += 1
           return nonce, ciphertext
   
       def decrypt_record(self, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
  +        if len(nonce) != 12:
  +            raise ValueError("El nonce AES-GCM debe medir exactamente 12 bytes")
           return self._aead.decrypt(nonce, ciphertext, aad)
  +
  +    def sign_receipt(self, payload: bytes) -> bytes:
  +        return self._signing_key.sign(payload)
  +
  +    def verify_receipt(self, payload: bytes, signature: bytes) -> bool:
  +        try:
  +            self._verify_key.verify(signature, payload)
  +            return True
  +        except InvalidSignature:
  +            return False
  ```,
)

#callout(kind: "cian", title: "Límite de Invocaciones por Clave en NIST SP 800-38D")[
  Con nonces aleatorios de 96 bits, nunca debe excederse el umbral de $2^(32)$ cifrados por clave (en sistemas críticos suele fijarse un margen conservador de $2^(30)$). Para servicios de alto volumen que superan millones de operaciones diarias, la estrategia óptima no es prolongar el uso de una clave global, sino combinar `AES-256-GCM` con claves efímeras derivadas por objeto mediante cifrado por sobres, de modo que cada clave de datos proteja un único registro o un lote acotado.
]

== Cifrado por Sobres Mediante KMS

=== Fundamento Teórico

Almacenar claves de cifrado de larga duración junto a los datos cifrados —o inyectar una única clave simétrica estática en las variables de entorno de todos los contenedores de aplicación— concentra todo el riesgo criptográfico en un solo punto de falla. Si un volcado de memoria, un registro de auditoría mal configurado o una copia de seguridad filtrada expone esa clave maestra, cada registro histórico y futuro queda comprometido de manera simultánea y exige re-cifrar íntegramente toda la base de datos bajo emergencia.

La arquitectura de *cifrado por sobres* (_envelope encryption_) resuelve este acoplamiento estableciendo una jerarquía estricta de dos niveles de claves. En el nivel superior reside la *clave de cifrado de claves* (`KEK`, _Key Encryption Key_), custodiada exclusivamente dentro de un módulo de seguridad de hardware (`HSM`) o un servicio gestionado de claves (`KMS`). La `KEK` nunca abandona el perímetro del `KMS` en texto claro; el servicio únicamente expone operaciones autenticadas y auditables de generación y desencapsulado de claves de datos. En el nivel operativo, para cada documento, registro sensible o lote acotado, el `KMS` genera una *clave de cifrado de datos* (`DEK`, _Data Encryption Key_) efímera de 256 bits y devuelve simultáneamente su versión en texto claro (para cifrar localmente con `AES-256-GCM`) y su versión encapsulada bajo la `KEK` (`wrapped_dek`).

Una vez cifrada la carga útil en memoria de la aplicación, la `DEK` en texto claro se descarta de inmediato y la base de datos persiste únicamente la tupla compuesta por el texto cifrado, el nonce, el identificador de versión de `KEK` y la `wrapped_dek`. Esta separación aporta dos garantías esenciales: en primer lugar, el volumen de datos cifrados por cada `DEK` es mínimo, eliminando prácticamente cualquier acercamiento al límite de invocaciones de `AES-GCM`; en segundo lugar, al incluir un contexto de datos asociados autenticados (`AAD`, como el identificador de inquilino, tabla y clave primaria del registro) tanto en el cifrado local como en el `EncryptionContext` del `KMS`, se impide que un texto cifrado legítimo sea trasplantado de un registro o inquilino a otro sin provocar un fallo criptográfico inmediato.

#diagram-frame(caption: [Flujo de cifrado por sobres separando la custodia física de la KEK en KMS, el cifrado efímero con DEK en aplicación y la persistencia autenticada por AAD.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#334155"),
    edge-stroke: 0.7pt + rgb("#475569"),
    node((0, 0), [*Aplicación Backend*\ Cifrado local `AES-GCM`\ Descarta `DEK` tras uso], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), corner-radius: 3pt, inset: 6pt),
    node((1, 0), [*Servicio KMS / HSM*\ Custodia exclusiva `KEK`\ Valida `EncryptionContext`], fill: rgb("#f3f6fb"), stroke: 0.8pt + rgb("#1e3a8a"), corner-radius: 3pt, inset: 6pt),
    node((2, 0), [*Almacén Persistente*\ `ciphertext` + `nonce`\ `wrapped_dek` + `kek_id`], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), corner-radius: 3pt, inset: 6pt),
    edge((0, 0), (1, 0), "<->", label: text(size: 7pt)[`GenerateDataKey`], label-side: bottom, label-sep: 4pt),
    edge((0, 0), (2, 0), "->", label: text(size: 7pt)[persiste\ sobre + `AAD`], bend: 24deg, label-side: auto, label-sep: 4pt),

    node((0, 1), [*Solicitud de Lectura*\ Reconstruye `AAD` esperada], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), corner-radius: 3pt, inset: 6pt),
    node((1, 1), [*Verificación KMS*\ Desenvuelve `wrapped_dek`\ exige mismo contexto], fill: rgb("#f3f6fb"), stroke: 0.8pt + rgb("#1e3a8a"), corner-radius: 3pt, inset: 6pt),
    node((2, 1), [*Texto Plano Efímero*\ Validación de etiqueta `GCM`\ Rechazo ante trasplante], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), corner-radius: 3pt, inset: 6pt),
    edge((0, 1), (1, 1), "->", label: text(size: 7pt)[`Decrypt`\ + ctx], label-side: bottom, label-sep: 4pt),
    edge((1, 1), (2, 1), "->", label: text(size: 7pt)[`DEK`\ efímera], label-side: bottom, label-sep: 4pt),
  )
]

=== Fronteras de Confianza

El cifrado por sobres traza tres fronteras de confianza claramente delimitadas entre el plano de almacenamiento, el plano de cómputo y el plano de custodia de claves. Un administrador de base de datos o un tercero que obtenga una copia de respaldo del motor relacional únicamente observa bloques cifrados y claves `wrapped_dek` opacas, sin acceso a las políticas `IAM` que autorizan invocar `kms:Decrypt`. Recíprocamente, el `KMS` nunca recibe los datos de negocio en texto claro, preservando la confidencialidad y evitando cuellos de botella de red al transferir únicamente claves de 32 bytes.

En la frontera entre la aplicación y el `KMS`, el principio de mínimo privilegio exige restringir las políticas de acceso por rol de servicio y vincular las llamadas `kms:Decrypt` al contexto criptográfico (`EncryptionContext`). Asimismo, el identificador de contexto empleado como `AAD` debe construirse en el servidor a partir de la identidad autenticada del propietario del registro y nunca confiarse directamente desde campos modificables por el cliente.

=== Diagnóstico del Defecto

El siguiente antipatrón muestra un repositorio de bóveda de documentos que utiliza una única clave estática cargada desde una variable de entorno global, omite la generación de claves por registro y pasa `None` como `AAD`, permitiendo que el contenido cifrado de una fila se mueva impunemente a otra fila sin detección criptográfica.

#code-block(
  lang: "python",
  title: "vault_storage_legacy.py — Antipatrón de clave estática global sin AAD",
  ```python
  import os
  from dataclasses import dataclass
  from cryptography.hazmat.primitives.ciphers.aead import AESGCM

  @dataclass(frozen=True)
  class LegacyEncryptedRecord:
      record_id: str
      tenant_id: str
      nonce: bytes
      ciphertext: bytes

  class LegacyVaultStorage:
      def __init__(self, static_master_key: bytes) -> None:
          # Defecto 1: clave maestra en memoria de aplicación compartida por todos los registros
          self._aead = AESGCM(static_master_key)

      def seal(self, tenant_id: str, record_id: str, plaintext: bytes) -> LegacyEncryptedRecord:
          nonce = os.urandom(12)
          # Defecto 2: AAD vacío; no vincula el texto cifrado al inquilino ni al registro
          ciphertext = self._aead.encrypt(nonce, plaintext, None)
          return LegacyEncryptedRecord(record_id, tenant_id, nonce, ciphertext)

      def unseal(self, record: LegacyEncryptedRecord) -> bytes:
          return self._aead.decrypt(record.nonce, record.ciphertext, None)
  ```,
)

Este diseño presenta tres debilidades estructurales. Primero, cualquier exposición del proceso de aplicación compromete directamente `static_master_key` y con ella todos los inquilinos del sistema. Segundo, carecer de `wrapped_dek` impide rotar la clave maestra de forma ágil o auditar accesos por registro desde el `KMS`. Tercero, omitir el parámetro `AAD` rompe la integridad contextual: sustituir `(nonce, ciphertext)` de la fila `record_id="A"` en la fila `record_id="B"` del mismo o distinto inquilino supera la verificación de `AESGCM.decrypt` sin error alguno.

=== Verificación de Invariantes

La suite defensiva en `pytest` utiliza un doble de prueba en memoria que modela fielmente el contrato del `KMS` (`generate_data_key` y `decrypt_data_key` con validación obligatoria de contexto) y comprueba la unicidad de `DEK` por registro, el éxito del descifrado bajo contexto íntegro y el rechazo estricto ante cualquier intento de trasplante de inquilino o de identificador de registro.

#code-block(
  lang: "python",
  title: "test_envelope_kms.py — Pruebas defensivas de cifrado por sobres y AAD",
  ```python
  import os
  import pytest
  from cryptography.exceptions import InvalidTag
  from cryptography.hazmat.primitives.ciphers.aead import AESGCM
  from app.security.vault_storage import EnvelopeRecord, EnvelopeVaultStorage

  class InMemoryKmsClient:
      def __init__(self, kek_id: str = "kms-kek-v1") -> None:
          self._kek_id = kek_id
          self._kek = AESGCM(os.urandom(32))

      def generate_data_key(self, context: dict[str, str]) -> tuple[str, bytes, bytes]:
          dek = os.urandom(32)
          nonce = os.urandom(12)
          aad = "|".join(f"{k}={v}" for k, v in sorted(context.items())).encode("utf-8")
          wrapped = nonce + self._kek.encrypt(nonce, dek, aad)
          return self._kek_id, dek, wrapped

      def decrypt_data_key(
          self, kek_id: str, wrapped_dek: bytes, context: dict[str, str]
      ) -> bytes:
          if kek_id != self._kek_id:
              raise ValueError("KEK desconocida")
          aad = "|".join(f"{k}={v}" for k, v in sorted(context.items())).encode("utf-8")
          return self._kek.decrypt(wrapped_dek[:12], wrapped_dek[12:], aad)

  def test_envelope_uses_unique_wrapped_dek_per_record() -> None:
      vault = EnvelopeVaultStorage(InMemoryKmsClient())
      r1 = vault.seal("tenant-a", "rec-1", b"secreto-financiero")
      r2 = vault.seal("tenant-a", "rec-1", b"secreto-financiero")
      assert r1.wrapped_dek != r2.wrapped_dek
      assert r1.ciphertext != r2.ciphertext
      assert vault.unseal(r1, expected_tenant="tenant-a", expected_record="rec-1") == b"secreto-financiero"

  def test_envelope_rejects_cross_tenant_or_record_transplant() -> None:
      vault = EnvelopeVaultStorage(InMemoryKmsClient())
      original = vault.seal("tenant-a", "rec-1", b"clave-privada-cliente")
      transplanted = EnvelopeRecord(
          record_id="rec-2",
          tenant_id="tenant-b",
          kek_id=original.kek_id,
          wrapped_dek=original.wrapped_dek,
          nonce=original.nonce,
          ciphertext=original.ciphertext,
      )
      with pytest.raises(InvalidTag):
          vault.unseal(transplanted, expected_tenant="tenant-b", expected_record="rec-2")
  ```,
)

=== Remediación

El parche introduce un cliente `KMS` inyectado por interfaz, genera una `DEK` efímera por cada operación `seal`, vincula de manera canónica el par `(tenant_id, record_id)` tanto en el `EncryptionContext` del `KMS` como en el `AAD` local de `AES-256-GCM`, y valida explícitamente el contexto esperado antes de autorizar la recuperación del texto plano.

#code-block(
  lang: "diff",
  title: "vault_storage_legacy.py — Cifrado por sobres con DEK efímera y contexto AAD",
  ```diff
  --- a/app/security/vault_storage.py
  +++ b/app/security/vault_storage.py
  @@ -1,22 +1,52 @@
   import os
   from dataclasses import dataclass
  +from typing import Protocol
   from cryptography.hazmat.primitives.ciphers.aead import AESGCM
   
  +class KmsClient(Protocol):
  +    def generate_data_key(self, context: dict[str, str]) -> tuple[str, bytes, bytes]: ...
  +    def decrypt_data_key(
  +        self, kek_id: str, wrapped_dek: bytes, context: dict[str, str]
  +    ) -> bytes: ...
  +
   @dataclass(frozen=True)
  -class LegacyEncryptedRecord:
  +class EnvelopeRecord:
       record_id: str
       tenant_id: str
  +    kek_id: str
  +    wrapped_dek: bytes
       nonce: bytes
       ciphertext: bytes
   
  -class LegacyVaultStorage:
  -    def __init__(self, static_master_key: bytes) -> None:
  -        self._aead = AESGCM(static_master_key)
  +class EnvelopeVaultStorage:
  +    def __init__(self, kms: KmsClient) -> None:
  +        self._kms = kms
   
  -    def seal(self, tenant_id: str, record_id: str, plaintext: bytes) -> LegacyEncryptedRecord:
  +    @staticmethod
  +    def _build_context(tenant_id: str, record_id: str) -> tuple[dict[str, str], bytes]:
  +        ctx = {"tenant_id": tenant_id, "record_id": record_id}
  +        aad = f"tenant_id={tenant_id}|record_id={record_id}".encode("utf-8")
  +        return ctx, aad
  +
  +    def seal(self, tenant_id: str, record_id: str, plaintext: bytes) -> EnvelopeRecord:
  +        ctx, aad = self._build_context(tenant_id, record_id)
  +        kek_id, dek_plain, wrapped_dek = self._kms.generate_data_key(ctx)
           nonce = os.urandom(12)
  -        ciphertext = self._aead.encrypt(nonce, plaintext, None)
  -        return LegacyEncryptedRecord(record_id, tenant_id, nonce, ciphertext)
  +        ciphertext = AESGCM(dek_plain).encrypt(nonce, plaintext, aad)
  +        return EnvelopeRecord(record_id, tenant_id, kek_id, wrapped_dek, nonce, ciphertext)
   
  -    def unseal(self, record: LegacyEncryptedRecord) -> bytes:
  -        return self._aead.decrypt(record.nonce, record.ciphertext, None)
  +    def unseal(
  +        self, record: EnvelopeRecord, expected_tenant: str, expected_record: str
  +    ) -> bytes:
  +        ctx, aad = self._build_context(expected_tenant, expected_record)
  +        dek_plain = self._kms.decrypt_data_key(record.kek_id, record.wrapped_dek, ctx)
  +        return AESGCM(dek_plain).decrypt(record.nonce, record.ciphertext, aad)
  ```,
)

#callout(kind: "verde", title: "Vinculación de Contexto AAD contra Trasplante de Registros")[
  El parámetro `AAD` en `AES-GCM` no se cifra, pero participa directamente en el polinomio `GHASH` que genera la etiqueta de autenticación. Al construir `AAD` en el lado del servidor a partir del inquilino autenticado y del identificador de registro, cualquier manipulación directa sobre la base de datos que intercambie columnas cifradas entre usuarios provoca de manera determinista el rechazo por `InvalidTag` tanto en la capa `KMS` como en el descifrado local.
]

== Rotación Continua de Credenciales

=== Fundamento Teórico

Toda clave criptográfica posee un periodo de vigencia acotado (*criptoperiodo*) dictado por políticas de cumplimiento, límites matemáticos de uso y gestión de riesgo ante exposiciones silenciosas. Sin embargo, los sistemas backend que dependen de una única variable de secreto estática convierten cualquier rotación de credenciales en una operación disruptiva: sustituir el valor de golpe invalida instantáneamente todos los tokens de sesión, enlaces firmados y mensajes en cola emitidos segundos antes, provocando fallos masivos de autenticación y caídas parciales de disponibilidad.

La solución estándar en ingeniería de alta disponibilidad es el *anillo de claves versionado con esquema dual* (`active` / `previous`), acoplado al metadato explícito `key_id` (frecuentemente abreviado `kid`) en la cabecera de cada token o sobre criptográfico. Bajo este modelo, la rotación se ejecuta como una máquina de estados de cuatro fases sin interrupción de servicio: (1) *provisión*, donde el nuevo material de clave se distribuye a todas las réplicas como candidato verificable sin emitir todavía con él; (2) *promoción*, donde la nueva clave pasa al rol `active` (única autorizada para firmar o cifrar) y la clave saliente desciende al rol `previous` (autorizada exclusivamente para verificar o descifrar); (3) *drenaje*, durante una ventana de gracia $T_"grace" > T_"ttl"$ superior al tiempo máximo de vida de los tokens emitidos, mientras se monitoriza que el tráfico verificado con `previous` converja a cero; y (4) *revocación*, donde la clave saliente pasa al estado `retired` y se elimina definitivamente del anillo en memoria.

#diagram-frame(caption: [Ciclo de vida de rotación continua con doble clave activa y enrutamiento determinista por `key_id` en FastAPI.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#334155"),
    edge-stroke: 0.7pt + rgb("#475569"),
    node((0, 0), [*Fase 1: Provisión*\ Distribuir `k2` a réplicas\ `active = k1`], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), corner-radius: 3pt, inset: 6pt),
    node((1, 0), [*Fase 2: Promoción*\ `active = k2` (emite)\ `previous = k1` (verifica)], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), corner-radius: 3pt, inset: 6pt),
    node((2, 0), [*Fase 3 y 4: Drenaje*\ Esperar $T_"grace" > T_"ttl"$\ Retirar `k1` (`retired`)], fill: rgb("#fcf6f3"), stroke: 0.8pt + rgb("#9a3412"), corner-radius: 3pt, inset: 6pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[corte\ suave], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[métricas\ a 0], label-side: top, label-sep: 4pt),

    node((0, 1), [*Petición FastAPI*\ Token `kid:sub:exp:mac`], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), corner-radius: 3pt, inset: 6pt),
    node((1, 1), [*Resolución por `key_id`*\ Busca solo `active` / `previous`\ Rechaza `retired` o ausente], fill: rgb("#f3f6fb"), stroke: 0.8pt + rgb("#1e3a8a"), corner-radius: 3pt, inset: 6pt),
    node((2, 1), [*Verificación Constante*\ `HMAC-SHA256` + `exp`\ Registra uso de `previous`], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), corner-radius: 3pt, inset: 6pt),
    edge((0, 1), (1, 1), "->", label: text(size: 7pt)[cabecera], label-side: bottom, label-sep: 4pt),
    edge((1, 1), (2, 1), "->", label: text(size: 7pt)[clave\ exacta], label-side: bottom, label-sep: 4pt),
  )
]

=== Fronteras de Confianza

En el plano de verificación de solicitudes HTTP en FastAPI, el campo `key_id` proviene del cliente y por tanto pertenece al dominio no confiable. Un error clásico al implementar rotación consiste en utilizar `key_id` como ruta de archivo o parámetro dinámico de consulta sin validación estricta, o en iterar silenciosamente sobre una lista ilimitada de claves históricas hasta encontrar una coincidencia (lo que degrada la complejidad temporal y amplía la superficie de oráculos criptográficos).

La frontera de confianza correcta trata `key_id` estrictamente como un selector de índice contra un diccionario inmutable en memoria cargado desde el gestor de secretos del plano de control. Solo las claves cuyo estado es `active` o `previous` son elegibles para verificación, y únicamente `active` puede emitir credenciales nuevas. Además, el servicio debe emitir telemetría estructurada (sin registrar jamás el material secreto ni el token íntegro) cada vez que se verifica una credencial con la clave `previous`, permitiendo a los equipos de operación confirmar objetivamente cuándo ha concluido el drenaje antes de ejecutar la revocación final.

=== Diagnóstico del Defecto

El siguiente antipatrón en FastAPI acopla la emisión y la verificación de tokens de sesión firmados a un único secreto monolítico sin identificador de versión ni soporte de transición. Al actualizar la variable `SIGNING_SECRET` en producción, todas las sesiones válidas en curso fallan simultáneamente con código HTTP `401`.

#code-block(
  lang: "python",
  title: "token_auth_legacy.py — Antipatrón de secreto monolítico único en FastAPI",
  ```python
  import hashlib
  import hmac
  import time
  from fastapi import Depends, FastAPI, Header, HTTPException

  app = FastAPI()

  class LegacyTokenService:
      def __init__(self, single_secret: bytes) -> None:
          # Defecto 1: clave única sin identificador ni ventana de transición
          self._secret = single_secret

      def issue(self, subject: str, ttl_seconds: int = 900) -> str:
          exp = int(time.time()) + ttl_seconds
          body = f"{subject}:{exp}"
          mac = hmac.new(self._secret, body.encode("utf-8"), hashlib.sha256).hexdigest()
          return f"{body}:{mac}"

      def verify(self, token: str) -> str:
          parts = token.split(":")
          if len(parts) != 3:
              raise HTTPException(status_code=401, detail="Formato inválido")
          subject, exp_raw, provided_mac = parts
          if int(exp_raw) < int(time.time()):
              raise HTTPException(status_code=401, detail="Token expirado")
          body = f"{subject}:{exp_raw}"
          expected = hmac.new(self._secret, body.encode("utf-8"), hashlib.sha256).hexdigest()
          if not hmac.compare_digest(expected, provided_mac):
              raise HTTPException(status_code=401, detail="Firma inválida")
          return subject
  ```,
)

Además de imposibilitar la rotación sin interrupción, este esquema carece de un encabezado versionado (`key_id`) que permita distinguir qué generación criptográfica produjo cada token y tampoco protege al punto de entrada frente a tokens malformados que puedan lanzar excepciones no controladas al convertir `exp_raw` a entero.

=== Verificación de Invariantes

La suite defensiva en `pytest` valida el ciclo de vida completo de una rotación en vivo sobre el servicio FastAPI: tokens emitidos antes de la promoción continúan siendo válidos durante la ventana de drenaje a través de `previous`, tokens emitidos tras la promoción llevan el nuevo `key_id` correspondiente a `active`, la verificación rechaza cualquier `key_id` desconocido o retirado tras el drenaje, y los tokens expirados fallan independientemente de la vigencia de la clave.

#code-block(
  lang: "python",
  title: "test_key_rotation.py — Pruebas defensivas de rotación continua sin corte",
  ```python
  import time
  import pytest
  from fastapi import HTTPException
  from app.security.token_auth import KeyRing, RotatingTokenService

  def test_zero_downtime_rotation_accepts_active_and_previous() -> None:
      ring_v1 = KeyRing(active_id="k1", keys={"k1": b"a" * 32})
      svc_v1 = RotatingTokenService(ring_v1)
      legacy_token = svc_v1.issue("usuario-42", ttl_seconds=600)
      assert legacy_token.startswith("k1:")

      # Promoción: k2 pasa a active y k1 permanece como previous durante el drenaje
      ring_v2 = KeyRing(active_id="k2", previous_id="k1", keys={"k1": b"a" * 32, "k2": b"b" * 32})
      svc_v2 = RotatingTokenService(ring_v2)
      fresh_token = svc_v2.issue("usuario-42", ttl_seconds=600)
      assert fresh_token.startswith("k2:")
      assert svc_v2.verify(legacy_token) == "usuario-42"
      assert svc_v2.verify(fresh_token) == "usuario-42"

  def test_retired_or_unknown_key_id_and_expired_tokens_are_rejected() -> None:
      ring_v2 = KeyRing(active_id="k2", previous_id="k1", keys={"k1": b"a" * 32, "k2": b"b" * 32})
      svc_v2 = RotatingTokenService(ring_v2)
      old_token = RotatingTokenService(KeyRing(active_id="k1", keys={"k1": b"a" * 32})).issue("u1", 600)
      expired_token = svc_v2.issue("u1", ttl_seconds=-10)

      # Revocación: k1 se retira definitivamente tras drenar el tráfico
      ring_v3 = KeyRing(active_id="k2", previous_id=None, keys={"k2": b"b" * 32})
      svc_v3 = RotatingTokenService(ring_v3)
      with pytest.raises(HTTPException) as exc_retired:
          svc_v3.verify(old_token)
      assert exc_retired.value.status_code == 401
      with pytest.raises(HTTPException) as exc_expired:
          svc_v3.verify(expired_token)
      assert exc_expired.value.status_code == 401
  ```,
)

=== Remediación

El parche introduce una estructura inmutable `KeyRing` que restringe explícitamente los identificadores aceptados al conjunto `{active_id, previous_id}`, incluye el `key_id` dentro de la carga firmada por `HMAC-SHA256` (evitando ataques de reasignación de identificador) y añade validación defensiva de formato y expiración compatible con inyección de dependencias en FastAPI.

#code-block(
  lang: "diff",
  title: "token_auth_legacy.py — Anillo de claves versionado por key_id en FastAPI",
  ```diff
  --- a/app/security/token_auth.py
  +++ b/app/security/token_auth.py
  @@ -1,30 +1,65 @@
   import hashlib
   import hmac
   import time
  -from fastapi import Depends, FastAPI, Header, HTTPException
  +from dataclasses import dataclass
  +from fastapi import FastAPI, HTTPException
   
   app = FastAPI()
   
  -class LegacyTokenService:
  -    def __init__(self, single_secret: bytes) -> None:
  -        self._secret = single_secret
  +@dataclass(frozen=True)
  +class KeyRing:
  +    active_id: str
  +    keys: dict[str, bytes]
  +    previous_id: str | None = None
  +
  +    def __post_init__(self) -> None:
  +        if self.active_id not in self.keys:
  +            raise ValueError("active_id debe existir en keys")
  +        if self.previous_id is not None and self.previous_id not in self.keys:
  +            raise ValueError("previous_id debe existir en keys")
  +        for kid, secret in self.keys.items():
  +            if len(secret) < 32:
  +                raise ValueError(f"Clave insuficiente para {kid}: mínimo 32 bytes")
  +
  +    def resolve_verification_key(self, key_id: str) -> bytes | None:
  +        allowed = {self.active_id}
  +        if self.previous_id is not None:
  +            allowed.add(self.previous_id)
  +        return self.keys.get(key_id) if key_id in allowed else None
  +
  +class RotatingTokenService:
  +    def __init__(self, keyring: KeyRing) -> None:
  +        self._ring = keyring
   
       def issue(self, subject: str, ttl_seconds: int = 900) -> str:
  +        kid = self._ring.active_id
  +        secret = self._ring.keys[kid]
           exp = int(time.time()) + ttl_seconds
  -        body = f"{subject}:{exp}"
  -        mac = hmac.new(self._secret, body.encode("utf-8"), hashlib.sha256).hexdigest()
  +        body = f"{kid}:{subject}:{exp}"
  +        mac = hmac.new(secret, body.encode("utf-8"), hashlib.sha256).hexdigest()
           return f"{body}:{mac}"
   
       def verify(self, token: str) -> str:
           parts = token.split(":")
  -        if len(parts) != 3:
  +        if len(parts) != 4:
               raise HTTPException(status_code=401, detail="Formato inválido")
  -        subject, exp_raw, provided_mac = parts
  -        if int(exp_raw) < int(time.time()):
  +        kid, subject, exp_raw, provided_mac = parts
  +        secret = self._ring.resolve_verification_key(kid)
  +        if secret is None:
  +            raise HTTPException(status_code=401, detail="Clave desconocida o retirada")
  +        try:
  +            exp_ts = int(exp_raw)
  +        except ValueError as exc:
  +            raise HTTPException(status_code=401, detail="Expiración inválida") from exc
  +        if exp_ts < int(time.time()):
               raise HTTPException(status_code=401, detail="Token expirado")
  -        body = f"{subject}:{exp_raw}"
  -        expected = hmac.new(self._secret, body.encode("utf-8"), hashlib.sha256).hexdigest()
  +        body = f"{kid}:{subject}:{exp_raw}"
  +        expected = hmac.new(secret, body.encode("utf-8"), hashlib.sha256).hexdigest()
           if not hmac.compare_digest(expected, provided_mac):
               raise HTTPException(status_code=401, detail="Firma inválida")
           return subject
  ```,
)

#callout(kind: "naranja", title: "Ventana de Gracia y Drenaje Observable en Producción")[
  Para garantizar una rotación completamente libre de errores en despliegues distribuidos, el intervalo entre la fase de promoción y la fase de revocación debe satisfacer $T_"grace" > T_"ttl" + Delta_"reloj"$, incorporando tanto el tiempo máximo de vida de los tokens como la deriva de reloj tolerada entre nodos. Integrar el identificador `key_id` dentro de la entrada autenticada del `MAC` impide además que un adversario sustituya la cabecera de versión para forzar verificaciones contra una clave distinta.
]

En conjunto, los cuatro mecanismos estudiados en este capítulo conforman una defensa en profundidad coherente sobre la custodia criptográfica: `HMAC-SHA256` cierra la exposición estructural de los hashes iterativos, la disciplina de nonces y las firmas deterministas `Ed25519` preservan los supuestos algebraicos de `AES-GCM` y curvas elípticas, el cifrado por sobres con `KMS` y `AAD` acota el radio de impacto ante compromisos de almacenamiento, y la rotación dual versionada por `key_id` convierte el recambio periódico de secretos en una operación rutinaria, verificable y sin interrupciones.
