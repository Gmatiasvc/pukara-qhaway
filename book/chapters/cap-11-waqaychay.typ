#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "XI",
  quechua: "Waqaychay",
  quechua-meaning: "Preservación y resguardo de datos sensibles",
  title: "Ingeniería de Privacidad",
  summary: "Cifrado selectivo a nivel de campo con índices ciegos HMAC, garantías formales de k-anonimato y privacidad diferencial con mecanismo de Laplace, saneamiento automatizado de identificadores en tuberías analíticas e integridad verificable de conjuntos de entrenamiento.",
  accent: rgb("#9a3412"),
)

== Fundamentos de Protección de Datos

En los sistemas modernos de información, la protección perimetral y el control de acceso por roles resultan insuficientes para garantizar la confidencialidad y la integridad de los datos a lo largo de todo su ciclo de vida. Una vez que un registro abandona la aplicación transaccional, atraviesa réplicas de lectura, respaldos en frío, tuberías de extracción y transformación (ETL), lagos de datos analíticos y flujos de entrenamiento de modelos estadísticos. Bajo el principio quechua de _Waqaychay_ —resguardar con cuidado aquello que tiene valor duradero—, la *ingeniería de privacidad* traslada las defensas desde el perímetro hacia la propia representación matemática y criptográfica del dato.

Desde una perspectiva formal, el primer paso antes de aplicar controles criptográficos o estadísticos consiste en clasificar cada atributo del esquema según su capacidad para singularizar a un individuo o revelar información restringida. Un error frecuente en arquitectura de software es asumir que eliminar el nombre o el documento nacional basta para anonimizar una tabla; en la práctica, la combinación de atributos aparentemente inocuos permite reconstruir la identidad mediante enlaces con fuentes auxiliares públicas.

- *Identificadores directos*: atributos que señalan de forma unívoca a una persona física dentro de una población o jurisdicción, como `documento_nacional`, `correo_electronico`, `numero_telefono` o `id_historia_clinica`. Deben cifrarse por campo en almacenamiento operativo y nunca propagarse en claro hacia entornos analíticos.
- *Cuasi-identificadores*: atributos que por sí solos no identifican a un individuo, pero cuya tupla conjunta reduce drásticamente el conjunto candidato, como `codigo_postal`, `fecha_nacimiento`, `sexo_registral` u `ocupacion`. Requieren generalización, supresión o mecanismos de perturbación formal antes de cualquier publicación.
- *Atributos sensibles*: variables cuyo conocimiento asociado a una persona concreta genera daño reputacional, económico o discriminatorio, como `diagnostico_cie10`, `salario_bruto` o `puntaje_riesgo`. Exigen separación de dominio, diversidad estadística dentro de cada grupo y trazabilidad estricta.
- *Metadatos operativos no personales*: magnitudes agregadas o técnicas sin vínculo directo ni indirecto con individuos, como `version_esquema`, `region_procesamiento` o `latencia_ms`. Aun así, deben auditarse para evitar filtraciones por canales laterales o identificadores embebidos en texto libre.

#figure(
  table(
    columns: (1.2fr, 1.4fr, 1.3fr, 1.4fr),
    inset: 7pt,
    stroke: 0.5pt + rgb("#cbd5e1"),
    fill: (_, row) => if row == 0 { rgb("#f3f6fb") } else if calc.odd(row) { white } else { rgb("#f8fafc") },
    table.header(
      [*Categoría de atributo*],
      [*Ejemplos de campos*],
      [*Riesgo principal*],
      [*Control arquitectónico*],
    ),
    [Identificador directo],
    [`dni`, `email`, `telefono`],
    [Identificación inmediata y exposición en volcados],
    [Cifrado `AES-256-GCM` por campo e índice ciego `HMAC`],
    [Cuasi-identificador],
    [`codigo_postal`, `anio_nac`, `cargo`],
    [Reidentificación por enlace con registros externos],
    [$k$-anonimato, generalización jerárquica y privacidad diferencial],
    [Atributo sensible],
    [`diagnostico`, `salario`, `deuda`],
    [Inferencia de homogeneidad y perfilamiento ilícito],
    [$l$-diversidad, agregación ruidosa y separación de claves],
    [Metadato operativo],
    [`lote_id`, `esquema_ver`, `origen`],
    [Inyección de datos anómalos o fuga en campos libres],
    [Esquema estricto de lista blanca y manifiesto `SHA-256`],
  ),
  caption: [Taxonomía operativa de atributos y controles defensivos en tuberías de datos.],
)

#callout(
  kind: "naranja",
  title: "Principio de Minimización y Defensa en Profundidad",
)[
  Ningún control aislado cubre todos los escenarios de amenaza. El cifrado a nivel de campo protege contra la exfiltración de tablas o respaldos, pero pierde eficacia si un servicio analítico descifra masivamente los registros para entrenar un modelo. Por ello, una arquitectura de privacidad sólida combina *resguardo criptográfico* en la capa transaccional, *garantías estadísticas* en la capa de consulta, *saneamiento por esquema* en el tránsito ETL y *verificación de integridad* en los conjuntos de entrenamiento.
]

== Cifrado Selectivo a Nivel de Campo

=== Fundamento Teórico

El cifrado transparente de discos (TDE) y el transporte mediante TLS protegen los datos en reposo físico y en tránsito por red, pero resultan transparentes para cualquier actor que disponga de una sesión de lectura en la base de datos, un volcado lógico mediante `pg_dump` o un acceso inadvertido a réplicas analíticas. El *cifrado selectivo a nivel de campo* traslada la operación criptográfica a la capa de aplicación, de modo que el motor relacional almacena únicamente criptogramas autenticados en las columnas sensibles.

Para preservar la confidencialidad semántica (`IND-CPA`) y la integridad de cada celda, se emplea cifrado autenticado con datos asociados (`AEAD`), específicamente `AES-256-GCM` con un vector de inicialización (`nonce`) aleatorio de 96 bits generado por un generador criptográficamente seguro (`CSPRNG`) en cada escritura. Vincular los *datos asociados autenticados* (`AAD`) a la tupla canónica `(tabla, columna, id_registro)` impide ataques de sustitución de celdas: si un manipulador copia el criptograma de la columna `dni` de un registro en otro registro de la misma tabla, la verificación de la etiqueta de autenticación GCM falla de inmediato.

Sin embargo, el cifrado probabilístico rompe la capacidad de ejecutar consultas de igualdad (`WHERE dni = ...`), pues dos cifrados del mismo texto plano producen salidas completamente distintas. Para resolver esta tensión sin degradar el cifrado hacia modos deterministas inseguros, se separa la *columna cifrada* de una *columna de índice ciego* (*blind index*). El índice ciego se calcula mediante una función seudoaleatoria con clave independiente (`HMAC-SHA256`) aplicada al valor normalizado y canónico del atributo. La aplicación busca por el índice ciego en PostgreSQL —aprovechando un índice B-Tree estándar— y luego descifra los candidatos recuperados para verificar la coincidencia exacta en memoria.

=== Fronteras de Confianza

La arquitectura de cifrado por campo establece una frontera estricta entre el dominio de aplicación (que gestiona claves efímeras derivadas de un HSM o KMS mediante `HKDF`) y el motor de almacenamiento PostgreSQL (tratado como un almacén no confiable para el texto plano). Las claves de cifrado de contenido (`DEK`) y las claves de índice ciego (`BIK`) deben derivarse de contextos distintos y rotarse por versión.

#diagram-frame(
  caption: [Fronteras de confianza entre la aplicación con KMS, el índice ciego HMAC y el almacenamiento PostgreSQL.],
  diagram(
    spacing: (22mm, 12mm),
    node-stroke: 0.8pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.8pt + rgb("#475569"),
    node((0, 0), [*KMS / HSM* \ Clave Maestra `KEK` \ Derivación `HKDF`], fill: rgb("#f3f6fb"), stroke: 0.9pt + rgb("#1e3a8a"), inset: 6pt),
    node((1, 0), [*Servicio de Aplicación* \ `AES-256-GCM` (`DEK`) \ `HMAC-SHA256` (`BIK`)], fill: rgb("#fcf6f3"), stroke: 0.9pt + rgb("#9a3412"), inset: 6pt),
    node((2, 0), [*PostgreSQL* \ `dni_ct` (`BYTEA`) \ `dni_bidx` (B-Tree)], fill: rgb("#f3f9f5"), stroke: 0.9pt + rgb("#14532d"), inset: 6pt),
    node((1, 1), [*Verificación en Memoria* \ Valida `AAD` y texto plano \ Descarta colisiones], fill: rgb("#f6f4fb"), stroke: 0.9pt + rgb("#4c1d95"), inset: 6pt),
    node((2, 1), [*Réplica y Respaldos* \ Solo criptogramas \ Sin claves en disco], fill: rgb("#f8fafc"), stroke: 0.9pt + rgb("#475569"), inset: 6pt),
    edge((0, 0), (1, 0), "->", label: [`DEK`, `BIK`], label-side: left, label-sep: 3pt),
    edge((1, 0), (2, 0), "->", label: [`ct` + `bidx`], label-side: left, label-sep: 3pt),
    edge((2, 0), (1, 1), "->", label: [Candidatos], label-side: left, label-sep: 3pt),
    edge((1, 1), (1, 0), "->", label: [Coincidencia], label-side: left, label-sep: 3pt),
    edge((2, 0), (2, 1), "->", label: [WAL], label-side: left, label-sep: 3pt),
  ),
)

=== Diagnóstico del Defecto

El antipatrón más común al introducir cifrado por campo consiste en reutilizar un `nonce` estático para hacer determinista el cifrado —o usar `AES-ECB`— y emplear un hash `SHA-256` sin clave como índice de búsqueda. En `AES-GCM`, la reutilización de un mismo `nonce` con la misma clave permite recuperar el flujo de claves mediante `XOR` entre dos criptogramas y falsificar la etiqueta polinómica GHASH. Por su parte, un hash sin clave sobre identificadores de baja entropía (como un documento numérico de 8 dígitos, con solo $10^8$ valores posibles) resulta trivialmente reversible mediante tablas precomputadas si se filtra la base de datos.

#code-block(
  lang: "python",
  title: "antipattern_field_crypto.py — Nonce fijo y hash sin clave",
  ```python
  import hashlib
  from cryptography.hazmat.primitives.ciphers.aead import AESGCM

  STATIC_NONCE = b"\x00" * 12  # Defecto critico: destruye confidencialidad e integridad

  def store_patient_vulnerable(conn, patient_id: str, dni: str, dek: bytes) -> None:
      aes = AESGCM(dek)
      # Defecto 1: nonce reutilizado y sin AAD vinculado al registro
      ciphertext = aes.encrypt(STATIC_NONCE, dni.encode("utf-8"), None)
      # Defecto 2: SHA-256 sin clave sobre dominio numerico de baja entropia
      dni_index = hashlib.sha256(dni.strip().encode("utf-8")).hexdigest()
      conn.execute(
          "INSERT INTO patients (id, dni_ct, dni_idx) VALUES (%s, %s, %s)",
          (patient_id, ciphertext, dni_index),
      )
  ```,
)

=== Verificación de Invariantes

Antes de desplegar el parche en producción, la suite de pruebas debe verificar cuatro invariantes criptográficas: aleatoriedad de los criptogramas (`IND-CPA`), rechazo ante alteración o intercambio de contexto `AAD`, determinismo restringido del índice ciego bajo clave dedicada y separación estricta de dominio entre `DEK` y `BIK`.

#code-block(
  lang: "python",
  title: "test_field_crypto.py — Invariantes AEAD e índice ciego HMAC",
  ```python
  import os
  import pytest
  from cryptography.exceptions import InvalidTag
  from field_crypto import FieldCipher, derive_subkeys

  def test_probabilistic_ciphertext_and_aad_binding():
      master = os.urandom(32)
      dek, bik = derive_subkeys(master, key_version="v1")
      cipher = FieldCipher(dek=dek, bik=bik)

      ct1 = cipher.encrypt("patients", "dni", "row-1", "41234567")
      ct2 = cipher.encrypt("patients", "dni", "row-1", "41234567")
      assert ct1 != ct2  # Nonces distintos garantizan IND-CPA
      assert cipher.decrypt("patients", "dni", "row-1", ct1) == "41234567"

      # Trasplantar el criptograma a otra fila invalida la etiqueta GCM
      with pytest.raises(InvalidTag):
          cipher.decrypt("patients", "dni", "row-2", ct1)

  def test_blind_index_determinism_and_key_separation():
      master = os.urandom(32)
      dek, bik = derive_subkeys(master, key_version="v1")
      assert dek != bik
      cipher = FieldCipher(dek=dek, bik=bik)

      idx_a = cipher.blind_index("patients", "dni", " 41234567 ")
      idx_b = cipher.blind_index("patients", "dni", "41234567")
      idx_other_col = cipher.blind_index("patients", "ruc", "41234567")
      assert idx_a == idx_b
      assert idx_a != idx_other_col  # Separacion de dominio por columna
  ```,
)

=== Remediación

El parche sustituye el `nonce` estático y el `SHA-256` sin clave por un módulo de cifrado por campo que deriva subclaves independientes mediante `HKDF-SHA256`, vincula el contexto estructural en el `AAD` de `AES-256-GCM`, almacena `nonce || ciphertext || tag` en la columna `dni_ct` y construye un índice ciego truncado con `HMAC-SHA256` para consultas exactas en PostgreSQL.

#code-block(
  lang: "diff",
  title: "field_crypto.patch — Cifrado AEAD con AAD e índice ciego HMAC",
  ```diff
  --- a/storage/patient_repo.py
  +++ b/storage/patient_repo.py
  @@ -1,15 +1,41 @@
  -import hashlib
  +import hmac
  +import hashlib
  +import os
   from cryptography.hazmat.primitives.ciphers.aead import AESGCM
  +from cryptography.hazmat.primitives.kdf.hkdf import HKDF
  +from cryptography.hazmat.primitives import hashes
  -
  -STATIC_NONCE = b"\x00" * 12
  -
  -def store_patient_vulnerable(conn, patient_id: str, dni: str, dek: bytes) -> None:
  -    aes = AESGCM(dek)
  -    ciphertext = aes.encrypt(STATIC_NONCE, dni.encode("utf-8"), None)
  -    dni_index = hashlib.sha256(dni.strip().encode("utf-8")).hexdigest()
  -    conn.execute(
  -        "INSERT INTO patients (id, dni_ct, dni_idx) VALUES (%s, %s, %s)",
  -        (patient_id, ciphertext, dni_index),
  -    )
  +
  +def derive_subkeys(master_key: bytes, key_version: str) -> tuple[bytes, bytes]:
  +    def _expand(purpose: bytes) -> bytes:
  +        return HKDF(
  +            algorithm=hashes.SHA256(), length=32,
  +            salt=key_version.encode("utf-8"), info=purpose,
  +        ).derive(master_key)
  +    return _expand(b"waqaychay:dek"), _expand(b"waqaychay:bik")
  +
  +def build_blind_index(bik: bytes, table: str, column: str, value: str) -> bytes:
  +    canonical = f"{table}:{column}:{value.strip().lower()}".encode("utf-8")
  +    # Truncado a 16 bytes (128 bits) o menos segun presupuesto de colision
  +    return hmac.new(bik, canonical, hashlib.sha256).digest()[:16]
  +
  +def store_patient_secure(
  +    conn, patient_id: str, dni: str, dek: bytes, bik: bytes, key_ver: str
  +) -> None:
  +    nonce = os.urandom(12)
  +    aad = f"patients:dni:{patient_id}:{key_ver}".encode("utf-8")
  +    ct = nonce + AESGCM(dek).encrypt(nonce, dni.strip().encode("utf-8"), aad)
  +    bidx = build_blind_index(bik, "patients", "dni", dni)
  +    conn.execute(
  +        "INSERT INTO patients (id, key_ver, dni_ct, dni_bidx) "
  +        "VALUES (%s, %s, %s, %s)",
  +        (patient_id, key_ver, ct, bidx),
  +    )
  ```,
)

#callout(
  kind: "verde",
  title: "Colisiones Controladas en Índices Ciegos",
)[
  Un índice ciego de longitud completa (256 bits) evita colisiones, pero preserva exactamente el patrón de frecuencias de la columna original: si un mismo atributo aparece repetido en diez filas, su índice ciego se repetirá diez veces. Truncar el resultado de `HMAC-SHA256` a entre 16 y 32 bits —ajustado al tamaño esperado de la tabla— introduce *colisiones deliberadas* que agrupan múltiples valores distintos en una misma cubeta. La base de datos devuelve unos pocos candidatos y la aplicación descifra y compara en memoria en tiempo constante con `hmac.compare_digest`.
]

== Anonimización Formal

=== Fundamento Teórico

La desidentificación ingenua —suprimir columnas como `nombre` o `dni` y publicar el resto de la tabla— fracasa sistemáticamente ante ataques de enlace (*linkage attacks*). Estudios clásicos demostraron que la combinación de tres cuasi-identificadores (`codigo_postal`, `fecha_nacimiento` y `sexo`) basta para singularizar a una fracción mayoritaria de la población cuando se cruza con padrones electorales o directorios públicos. Para elevar la anonimización desde una heurística informal hacia una garantía auditable, la ingeniería de privacidad distingue dos familias complementarias: los *modelos sintácticos* ($k$-anonimato y $l$-diversidad) para liberación de microdatos, y la *privacidad diferencial* ($epsilon$-DP) para consultas y agregados estadísticos.

El *$k$-anonimato* transforma los cuasi-identificadores mediante jerarquías de generalización (por ejemplo, reemplazar una fecha exacta por un quinquenio y un código postal de cinco dígitos por sus tres primeros dígitos) o supresión de registros atípicos, de modo que toda combinación observable aparezca en al menos $k$ filas. No obstante, el $k$-anonimato por sí solo adolece del *ataque de homogeneidad*: si los $k$ registros de una misma clase de equivalencia comparten idéntico valor en el atributo sensible (por ejemplo, todos presentan el mismo diagnóstico), basta conocer a qué clase pertenece un individuo para inferir su atributo sensible con certeza absoluta. La *$l$-diversidad* exige además que cada clase contenga al menos $l$ valores bien representados del atributo sensible.

Aun así, los modelos sintácticos dependen de supuestos sobre el conocimiento auxiliar del observador. La *privacidad diferencial* supera esta limitación mediante una propiedad probabilística independiente de toda información externa: la distribución de salida de un mecanismo aleatorio apenas varía si cualquier individuo es añadido o retirado del conjunto de datos.

=== Modelo Matemático

Sea una tabla relacional $T$ sobre un conjunto de atributos particionado en cuasi-identificadores $Q$ y un atributo sensible $S$. Dos tuplas $t_1, t_2 in T$ pertenecen a la misma *clase de equivalencia* $E_i$ cuando coinciden en su proyección sobre $Q$, es decir, $pi_"QI"(t_1) = pi_"QI"(t_2)$. La partición inducida $T = union.big_(i = 1)^m E_i$ satisface *$k$-anonimato* si y solo si:

$ |E_i| >= k, quad forall i in {1, dots, m} $

Para mitigar la inferencia de homogeneidad, sea $p(E_i, s) = abs({t in E_i : t[S] = s}) / abs(E_i)$ la proporción empírica del valor sensible $s in S$ dentro de la clase $E_i$. La tabla satisface *$l$-diversidad de entropía* cuando cada clase cumple:

$ - sum_(s in S) p(E_i, s) log_2 p(E_i, s) >= log_2(l), quad forall i in {1, dots, m} $

Para consultas agregadas, considérense dos conjuntos de datos vecinos $D, D' in cal(D)$ cuya diferencia simétrica contiene exactamente un registro individual, expresada como $|D plus.o D'| = 1$. Un mecanismo aleatorio $cal(M) : cal(D) -> cal(R)$ satisface *$epsilon$-privacidad diferencial* (con parámetro de pérdida de privacidad $epsilon > 0$) si para todo par de conjuntos vecinos $D, D'$ y todo subconjunto medible de salidas $O subset.eq cal(R)$ se verifica:

$ "Pr"[cal(M)(D) in O] <= exp(epsilon) dot "Pr"[cal(M)(D') in O] $

Para calibrar el ruido necesario sobre una función de consulta numérica $f : cal(D) -> RR^d$, se define su *sensibilidad global $L_1$* como la máxima variación inducida por un solo individuo sobre todo el universo de bases vecinas:

$ Delta f = max_(|D plus.o D'| = 1) norm(f(D) - f(D'))_1 $

Por ejemplo, una consulta de conteo tiene $Delta f = 1$, mientras que una suma de montos acotados al intervalo $[0, U]$ tiene $Delta f = U$ (razón por la cual el recorte o *clamping* previo es obligatorio). El *mecanismo de Laplace* añade ruido independiente muestreado de la distribución de Laplace centrada en cero con parámetro de escala $b = (Delta f) / epsilon$:

$ cal(M)_"lap"(D) = f(D) + "Lap"(0, b), quad b = (Delta f) / epsilon, quad p_"lap"(x; b) = 1 / (2 b) exp(- |x| / b) $

Mediante la desigualdad triangular sobre el cociente de densidades se demuestra directamente que $p_"lap"(y - f(D); b) / p_"lap"(y - f(D'); b) <= exp(abs(f(D) - f(D')) / b) <= exp((Delta f) / b) = exp(epsilon)$. Finalmente, por el teorema de *composición secuencial*, si una tubería ejecuta $m$ consultas independientes con parámetros $epsilon_1, dots, epsilon_m$ sobre el mismo conjunto de datos, la pérdida acumulada queda acotada por:

$ epsilon_"tot" = sum_(j = 1)^m epsilon_j <= epsilon_"max" $

Cuando $epsilon_"tot"$ alcanza el presupuesto global $epsilon_"max"$, la compuerta de privacidad debe rechazar nuevas consultas para evitar la reconstrucción por promediado repetido.

=== Fronteras de Confianza

El acceso a los registros sin perturbar queda confinado exclusivamente a la compuerta de privacidad (*privacy gate*). Los analistas y paneles de inteligencia de negocio únicamente reciben tablas generalizadas que superan la verificación $k / l$ o respuestas perturbadas con contabilidad atómica de presupuesto $epsilon$.

#diagram-frame(
  caption: [Compuerta de anonimización formal con verificación sintáctica k / l y mecanismo de Laplace con libro de presupuesto.],
  diagram(
    spacing: (22mm, 12mm),
    node-stroke: 0.8pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.8pt + rgb("#475569"),
    node((0, 0), [*Tabla Curada* \ Cuasi-IDs + Sensibles \ Acceso restringido], fill: rgb("#f3f9f5"), stroke: 0.9pt + rgb("#14532d"), inset: 6pt),
    node((1, 0), [*Compuerta de Privacidad* \ Recorte $[0, U]$ y `Lap`($0, b$) \ Validador $k$-anon / $l$-div], fill: rgb("#fcf6f3"), stroke: 0.9pt + rgb("#9a3412"), inset: 6pt),
    node((2, 0), [*Vista Analítica* \ Microdatos $k / l$ \ Agregados $epsilon$-DP], fill: rgb("#f3f6fb"), stroke: 0.9pt + rgb("#1e3a8a"), inset: 6pt),
    node((1, 1), [*Libro de Presupuesto* \ Control atómico $epsilon_"tot" <= epsilon_"max"$ \ Auditoría inmutable], fill: rgb("#fbf4f6"), stroke: 0.9pt + rgb("#881337"), inset: 6pt),
    edge((0, 0), (1, 0), "->", label: [Consulta], label-side: left, label-sep: 3pt),
    edge((1, 0), (1, 1), "<->", label: [Reserva $epsilon_j$], label-side: left, label-sep: 3pt),
    edge((1, 0), (2, 0), "->", label: [Salida], label-side: left, label-sep: 3pt),
  ),
)

=== Diagnóstico del Defecto

En sistemas analíticos reales suelen aparecer tres fallos estructurales que anulan la anonimización: liberar agregados por subgrupo sin umbral mínimo de cardinalidad (permitiendo aislar a un solo individuo mediante filtros consecutivos, conocidos como ataques de diferenciación), sumar atributos numéricos sin acotar previamente su rango (haciendo infinita la sensibilidad global $Delta f = infinity$) y omitir el registro del presupuesto acumulado $epsilon_"tot"$ (permitiendo promediar múltiples ejecuciones de la misma consulta hasta eliminar el ruido).

#code-block(
  lang: "python",
  title: "antipattern_dp_query.py — Consulta sin umbral k, sin recorte y sin presupuesto",
  ```python
  import random

  def salary_by_postal_vulnerable(conn, postal_prefix: str, epsilon: float) -> dict:
      # Defecto 1: sin umbral minimo k ni verificacion de presupuesto epsilon
      rows = conn.execute(
          "SELECT salary FROM employees WHERE postal_code LIKE %s",
          (f"{postal_prefix}%",),
      ).fetchall()
      # Defecto 2: sensibilidad no acotada (un salario extremo domina la suma)
      raw_sum = sum(r[0] for r in rows)
      # Defecto 3: ruido gaussiano ad hoc con PRNG no criptografico y escala fija
      noise = random.gauss(0.0, 1.0 / max(epsilon, 1e-9))
      return {"count": len(rows), "noisy_sum": raw_sum + noise}
  ```,
)

=== Verificación de Invariantes

La batería de pruebas defensivas valida tanto las restricciones sintácticas sobre tablas generalizadas como las propiedades formales del mecanismo de Laplace y del libro contable de presupuesto de privacidad.

#code-block(
  lang: "python",
  title: "test_formal_anonymization.py — Verificación k/l, sensibilidad y presupuesto",
  ```python
  import pytest
  from privacy_gate import (
      BudgetExhaustedError,
      PrivacyBudgetLedger,
      check_k_l_anonymity,
      laplace_clamped_sum,
  )

  def test_k_anonymity_and_l_diversity_enforced():
      # Dos filas en una clase con un unico diagnostico violan k=3 y l=2
      weak_rows = [
          {"cp3": "150", "decada": "1990", "diag": "J45"},
          {"cp3": "150", "decada": "1990", "diag": "J45"},
      ]
      assert check_k_l_anonymity(weak_rows, ["cp3", "decada"], "diag", k=3, l=2) is False

      strong_rows = [
          {"cp3": "150", "decada": "1990", "diag": "J45"},
          {"cp3": "150", "decada": "1990", "diag": "I10"},
          {"cp3": "150", "decada": "1990", "diag": "E11"},
      ]
      assert check_k_l_anonymity(strong_rows, ["cp3", "decada"], "diag", k=3, l=2) is True

  def test_budget_ledger_and_clamped_sensitivity():
      ledger = PrivacyBudgetLedger(max_epsilon=1.0)
      val = laplace_clamped_sum(
          values=[5000.0, 9999999.0, 4200.0, 4800.0, 5100.0],
          upper_bound=10000.0,
          epsilon=0.5,
          min_k=5,
          ledger=ledger,
      )
      assert val is not None
      assert ledger.remaining == pytest.approx(0.5)

      with pytest.raises(BudgetExhaustedError):
          laplace_clamped_sum(
              values=[5000.0] * 5,
              upper_bound=10000.0,
              epsilon=0.6,
              min_k=5,
              ledger=ledger,
          )
  ```,
)

=== Remediación

El parche introduce un verificador de umbral $k$, acota cada contribución al intervalo $[0, U]$ para fijar la sensibilidad global en $Delta f = U$, muestrea ruido de Laplace usando entropía criptográfica (`secrets.SystemRandom`) con escala exacta $b = U / epsilon$ y consume atómicamente el presupuesto de privacidad antes de devolver el resultado.

#code-block(
  lang: "diff",
  title: "privacy_gate.patch — Recorte de sensibilidad, Laplace CSPRNG y presupuesto",
  ```diff
  --- a/analytics/salary_query.py
  +++ b/analytics/salary_query.py
  @@ -1,12 +1,34 @@
  -import random
  +import math
  +import secrets
  +from privacy_gate import BudgetExhaustedError, PrivacyBudgetLedger
  +
  +_CSPRNG = secrets.SystemRandom()
  +
  +def _sample_laplace(scale: float) -> float:
  +    # Transformada inversa de Laplace con fuente criptografica
  +    u = _CSPRNG.uniform(-0.5, 0.5)
  +    if u == 0.0:
  +        return 0.0
  +    return -scale * math.copysign(1.0, u) * math.log(1.0 - 2.0 * abs(u))
   
  -def salary_by_postal_vulnerable(conn, postal_prefix: str, epsilon: float) -> dict:
  +def salary_by_postal_dp(
  +    conn,
  +    postal_prefix: str,
  +    epsilon: float,
  +    ledger: PrivacyBudgetLedger,
  +    upper_bound: float = 20000.0,
  +    min_k: int = 10,
  +) -> dict | None:
  +    if epsilon <= 0.0 or upper_bound <= 0.0:
  +        raise ValueError("Parametros de privacidad invalidos")
  +    ledger.consume(epsilon)
       rows = conn.execute(
           "SELECT salary FROM employees WHERE postal_code LIKE %s",
           (f"{postal_prefix}%",),
       ).fetchall()
  -    raw_sum = sum(r[0] for r in rows)
  -    noise = random.gauss(0.0, 1.0 / max(epsilon, 1e-9))
  -    return {"count": len(rows), "noisy_sum": raw_sum + noise}
  +    if len(rows) < min_k:
  +        return None  # Supresion de celdas pequeñas
  +    clamped_sum = sum(min(max(float(r[0]), 0.0), upper_bound) for r in rows)
  +    scale = upper_bound / epsilon  # b = Delta f / epsilon
  +    return {"noisy_sum": clamped_sum + _sample_laplace(scale)}
  ```,
)

#callout(
  kind: "azul",
  title: "Agotamiento de Presupuesto y Errores de Punto Flotante",
)[
  La aritmética IEEE 754 de coma flotante introduce un matiz sutil en implementaciones de privacidad diferencial: el muestreo continuo ingenuo produce saltos discretos en la mantisa que pueden violar teóricamente el cociente $exp(epsilon)$ cuando $epsilon$ es muy pequeño o $b$ es extremo. En sistemas de producción de alta criticidad conviene emplear mecanismos de *Laplace discreto* sobre enteros escalados y registrar cada consumo del libro de presupuesto en una transacción serializable para impedir condiciones de carrera entre consultas concurrentes.
]

== Saneamiento de Identificadores en Tuberías Analíticas

=== Fundamento Teórico

En arquitecturas orientadas a datos, el principal vector de fuga de información personal no suele ser una brecha en la base transaccional, sino la propagación silenciosa de columnas sin clasificar desde el origen operativo hacia el lago de datos analítico (capas *Bronze*, *Silver* y *Gold*). Cuando una tubería ETL serializa eventos JSON completos o ejecuta extracciones dinámicas tipo `SELECT *`, cualquier nuevo campo añadido por un equipo de producto —como `numero_pasaporte` o `observacion_medica`— aterriza de forma inmutable en particiones históricas Parquet accesibles a decenas de analistas.

La ingeniería de privacidad defensiva resuelve este problema mediante tres pilares coordinados:

- *Clasificación obligatoria por esquema*: cada campo del contrato de datos lleva una etiqueta explícita (`pii_direct`, `quasi_id`, `sensitive`, `operational`). La tubería adopta una política de cierre seguro (*fail-closed*): todo atributo no declarado en la lista blanca del esquema detiene la ingestión o se desvía a cuarentena en lugar de propagarse en claro.
- *Enmascaramiento irreversible y seudonimización con clave*: los identificadores directos que no son necesarios para cruces analíticos se eliminan o sustituyen por máscaras irreversibles (`***-4567`). Cuando la analítica longitudinal exige vincular eventos del mismo usuario sin revelar su identidad, se aplica una función `HMAC` rotativa con clave restringida al dominio analítico.
- *Borrado criptográfico* (*crypto-shredding*): los almacenes analíticos inmutables (archivos Parquet en almacenamiento de objetos y copias de seguridad históricas) hacen costoso o inviable reescribir millones de registros para atender una solicitud regulatoria de supresión. En su lugar, los campos residuales vinculados a un titular se cifran con una clave de datos individual por sujeto (`DEK_sujeto`) custodiada en una bóveda de claves. Para ejercer el derecho de supresión, basta destruir de forma verificable `DEK_sujeto` en la bóveda: todos los fragmentos cifrados en particiones históricas y respaldos pasan a ser computacionalmente indistinguibles de ruido aleatorio.

=== Fronteras de Confianza

El saneamiento ocurre en la frontera de ingestión antes de persistir datos en el lago analítico. La bóveda de claves por sujeto permanece aislada de los motores de consulta SQL y de los cuadernos de ciencia de datos.

#diagram-frame(
  caption: [Tubería ETL con registro de esquemas fail-closed, saneamiento determinista y bóveda para borrado criptográfico.],
  diagram(
    spacing: (22mm, 12mm),
    node-stroke: 0.8pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.8pt + rgb("#475569"),
    node((0, 0), [*Fuente Operativa* \ Eventos JSON \ Registro de Esquemas], fill: rgb("#f3f6fb"), stroke: 0.9pt + rgb("#1e3a8a"), inset: 6pt),
    node((1, 0), [*Motor de Saneamiento* \ Lista blanca estricta \ Máscara / `AES-GCM`], fill: rgb("#fcf6f3"), stroke: 0.9pt + rgb("#9a3412"), inset: 6pt),
    node((2, 0), [*Lago Analítico* \ Capas Silver / Gold \ Parquet inmutable], fill: rgb("#f3f9f5"), stroke: 0.9pt + rgb("#14532d"), inset: 6pt),
    node((1, 1), [*Bóveda `DEK_sujeto`* \ Clave por titular \ Borrado criptográfico], fill: rgb("#f2f8fa"), stroke: 0.9pt + rgb("#155e75"), inset: 6pt),
    edge((0, 0), (1, 0), "->", label: [Crudo], label-side: left, label-sep: 3pt),
    edge((1, 0), (1, 1), "<->", label: [Envoltorio], label-side: left, label-sep: 3pt),
    edge((1, 0), (2, 0), "->", label: [Saneado], label-side: left, label-sep: 3pt),
  ),
)

=== Diagnóstico del Defecto

El defecto arquetípico en scripts ETL consiste en copiar el diccionario de entrada y eliminar únicamente una lista negra estática de campos conocidos (`blacklist`). Cualquier campo recién incorporado al esquema o con un nombre alternativo (`email_alternativo`, `telefono_movil`) atraviesa el filtro intacto y contamina los archivos analíticos de larga retención.

#code-block(
  lang: "python",
  title: "antipattern_etl_sanitizer.py — Lista negra permisiva sin borrado criptográfico",
  ```python
  BLACKLIST_FIELDS = {"dni", "password"}

  def sanitize_event_vulnerable(event: dict) -> dict:
      # Defecto 1: politica fail-open basada en lista negra incompleta
      cleaned = {k: v for k, v in event.items() if k not in BLACKLIST_FIELDS}
      # Defecto 2: campos como 'email_alt' o 'direccion' pasan en claro al lago
      # Defecto 3: no existe cifrado por titular para atender borrado posterior
      return cleaned
  ```,
)

=== Verificación de Invariantes

Las pruebas de saneamiento garantizan que el comportamiento sea *fail-closed* frente a campos no declarados en el contrato de datos, que los identificadores directos nunca aparezcan en claro y que la destrucción de la clave del titular impida la recuperación posterior de los atributos protegidos.

#code-block(
  lang: "python",
  title: "test_etl_sanitizer.py — Política fail-closed y borrado criptográfico",
  ```python
  import pytest
  from etl_sanitizer import (
      SchemaClassificationError,
      SubjectKeyVault,
      sanitize_event_strict,
  )

  SCHEMA = {
      "subject_id": "subject_key",
      "dni": "pii_direct",
      "email": "pii_subject_enc",
      "codigo_postal": "quasi_id",
      "monto_bucket": "operational",
  }

  def test_unknown_field_fails_closed():
      vault = SubjectKeyVault()
      event = {"subject_id": "u-42", "campo_no_registrado": "dato-oculto"}
      with pytest.raises(SchemaClassificationError):
          sanitize_event_strict(event, SCHEMA, vault)

  def test_crypto_shredding_renders_historical_records_irrecoverable():
      vault = SubjectKeyVault()
      event = {
          "subject_id": "u-42",
          "dni": "41234567",
          "email": "ana@ejemplo.org",
          "codigo_postal": "15023",
          "monto_bucket": "100-200",
      }
      row = sanitize_event_strict(event, SCHEMA, vault)
      assert row["dni_mask"] == "****4567"
      assert "ana@ejemplo.org" not in str(row)
      assert row["codigo_postal_gen"] == "150**"

      # Tras el borrado criptografico, el registro historico no puede descifrarse
      vault.shred_subject("u-42")
      with pytest.raises(KeyError):
          vault.decrypt_for_subject("u-42", row["email_ct"])
  ```,
)

=== Remediación

El parche reemplaza la lista negra por un motor basado en lista blanca de esquema que rechaza campos desconocidos, aplica enmascaramiento irreversible y generalización de cuasi-identificadores, y cifra los campos sujetos a retención condicional mediante la clave individual `DEK_sujeto` gestionada en la bóveda.

#code-block(
  lang: "diff",
  title: "etl_sanitizer.patch — Saneamiento por esquema y crypto-shredding",
  ```diff
  --- a/pipelines/etl_sanitizer.py
  +++ b/pipelines/etl_sanitizer.py
  @@ -1,6 +1,33 @@
  -BLACKLIST_FIELDS = {"dni", "password"}
  +class SchemaClassificationError(ValueError):
  +    pass
   
  -def sanitize_event_vulnerable(event: dict) -> dict:
  -    cleaned = {k: v for k, v in event.items() if k not in BLACKLIST_FIELDS}
  -    return cleaned
  +def sanitize_event_strict(
  +    event: dict, schema: dict[str, str], vault
  +) -> dict:
  +    unknown = set(event.keys()) - set(schema.keys())
  +    if unknown:
  +        raise SchemaClassificationError(f"Campos no clasificados: {sorted(unknown)}")
  +    subject_id = str(event["subject_id"])
  +    out: dict = {"subject_ref": vault.pseudonym(subject_id)}
  +    for field, kind in schema.items():
  +        if field not in event or kind == "subject_key":
  +            continue
  +        val = str(event[field])
  +        if kind == "pii_direct":
  +            out[f"{field}_mask"] = "****" + val[-4:]
  +        elif kind == "pii_subject_enc":
  +            out[f"{field}_ct"] = vault.encrypt_for_subject(subject_id, field, val)
  +        elif kind == "quasi_id":
  +            out[f"{field}_gen"] = val[:3] + "**"
  +        elif kind == "operational":
  +            out[field] = event[field]
  +    return out
  ```,
)

#callout(
  kind: "cian",
  title: "Derecho al Olvido en Almacenes Inmutables",
)[
  El borrado criptográfico solo resulta auditable si se garantiza la *no reutilización* de claves y la eliminación efectiva en todos los niveles de caché: las claves `DEK_sujeto` no deben respaldarse junto a los archivos Parquet que protegen y su destrucción debe emitir un evento de auditoría firmado con marca de tiempo, verificando que ninguna copia en memoria ni réplica secundaria conserve la clave revocada.
]

== Integridad en Conjuntos de Entrenamiento

=== Fundamento Teórico

La seguridad de un sistema de aprendizaje automático depende tanto de la confidencialidad de sus datos como de la *integridad* del corpus con el que se ajustan sus parámetros. Cuando una tubería de entrenamiento ingesta fragmentos (*shards*) de fuentes externas, etiquetado distribuido o almacenamiento compartido sin verificación criptográfica ni filtrado robusto, un actor adversario o una falla de ETL puede introducir *envenenamiento de datos* (*data poisoning*): alteración sistemática de etiquetas, inyección de muestras extremas de alto apalancamiento o corrupción silenciosa de distribuciones.

Una defensa rigurosa combina dos capas ortogonales. Primero, la *procedencia criptográfica* verifica cada fragmento mediante un manifiesto canónico que enlaza las rutas relativas, el número de registros y el resumen `SHA-256` de cada archivo bajo una firma `HMAC` o `Ed25519` antes de cargar un solo byte en el cargador de entrenamiento. Segundo, la *higienización estadística robusta* protege el preprocesamiento y la optimización frente a muestras válidamente firmadas pero anómalas o corrompidas en origen, sustituyendo estimadores frágiles (media y desviación estándar muestrales) por estimadores de alto punto de ruptura y acotando explícitamente la influencia de cada observación.

=== Modelo Matemático

Sea un conjunto de observaciones univariadas $X = {x_1, dots, x_n} subset.eq RR$ correspondientes a una característica numérica. La media muestral $bar(x) = (1 / n) sum_(i = 1)^n x_i$ y la desviación estándar clásica $s$ poseen un *punto de ruptura asintótico igual a cero*: basta corromper una única muestra haciendo $x_k -> infinity$ para desplazar arbitrariamente ambos estimadores y enmascarar otros valores atípicos (*efecto de enmascaramiento*).

En contraste, la mediana $tilde(x) = "median"(X)$ y la *desviación absoluta mediana* ($"MAD"$) alcanzan el punto de ruptura óptimo de $0.5$, tolerando hasta casi la mitad de observaciones contaminadas antes de colapsar:

$ "MAD"(X) = "median"_i (|x_i - "median"(X)|), quad hat(sigma)_"mad" = 1.4826 dot "MAD"(X) $

donde la constante $1.4826 approx 1 / Phi^(-1)(0.75)$ garantiza la consistencia asintótica de $hat(sigma)_"mad"$ respecto a la desviación estándar $sigma$ bajo una distribución normal. A partir de estos estimadores robustos se define la *puntuación Z modificada* para cada observación $x_i$:

$ M_i = (x_i - "median"(X)) / hat(sigma)_"mad" $

Toda muestra que verifique $|M_i| > tau$ (con umbral estándar $tau = 3.5$, o detección directa cuando $"MAD"(X) = 0$ y $x_i != tilde(x)$) se desvía a cuarentena o se somete a winsorización al intervalo $[tilde(x) - tau dot hat(sigma)_"mad", tilde(x) + tau dot hat(sigma)_"mad"]$. Adicionalmente, para acotar la influencia de cualquier registro individual $i$ con vector de gradiente o característica $g_i in RR^d$ durante el entrenamiento sobre un lote de tamaño $n$, se aplica *recorte de norma $L_2$* con cota $C > 0$:

$ tilde(g)_i = g_i dot min(1, C / norm(g_i)_2) ==> norm(tilde(g)_i)_2 / n <= C / n $

De este modo, ninguna observación aislada —aunque supere la verificación del manifiesto— puede dominar la dirección de actualización del modelo más allá de la cota determinista $C / n$.

=== Fronteras de Confianza

El proceso de entrenamiento no consume archivos directamente desde un depósito mutable; toda entrada atraviesa la compuerta de verificación de manifiesto `SHA-256` y el filtro robusto `MAD` con registro de cuarentena.

#diagram-frame(
  caption: [Verificación de manifiestos SHA-256 firmados y filtrado estadístico robusto MAD antes del entrenamiento ML.],
  diagram(
    spacing: (22mm, 12mm),
    node-stroke: 0.8pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.8pt + rgb("#475569"),
    node((0, 0), [*Registro de Lotes* \ Shards CSV / Parquet \ Manifiesto `SHA-256`], fill: rgb("#f3f6fb"), stroke: 0.9pt + rgb("#1e3a8a"), inset: 6pt),
    node((1, 0), [*Compuerta de Integridad* \ Firma `HMAC` + Hashes \ Filtro `MAD` y recorte $C$], fill: rgb("#fcf6f3"), stroke: 0.9pt + rgb("#9a3412"), inset: 6pt),
    node((2, 0), [*Entrenamiento ML* \ Lotes verificados \ Influencia acotada], fill: rgb("#f6f4fb"), stroke: 0.9pt + rgb("#4c1d95"), inset: 6pt),
    node((1, 1), [*Cuarentena y Alerta* \ Muestras $|M_i| > tau$ \ Fallos de integridad], fill: rgb("#fbf4f6"), stroke: 0.9pt + rgb("#881337"), inset: 6pt),
    edge((0, 0), (1, 0), "->", label: [Lote], label-side: left, label-sep: 3pt),
    edge((1, 0), (2, 0), "->", label: [Limpio], label-side: left, label-sep: 3pt),
    edge((1, 0), (1, 1), "->", label: [Anómalo], label-side: left, label-sep: 3pt),
  ),
)

=== Diagnóstico del Defecto

El antipatrón clásico en flujos de aprendizaje automático consiste en cargar directamente los archivos de un directorio o cubo compartido sin comprobar resúmenes criptográficos y normalizar cada característica mediante la media y la desviación estándar empíricas. Una sola fila corrompida con magnitud extrema distorsiona la media y la varianza, comprime las observaciones legítimas cerca de cero y escapa a los detectores ingenuos de puntuación Z clásica.

#code-block(
  lang: "python",
  title: "antipattern_ml_loader.py — Carga sin manifiesto y normalización frágil",
  ```python
  import csv
  import statistics

  def load_training_feature_vulnerable(csv_path: str) -> list[float]:
      # Defecto 1: ninguna verificacion de resumen SHA-256 ni firma de manifiesto
      with open(csv_path, newline="", encoding="utf-8") as fh:
          values = [float(row["amount"]) for row in csv.DictReader(fh)]
      # Defecto 2: media y desviacion estandar tienen punto de ruptura 0
      mu = statistics.mean(values)
      sigma = statistics.stdev(values) or 1.0
      return [(v - mu) / sigma for v in values]
  ```,
)

=== Verificación de Invariantes

La suite de pruebas comprueba que cualquier modificación de un solo byte en el lote detenga la carga antes del preprocesamiento, que el filtro basado en mediana y `MAD` aísle observaciones extremas sin distorsionar la escala robusta y que el recorte $L_2$ acote la norma de cada vector.

#code-block(
  lang: "python",
  title: "test_dataset_integrity.py — Manifiesto SHA-256, filtro MAD y recorte L2",
  ```python
  import math
  import pytest
  from dataset_guard import (
      ManifestIntegrityError,
      build_signed_manifest,
      clip_l2_norm,
      filter_mad_outliers,
      verify_manifest,
  )

  def test_manifest_detects_single_byte_tampering(tmp_path):
      shard = tmp_path / "train_001.csv"
      shard.write_text("amount,label\n10.0,0\n12.0,1\n", encoding="utf-8")
      key = b"manifest-signing-key-32-bytes!!!"
      manifest = build_signed_manifest([shard], key)
      verify_manifest(manifest, tmp_path, key)

      # Alterar una sola etiqueta invalida el hash SHA-256 del shard
      shard.write_text("amount,label\n10.0,0\n12.0,0\n", encoding="utf-8")
      with pytest.raises(ManifestIntegrityError):
          verify_manifest(manifest, tmp_path, key)

  def test_mad_filter_and_l2_influence_bound():
      samples = [10.0, 10.5, 9.8, 10.2, 10.1, 9.9, 10.3, 100000.0]
      clean, quarantined = filter_mad_outliers(samples, threshold=3.5)
      assert quarantined == [100000.0]
      assert len(clean) == 7

      clipped = clip_l2_norm([30.0, 40.0], max_norm=5.0)
      assert math.hypot(*clipped) == pytest.approx(5.0)
  ```,
)

=== Remediación

El parche exige la verificación previa de la firma `HMAC-SHA256` del manifiesto y de los resúmenes `SHA-256` de cada archivo, separa en cuarentena las observaciones cuyo $|M_i| > tau$ según el estimador `MAD` y acota la influencia individual mediante recorte de norma $L_2$.

#code-block(
  lang: "diff",
  title: "dataset_guard.patch — Verificación de manifiesto SHA-256 y filtro MAD",
  ```diff
  --- a/ml/loader.py
  +++ b/ml/loader.py
  @@ -1,10 +1,43 @@
   import csv
  +import hashlib
  +import hmac
  +import json
  +import math
   import statistics
  +from pathlib import Path
  +
  +class ManifestIntegrityError(ValueError):
  +    pass
  +
  +def verify_manifest(manifest: dict, base_dir: Path, signing_key: bytes) -> None:
  +    payload = json.dumps(manifest["shards"], sort_keys=True).encode("utf-8")
  +    expected = hmac.new(signing_key, payload, hashlib.sha256).hexdigest()
  +    if not hmac.compare_digest(expected, manifest["signature"]):
  +        raise ManifestIntegrityError("Firma de manifiesto invalida")
  +    for rel_path, expected_sha in manifest["shards"].items():
  +        digest = hashlib.sha256((base_dir / rel_path).read_bytes()).hexdigest()
  +        if not hmac.compare_digest(digest, expected_sha):
  +            raise ManifestIntegrityError(f"Hash alterado en {rel_path}")
  +
  +def filter_mad_outliers(
  +    values: list[float], threshold: float = 3.5
  +) -> tuple[list[float], list[float]]:
  +    med = statistics.median(values)
  +    mad = statistics.median([abs(v - med) for v in values])
  +    scale = 1.4826 * mad
  +    clean, quarantined = [], []
  +    for v in values:
  +        z = 0.0 if (scale == 0.0 and v == med) else (
  +            math.inf if scale == 0.0 else abs(v - med) / scale
  +        )
  +        (quarantined if z > threshold else clean).append(v)
  +    return clean, quarantined
   
  -def load_training_feature_vulnerable(csv_path: str) -> list[float]:
  -    with open(csv_path, newline="", encoding="utf-8") as fh:
  +def load_training_feature_secure(
  +    csv_path: Path, manifest: dict, signing_key: bytes
  +) -> tuple[list[float], list[float]]:
  +    verify_manifest(manifest, csv_path.parent, signing_key)
  +    with csv_path.open(newline="", encoding="utf-8") as fh:
           values = [float(row["amount"]) for row in csv.DictReader(fh)]
  -    mu = statistics.mean(values)
  -    sigma = statistics.stdev(values) or 1.0
  -    return [(v - mu) / sigma for v in values]
  +    return filter_mad_outliers(values, threshold=3.5)
  ```,
)

#callout(
  kind: "morado",
  title: "Procedencia Criptográfica y Robustez Estadística",
)[
  La verificación `SHA-256` impide la alteración en tránsito o en almacenamiento de lotes ya congelados, pero no detecta sesgos ni valores atípicos originados antes de generar el manifiesto. A la inversa, el filtrado `MAD` y el recorte de norma $L_2$ limitan el daño de registros anómalos, pero no reemplazan la trazabilidad criptográfica del origen. Ambas salvaguardas deben operar juntas y registrar métricas de cuarentena en cada ciclo de reentrenamiento.
]
