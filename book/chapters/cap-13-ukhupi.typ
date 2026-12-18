#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "XIII",
  quechua: "Ukhupi",
  quechua-meaning: "Estructura profunda en el interior de la memoria",
  title: "Integridad del Montículo Dinámico",
  summary: "Anatomía de asignadores dinámicos en espacio de usuario, eliminación determinista de punteros colgantes y liberaciones duplicadas, aritmética verificada contra desbordamientos enteros en dimensionamiento de búferes e inspección estática de binarios ELF sin tabla de símbolos.",
  accent: rgb("#1e3a8a"),
)

== Arquitectura del Montículo en Espacio de Usuario

En sistemas operativos compatibles con POSIX, el montículo dinámico (*heap*) no constituye una abstracción primitiva gestionada bloque a bloque por el núcleo, sino una región de memoria virtual solicitada en segmentos gruesos mediante `brk`, `sbrk` o `mmap` y subdividida en espacio de usuario por un asignador de propósito general. En distribuciones GNU/Linux, esta responsabilidad recae habitualmente sobre `ptmalloc2`, la implementación integrada en `glibc`. Su diseño persigue un equilibrio delicado entre localidad temporal, baja fragmentación externa y concurrencia multihilo mediante múltiples arenas aisladas.

Sin embargo, esa eficiencia descansa sobre una decisión estructural crítica: los metadatos de control del asignador residen en el mismo espacio de direcciones lineal que los datos de la aplicación. Cada reserva entregada por `malloc` o `calloc` está precedida por una cabecera interna contigua a la carga útil del usuario. Cuando un programa escrito en C viola la disciplina de ciclo de vida, reutiliza una referencia liberada, devuelve dos veces el mismo bloque o subdimensiona un búfer por desbordamiento aritmético, el daño trasciende el objeto lógico y compromete la consistencia interna de las estructuras del asignador. Comprender esta arquitectura _ukhupi_ —el entramado profundo bajo la interfaz estándar de memoria— es requisito indispensable para diseñar defensas deterministas.

=== Fundamento Teórico

La unidad elemental gestionada por `ptmalloc2` es el `malloc_chunk`. En arquitecturas de 64 bits (`x86_64` y `aarch64`), todo bloque respeta una alineación estricta de 16 bytes, garantizada por la constante interna `MALLOC_ALIGNMENT`. Esta alineación permite reutilizar los tres bits menos significativos del campo de tamaño (`mchunk_size`) como indicadores de estado sin incrementar el coste espacial de la cabecera:

- *Bit `P` (`PREV_INUSE`, máscara `0x1`)*: indica si el bloque físicamente anterior en la memoria contigua se encuentra actualmente asignado. Cuando vale cero, el campo `mchunk_prev_size` almacena el tamaño del bloque predecesor libre para habilitar la fusión hacia atrás (*backward coalescing*).
- *Bit `M` (`IS_MMAPPED`, máscara `0x2`)*: señala que el bloque fue obtenido directamente mediante `mmap` (por encima del umbral dinámico de mapeo) y debe devolverse al núcleo con `munmap` al invocarse `free`.
- *Bit `A` (`NON_MAIN_ARENA`, máscara `0x4`)*: distingue bloques pertenecientes a una arena secundaria creada para hilos concurrentes frente a la arena principal del proceso.

Mientras un bloque está en uso, el programa recibe un puntero `mem` desplazado 16 bytes respecto del inicio real del `chunk` (o 8 bytes efectivos de sobrecarga en bloques contiguos cuando `mchunk_prev_size` pertenece a la cola del bloque previo). En el instante en que el bloque se libera, el asignador reutiliza los primeros bytes del antiguo espacio de usuario para inscribir punteros de enlace (`fd`, `bk` y, en bloques grandes, `fd_nextsize` y `bk_nextsize`) que insertan el bloque dentro de una lista libre o *bin*.

Para reducir la contención de cerrojos entre hilos, `glibc` incorpora desde la versión 2.26 una caché local por hilo denominada `tcache` (*per-thread cache*). La estructura `tcache_perthread_struct` mantiene 64 contenedores independientes para tamaños comprendidos entre 24 y 1032 bytes en intervalos de 16 bytes, con una capacidad máxima por defecto de siete bloques por contenedor. Las operaciones sobre `tcache` operan como pilas LIFO simplemente enlazadas (`next`) sin adquirir cerrojos de arena.

Históricamente, la simplicidad de estas listas enlazadas convertía cualquier corrupción de metadatos en una condición de alto riesgo. En respuesta defensiva, `glibc` introdujo dos barreras estructurales clave: la validación de clave duplicada (`tcache_entry->key`, aleatorizada por proceso desde `glibc` 2.34) y el endurecimiento *safe-linking* desde `glibc` 2.32. Mediante *safe-linking*, el puntero `next` almacenado en un bloque libre de `tcache` o `fastbin` no se guarda en claro, sino enmascarado mediante una operación XOR con la propia dirección de página del campo donde reside el enlace:

$ P_"enc" = P_"next" plus.o (L >> 12) $

donde $L$ representa la dirección virtual del campo `next` dentro del bloque libre y el desplazamiento aritmético de 12 bits extrae la entropía aportada por ASLR sobre la base del montículo. Antes de desenlazar un elemento, el asignador verifica además que la dirección decodificada satisfaga la alineación de 16 bytes, transformando accesos a punteros corruptos o no alineados en una terminación inmediata del proceso (*fail-fast*).

#diagram-frame(caption: "Anatomía comparada de un bloque malloc_chunk en estado asignado frente a libre y enlace enmascarado en tcache (glibc 2.32+).")[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.9pt + rgb("#1e3a8a"),
    node((0, 0), align(left)[*Bloque asignado* \ `mchunk_prev_size` \ `mchunk_size | A M P` \ `carga útil (mem)`], fill: rgb("#f3f6fb"), width: 42mm),
    node((1, 0), align(left)[*Bloque libre (`tcache`)* \ `mchunk_size | P` \ `next = P ^ (L >> 12)` \ `key = tcache_key`], fill: rgb("#fcf6f3"), width: 44mm),
    node((2, 0), align(left)[*Cabecera `tcache`* \ `counts[idx] <= 7` \ `entries[idx]` \ (pila LIFO por hilo)], fill: rgb("#f3f9f5"), width: 40mm),
    node((0, 1), align(center)[*Invariante espacial* \ Alineación 16 B \ `mem % 16 == 0`], fill: rgb("#ffffff"), width: 42mm),
    node((1, 1), align(center)[*Invariante temporal* \ Sin alias activos \ tras `free(mem)`], fill: rgb("#ffffff"), width: 44mm),
    node((2, 1), align(center)[*Endurecimiento* \ `safe-linking` + \ detección de `key`], fill: rgb("#ffffff"), width: 40mm),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[`free()`], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", label: text(size: 7pt)[`push / pop`], label-side: top, label-sep: 4pt),
    edge((0, 0), (0, 1), "--"),
    edge((1, 0), (1, 1), "--"),
    edge((2, 0), (2, 1), "--"),
  )
]

La tabla siguiente sintetiza las cuatro familias de defectos de memoria dinámica y verificación binaria que aborda este capítulo, vinculando cada causa raíz con la invariante rota y el control arquitectónico que la erradica de forma sistemática.

#figure(
  table(
    columns: (1.1fr, 1.3fr, 1.2fr, 1.4fr),
    inset: 6pt,
    align: left,
    stroke: 0.5pt + rgb("#cbd5e1"),
    fill: (_, y) => if y == 0 { rgb("#f3f6fb") } else if calc.odd(y) { rgb("#ffffff") } else { rgb("#f8fafc") },
    table.header(
      [*Clase de defecto*],
      [*Causa raíz*],
      [*Invariante violada*],
      [*Defensa primordial*],
    ),
    [*Use-After-Free* (`CWE-416`)],
    [Persistencia de alias tras liberar la región dinámica.],
    [Exclusividad temporal entre propiedad y reciclaje.],
    [Propiedad única explícita y nulificación vía `T **` tras `free`.],
    [*Double-Free* (`CWE-415`)],
    [Propiedad ambigua entre módulo productor y consumidor.],
    [Unicidad de inserción en listas libres del asignador.],
    [Transferencia atómica en salidas y punto único de liberación.],
    [*Integer Overflow* (`CWE-190`)],
    [Aritmética modular en `size_t` antes de `malloc`.],
    [Monotonía del tamaño reservado respecto de $n dot s$.],
    [Aritmética verificada (`ckd_mul`, `calloc`) y cuotas explícitas.],
    [*Regresión en ELF* (`CWE-676`)],
    [Enlace de APIs inseguras o pérdida de banderas en compilación.],
    [Política de endurecimiento verificable en el artefacto final.],
    [Auditoría estática de `.dynsym`, `.plt` y `PT_GNU_RELRO` en CI.],
  ),
  caption: [Taxonomía defensiva de defectos en memoria dinámica y auditoría de binarios compilados.],
)

#callout(kind: "azul", title: "Alineación y Metadatos Inline en ptmalloc2")[
  El desplazamiento de 12 bits en *safe-linking* aprovecha que las páginas de memoria virtual tienen un tamaño mínimo de $4096 = 2^(12)$ bytes, por lo que los bits menos significativos de una dirección no contienen entropía de ASLR. Aunque este mecanismo eleva sustancialmente el coste de corrupciones accidentales o maliciosas sobre listas libres, nunca sustituye la corrección del programa en C: una escritura fuera de límites o un uso tras liberación sigue constituyendo comportamiento indefinido según ISO/IEC 9899 y debe eliminarse en tiempo de diseño y pruebas con sanitizadores.
]

== Ciclo de Vida en Asignadores Dinámicos

La seguridad temporal de memoria exige que toda operación de lectura o escritura sobre una dirección del montículo ocurra estrictamente dentro del intervalo comprendido entre su asignación exitosa y su liberación definitiva. Cuando el código conserva un puntero a una región ya devuelta al asignador —un *puntero colgante* (*dangling pointer*)— y posteriormente lo desreferencia, se produce un defecto de *uso tras liberación* (*Use-After-Free*, `CWE-416`).

=== Fundamento Teórico

Desde el punto de vista formal, cada objeto dinámico $o$ atraviesa una máquina de estados finita compuesta por tres estados disjuntos: *no asignado*, *vivo con propietario único* y *liberado*. En lenguajes con gestión manual como C, el compilador no impone un sistema de tipos afines ni un verificador de préstamos (*borrow checker*), de modo que la preservación del ciclo de vida recae por completo en las convenciones arquitectónicas del software.

El problema se agrava por el comportamiento determinista de `tcache` y `fastbins`. Debido a su disciplina LIFO, un bloque liberado suele reasignarse de inmediato en la siguiente llamada a `malloc` que solicite una clase de tamaño equivalente. Si una estructura auxiliar conserva un alias hacia la dirección previa, ese alias pasa a apuntar silenciosamente a un objeto de un tipo distinto perteneciente a otra sesión o subsistema. Las consecuencias incluyen corrupción silenciosa de estado, fugas de información entre contextos aislados y violaciones de integridad de punteros a función almacenados en estructuras de despacho.

Para erradicar esta clase de defectos sin depender de heurísticas frágiles, la ingeniería defensiva en C adopta tres principios complementarios:

1. *Contrato explícito de propiedad única*: en todo instante existe exactamente una variable o estructura dueña responsable de invocar `free`. Cualquier otra referencia es un préstamo no propietario cuyo alcance léxico debe ser estrictamente menor que el del dueño.
2. *Destrucción con nulificación atómica*: la función destructora recibe un puntero doble (`T **slot`), limpia recursos internos, invalida o borra secretos si corresponde, invoca `free(*slot)` y asigna `*slot = NULL` antes de retornar.
3. *Invalidación previa en índices y cachés*: antes de liberar un objeto registrado en una tabla de búsqueda, lista intrusiva o caché de sesiones, la entrada de índice debe desvincularse por completo para impedir que otro flujo recupere una referencia obsoleta.

=== Fronteras de Confianza

En servidores concurrentes, intérpretes de protocolos y demonios del sistema, las fronteras de confianza más expuestas a referencias colgantes se sitúan entre el gestor de ciclo de vida de sesiones y las tablas de despacho o cachés de acceso rápido. Una petición externa malformada o una desconexión abrupta suele activar rutas de error poco ejercitadas durante las pruebas funcionales ordinarias. Si una ruta de error libera la estructura de sesión mientras el índice global mantiene todavía el puntero registrado, cualquier consulta posterior dirigida a ese identificador atraviesa la frontera de confianza operando sobre memoria reciclada por el asignador.

=== Diagnóstico del Defecto

El siguiente fragmento ilustra un antipatrón clásico en registros de sesiones de red. La función `session_close_on_error` libera la estructura apuntada por `s`, pero omite eliminar la entrada correspondiente de `active_table` y recibe el puntero por valor, por lo que no puede nulificar la referencia del invocador. Una consulta posterior en `session_audit_role` desreferencia el puntero colgante.

#code-block(
  ```c
  /* Antipatrón CWE-416: alias persistente en tabla tras liberación */
  #include <stdint.h>
  #include <stdio.h>
  #include <stdlib.h>

  typedef struct {
      uint32_t id;
      uint32_t role_flags;
  } Session;

  static Session *active_table[16];

  static Session *session_create(size_t slot, uint32_t id, uint32_t flags) {
      if (slot >= 16) {
          return NULL;
      }
      Session *s = calloc(1, sizeof(*s));
      if (s == NULL) {
          return NULL;
      }
      s->id = id;
      s->role_flags = flags;
      active_table[slot] = s;
      return s;
  }

  static void session_close_on_error(Session *s) {
      /* Defecto: libera s sin desvincular active_table[slot] */
      free(s);
  }

  static uint32_t session_audit_role(size_t slot) {
      if (slot >= 16 || active_table[slot] == NULL) {
          return 0;
      }
      /* Lectura de memoria liberada si el slot conserva alias obsoleto */
      return active_table[slot]->role_flags;
  }
  ```,
  lang: "c",
  title: "session_registry.c — Antipatrón de referencia colgante en tabla de sesiones",
)

El flujo de estados entre el ciclo de vida correcto y la desviación producida por un alias no invalidado se resume en el siguiente diagrama.

#diagram-frame(caption: "Transiciones de estado de un objeto dinámico: contrato determinista de propiedad única frente a estado de puntero colgante.")[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.9pt + rgb("#1e3a8a"),
    node((0, 0), align(center)[*No asignado* \ `slot == NULL`], fill: rgb("#f8fafc"), width: 38mm),
    node((1, 0), align(center)[*Propietario único* \ `slot = calloc(...)` \ $t_"alloc" <= t < t_"free"$], fill: rgb("#f3f9f5"), width: 46mm),
    node((2, 0), align(center)[*Liberado seguro* \ `free(*slot)` \ `*slot = NULL`], fill: rgb("#f3f6fb"), width: 40mm),
    node((1, 1), align(center)[*Alias colgante* \ `active_table[i]` activo \ tras `free(s)` (`CWE-416`)], fill: rgb("#fbf4f6"), stroke: 1pt + rgb("#881337"), width: 46mm),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[`create`], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[`destroy(&slot)`], label-side: top, label-sep: 4pt),
    edge((1, 0), (1, 1), "->", label: text(size: 7pt)[`free(s)` sin\ nulificar], stroke: 0.9pt + rgb("#881337"), label-side: right, label-sep: 4pt),
    edge((1, 1), (0, 0), "--", label: text(size: 7pt)[solo tras\ reinicio], label-side: left, label-sep: 4pt),
  )
]

=== Verificación de Invariantes

En producción, una lectura tras liberación puede no provocar una violación de segmento inmediata porque la página virtual permanece mapeada en `tcache`. Para convertir este comportamiento indefinido en un fallo determinista y reproducible durante el desarrollo y la integración continua, se compila una prueba unitaria con `AddressSanitizer` (`-fsanitize=address`) y `UndefinedBehaviorSanitizer` (`-fsanitize=undefined`). `AddressSanitizer` intercepta `calloc` y `free`, marca la región liberada como memoria envenenada (*poisoned*) en su mapa de sombra (*shadow memory*) y retiene el bloque en cuarentena para impedir su reasignación inmediata.

#code-block(
  ```bash
  cc -std=c23 -O1 -g -fno-omit-frame-pointer \
     -Wall -Wextra -Werror \
     -fsanitize=address,undefined \
     test_session_uaf.c -o test_session_uaf

  ./test_session_uaf
  # Salida esperada antes del parche:
  # ERROR: AddressSanitizer: heap-use-after-free on address 0x...
  # READ of size 4 at 0x... thread T0
  #     #0 session_audit_role test_session_uaf.c:34
  # freed by thread T0 here:
  #     #0 free
  #     #1 session_close_on_error test_session_uaf.c:27
  ```,
  lang: "bash",
  title: "Ejecución de verificación temporal con AddressSanitizer y UBSan",
)

=== Remediación

La corrección arquitectónica elimina por completo la posibilidad de alias colgantes asignando la propiedad exclusiva al arreglo `active_table`. Ninguna función externa recibe permiso para liberar directamente un puntero `Session *`; en su lugar, la liberación pasa obligatoriamente por `session_close_slot`, que extrae y nulifica la entrada de la tabla antes de entregar la memoria al asignador, mientras que cualquier destructor genérico acepta un puntero doble (`Session **`) para anular la referencia del invocador.

#code-block(
  ```diff
  --- a/session_registry.c
  +++ b/session_registry.c
  @@ -23,14 +23,23 @@
       return s;
   }
   
  -static void session_close_on_error(Session *s) {
  -    /* Defecto: libera s sin desvincular active_table[slot] */
  -    free(s);
  +static void session_destroy(Session **ref) {
  +    if (ref == NULL || *ref == NULL) {
  +        return;
  +    }
  +    Session *target = *ref;
  +    *ref = NULL;
  +    free(target);
  +}
  +
  +static void session_close_slot(size_t slot) {
  +    if (slot >= 16) {
  +        return;
  +    }
  +    /* Nulifica la entrada de la tabla y libera bajo propiedad única */
  +    session_destroy(&active_table[slot]);
   }
   
   static uint32_t session_audit_role(size_t slot) {
       if (slot >= 16 || active_table[slot] == NULL) {
           return 0;
       }
  -    /* Lectura de memoria liberada si el slot conserva alias obsoleto */
       return active_table[slot]->role_flags;
   }
  ```,
  lang: "diff",
  title: "Parche defensivo: destrucción con puntero doble e invalidación previa en tabla",
)

#callout(kind: "rojo", title: "Propagación de Alias en Rutas de Error")[
  Nulificar un puntero local tras `free` solo protege esa variable concreta; si el puntero fue copiado previamente en una tabla de despacho, una lista de observadores o el contexto de un hilo secundario, los alias restantes siguen siendo colgantes. La defensa robusta exige que las tablas de búsqueda sean las propietarias únicas o que operen mediante identificadores indirectos (*handles* generacionales con contador de época) en lugar de punteros crudos al montículo.
]

== Prevención de Liberaciones Duplicadas

Una *liberación duplicada* (*Double-Free*, `CWE-415`) ocurre cuando un programa invoca `free` dos o más veces sobre la misma dirección del montículo sin que medie una reasignación válida entre ambas llamadas. Este defecto altera la integridad estructural de las listas libres del asignador y suele surgir cuando dos capas del software asumen simultáneamente la responsabilidad de limpiar un mismo búfer ante un error de procesamiento.

=== Fundamento Teórico

El asignador `ptmalloc2` presupone como invariante fundamental que todo bloque recibido por `free(ptr)` (cuando `ptr != NULL`) se encuentra actualmente en estado *asignado* y no pertenece al conjunto de bloques libres $F$. Formalmente, la transición `free` solo está definida si el bloque $c$ satisface:

$ c in.not F space and space "inuse"(c) = 1 $

Cuando un programa incumple esta precondición e inserta dos veces el mismo bloque $c$ en una lista simplemente enlazada como `tcache` o un `fastbin`, se introduce un ciclo o una entrada duplicada en la lista libre. Como resultado, dos llamadas consecutivas a `malloc` podrían recibir exactamente la misma dirección de memoria para dos objetos independientes, rompiendo por completo el aislamiento entre estructuras de datos.

Las versiones modernas de `glibc` aplican comprobaciones en tiempo de ejecución para detectar esta anomalía antes de propagar la corrupción:

- *Verificación de `tcache_entry->key`*: al insertar un bloque en `tcache`, el asignador graba un valor secreto por proceso (`tcache_key`) en la segunda palabra del bloque libre. En cada `free`, `glibc` compara dicha palabra con `tcache_key`; si coincide, recorre el contenedor correspondiente para confirmar si la dirección ya figura en la lista y, en caso afirmativo, aborta de inmediato con el mensaje `free(): double free detected in tcache 2`.
- *Comprobación de cabeza en `fastbins`*: cuando `tcache` está lleno (siete elementos), el bloque cae al `fastbin` correspondiente, donde `ptmalloc2` verifica al menos que el bloque entrante no coincida con la cabeza actual del contenedor (`double free or corruption (fasttop)`).
- *Protección por `safe-linking`*: incluso si una corrupción previa alcanzara el puntero `next`, el enmascaramiento XOR con $(L >> 12)$ y la validación de alineación a 16 bytes reducen drásticamente la probabilidad de desreferenciar una dirección arbitraria sin disparar un aborto inmediato.

No obstante, estas comprobaciones son medidas de contención tardía: cuando se disparan, el proceso muere abruptamente (*denial of service*) y el defecto ya se manifestó en producción. Además, si el bloque pasa entre diferentes contenedores (por ejemplo, tras vaciar `tcache` y caer en `unsorted bin` o `fastbin`), una doble liberación puede no quedar cubierta por una única heurística local. La prevención verdadera reside en el diseño de propiedad determinista.

=== Fronteras de Confianza

Las fronteras donde convergen analizadores de protocolos (*parsers*), descompresores y rutinas de limpieza centralizadas (`goto cleanup;`) concentran la mayoría de las liberaciones duplicadas. Un escenario recurrente consiste en una función auxiliar que recibe un búfer ya asignado o un puntero de salida, decide liberarlo internamente al encontrar una cabecera malformada y devuelve un código de error; el invocador, siguiendo su bloque de limpieza unificado, invoca `free` por segunda vez sobre el mismo puntero no nulificado.

=== Diagnóstico del Defecto

El siguiente fragmento muestra un decodificador de tramas donde la propiedad del campo `frame->payload` es ambigua entre `decode_payload` y `process_frame`. Ante un fallo de integridad del CRC, la función auxiliar libera la memoria sin anular el campo en la estructura recibida, y la etiqueta `cleanup` del invocador repite la liberación.

#code-block(
  ```c
  /* Antipatrón CWE-415: doble liberación por propiedad ambigua en error */
  #include <stddef.h>
  #include <stdint.h>
  #include <stdlib.h>
  #include <string.h>

  typedef struct {
      uint8_t *payload;
      size_t len;
  } Frame;

  static int verify_checksum(const uint8_t *buf, size_t len) {
      return (len > 0 && buf[0] == 0xA5) ? 0 : -1;
  }

  static int decode_payload(Frame *f, const uint8_t *raw, size_t len) {
      f->payload = malloc(len);
      if (f->payload == NULL) {
          return -1;
      }
      memcpy(f->payload, raw, len);
      f->len = len;
      if (verify_checksum(f->payload, f->len) != 0) {
          /* Defecto: libera sin nulificar f->payload */
          free(f->payload);
          return -1;
      }
      return 0;
  }

  int process_frame(const uint8_t *raw, size_t len) {
      Frame frame = {0};
      int rc = decode_payload(&frame, raw, len);
      if (rc != 0) {
          goto cleanup;
      }
      /* Procesamiento normal omitido por brevedad */
  cleanup:
      /* Segunda llamada a free sobre la misma dirección si falló CRC */
      free(frame.payload);
      return rc;
  }
  ```,
  lang: "c",
  title: "frame_decoder.c — Antipatrón de liberación duplicada en ruta de error",
)

#diagram-frame(caption: "Invariante de unicidad en tcache: detección en tiempo de ejecución mediante tcache_key y enmascaramiento safe-linking.")[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.9pt + rgb("#1e3a8a"),
    node((0, 0), align(left)[*Primera `free(p)`* \ `p->key = tcache_key` \ `p->next = H ^ (L >> 12)` \ `H = p`], fill: rgb("#f3f9f5"), width: 44mm),
    node((1, 0), align(center)[*Verificación en `glibc`* \ ¿`p->key == tcache_key` \ y `p` presente en \ `tcache->entries[idx]`?], fill: rgb("#fcf6f3"), width: 44mm),
    node((2, 0), align(center)[*Aborto inmediato* \ `SIGABRT` (`fail-fast`) \ `double free detected` \ `in tcache 2`], fill: rgb("#fbf4f6"), stroke: 1pt + rgb("#881337"), width: 40mm),
    node((1, 1), align(center)[*Invariante preservada* \ Si `frame_reset(&f)` \ nulifica `f.payload`, \ `free(NULL)` es no-op], fill: rgb("#f3f6fb"), width: 44mm),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[2.a\ `free(p)`], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[sí], stroke: 0.9pt + rgb("#881337"), label-side: top, label-sep: 4pt),
    edge((0, 0), (1, 1), "--", label: text(size: 7pt)[parche], label-side: left, label-sep: 4pt),
  )
]

=== Verificación de Invariantes

La validación automatizada en integración continua debe ejercitar explícitamente las rutas de error (paquetes truncados, sumas de verificación inválidas y rechazos de autenticación) bajo `AddressSanitizer`. Mientras `glibc` puede ocultar temporalmente ciertas dobles liberaciones si median otras asignaciones entre ambos `free`, `AddressSanitizer` mantiene el estado envenenado del bloque en cuarentena y garantiza una detección determinista. El siguiente arnés de `pytest` ejecuta el binario instrumentado con una trama inválida y verifica que el parche elimine el fallo de memoria devolviendo un código de rechazo controlado.

#code-block(
  ```python
  import subprocess
  from pathlib import Path

  BINARY = Path("./build/test_frame_decoder_asan")


  def test_malformed_frame_triggers_clean_rejection() -> None:
      """Una trama con CRC inválido debe rechazarse sin double-free bajo ASan."""
      malformed_frame = b"\x00\x01\x02\x03"
      proc = subprocess.run(
          [str(BINARY)],
          input=malformed_frame,
          capture_output=True,
          check=False,
      )
      stderr = proc.stderr.decode("utf-8", errors="replace")
      assert "AddressSanitizer" not in stderr, f"Violación de memoria:\n{stderr}"
      assert "double-free" not in stderr
      assert proc.returncode == 1
  ```,
  lang: "python",
  title: "test_double_free_ci.py — Validación defensiva en CI sobre rutas de error",
)

=== Remediación

Para eliminar la ambigüedad de propiedad se aplican dos reglas estrictas: primero, `decode_payload` construye el búfer en una variable local `tmp` y solo transfiere la propiedad a `f->payload` cuando todas las validaciones han concluido con éxito; segundo, se introduce un destructor idempotente `frame_reset` que nulifica el puntero y restablece la longitud a cero, garantizando que llamadas repetidas sobre la misma estructura resulten inofensivas.

#code-block(
  ```diff
  --- a/frame_decoder.c
  +++ b/frame_decoder.c
  @@ -15,18 +15,24 @@
   }
   
   static int decode_payload(Frame *f, const uint8_t *raw, size_t len) {
  -    f->payload = malloc(len);
  -    if (f->payload == NULL) {
  +    uint8_t *tmp = malloc(len);
  +    if (tmp == NULL) {
           return -1;
       }
  -    memcpy(f->payload, raw, len);
  -    f->len = len;
  -    if (verify_checksum(f->payload, f->len) != 0) {
  -        /* Defecto: libera sin nulificar f->payload */
  -        free(f->payload);
  +    memcpy(tmp, raw, len);
  +    if (verify_checksum(tmp, len) != 0) {
  +        free(tmp);
           return -1;
       }
  +    /* Transferencia atómica de propiedad solo tras validar */
  +    f->payload = tmp;
  +    f->len = len;
       return 0;
   }
   
  +static void frame_reset(Frame *f) {
  +    free(f->payload);
  +    f->payload = NULL;
  +    f->len = 0;
  +}
  +
   int process_frame(const uint8_t *raw, size_t len) {
       Frame frame = {0};
       int rc = decode_payload(&frame, raw, len);
  @@ -35,6 +41,6 @@
       }
       /* Procesamiento normal omitido por brevedad */
   cleanup:
  -    /* Segunda llamada a free sobre la misma dirección si falló CRC */
  -    free(frame.payload);
  +    frame_reset(&frame);
       return rc;
   }
  ```,
  lang: "diff",
  title: "Parche defensivo: construcción local, transferencia atómica y destructor idempotente",
)

#callout(kind: "naranja", title: "Límites de las Mitigaciones del Asignador")[
  Confiar en las comprobaciones internas de `glibc` (`tcache_key`, `fasttop` o *safe-linking*) como única barrera contra liberaciones duplicadas introduce una vulnerabilidad de disponibilidad: cada vez que una entrada externa alcanza la ruta defectuosa, el asignador envía `SIGABRT` y tumba el servicio completo. En demonios críticos de red, los sanitizadores en CI y los contratos explícitos de transferencia de propiedad deben impedir que una liberación duplicada llegue jamás al código en producción.
]

== Desbordamientos Enteros en Dimensionamiento

Antes de solicitar memoria dinámica para arreglos, tablas de registros o mensajes compuestos de cabecera y carga útil, los programas en C calculan el tamaño total en bytes mediante multiplicaciones o sumas sobre enteros sin signo de tipo `size_t`. Cuando dichos cálculos dependen de contadores procedentes de archivos, paquetes de red o llamadas entre procesos y no se comprueba el desbordamiento (*Integer Overflow*, `CWE-190`), la aritmética modular produce una reserva sustancialmente menor que la esperada. Posteriormente, el bucle de copia o lectura escribe el volumen original de elementos sobre el bloque subdimensionado, desencadenando un desbordamiento lineal del montículo (*Heap-Based Buffer Overflow*, `CWE-122`).

=== Fundamento Teórico

El estándar ISO C establece una distinción crucial entre tipos con signo y tipos sin signo. Mientras que el desbordamiento en enteros con signo (`int`, `ptrdiff_t`) constituye comportamiento indefinido que autoriza al compilador a eliminar comprobaciones posteriores en fases de optimización, la aritmética sobre enteros sin signo como `size_t` está definida exactamente módulo $2^w$, donde $w$ es el ancho de bits del tipo (habitualmente $w = 64$ en LP64 y $w = 32$ en ILP32).

Esta definición evita el comportamiento indefinido en la multiplicación en sí, pero engaña con facilidad a los desarrolladores: la expresión `malloc(count * sizeof(Record))` nunca produce una excepción aritmética ni retorna `NULL` por desbordamiento. Si el producto excede `SIZE_MAX`, el resultado se reduce silenciosamente a un residuo pequeño, `malloc` entrega con éxito un bloque diminuto y el código asume que dispone de espacio suficiente para almacenar los `count` registros completos.

=== Modelo Matemático

Sea $w in {32, 64}$ el ancho en bits del tipo `size_t`, cuyo conjunto de valores representables es el anillo finito $ZZ \/ 2^w ZZ = {0, 1, dots, 2^w - 1}$, con cota superior $S_"max" = 2^w - 1$. Considérese una solicitud de memoria para $a$ elementos de tamaño unitario $b > 0$ bytes, posiblemente precedidos por una cabecera fija de $S_"hdr"$ bytes.

El cálculo real efectuado por el procesador en aritmética sin signo de $w$ bits produce el tamaño asignado $S_"alloc"$ dado por la reducción modular:

$ S_"alloc" = (a dot b) space op("mod") space 2^w $

Se produce un desbordamiento de dimensionamiento (pérdida de monotonía) si y solo si el producto exacto en los enteros naturales $NN$ supera la cota representable:

$ a dot b > S_"max" <==> a dot b >= 2^w $

En tal caso, $S_"alloc" < a dot b$, y toda escritura de $a$ elementos de tamaño $b$ invade la memoria contigua del montículo en una magnitud de $(a dot b) - S_"alloc"$ bytes, corrompiendo las cabeceras `mchunk_size` de bloques vecinos.

Para garantizar de forma exacta y sin ejecutar una multiplicación potencialmente desbordante que $a dot b <= S_"max"$, basta verificar la condición necesaria y suficiente de suficiencia multiplicativa para todo $b > 0$:

$ a dot b <= 2^w - 1 <==> a <= floor((2^w - 1) / b) $

Esta desigualdad es exacta en los enteros no negativos porque la división entera por defecto $floor((2^w - 1) / b)$ es el mayor entero $q$ tal que $q dot b <= 2^w - 1$. De manera análoga, al incorporar una cabecera de longitud $S_"hdr" <= S_"max"$ sobre una carga útil ya verificada $S_"req" = a dot b <= S_"max"$, la suma total $S_"hdr" + S_"req"$ no desborda si y solo si:

$ S_"hdr" + S_"req" <= 2^w - 1 <==> S_"req" <= (2^w - 1) - S_"hdr" $

Obsérvese un ejemplo concreto en arquitectura de 64 bits ($w = 64$, $S_"max" = 2^(64) - 1$): si un archivo malformado declara $a = 2^(60) + 1$ registros de tamaño $b = 16 = 2^4$ bytes, el producto exacto es $2^(64) + 16$, pero la reducción modular entrega:

$ S_"alloc" = ((2^(60) + 1) dot 16) space op("mod") space 2^(64) = 16 " bytes" $

La llamada a `malloc(16)` tiene éxito y devuelve un bloque de tamaño mínimo, mientras que el bucle subsiguiente intenta escribir $2^(60) + 1$ registros sobre apenas 16 bytes reservados.

=== Fronteras de Confianza

Los desbordamientos de dimensionamiento aparecen en toda frontera donde datos no confiables controlan la cardinalidad o el tamaño de una colección antes de alojarla en el montículo: cabeceras de formatos binarios (imágenes, archivos comprimidos, contenedores multimedia), campos de longitud en protocolos TLV (*Type-Length-Value*), tablas de secciones ELF y deserializadores RPC. Incluso si la multiplicación aritmética no desborda `size_t`, la ausencia de una cuota superior de dominio ($a <= a_"max"$) permite agotar la memoria del sistema con solicitudes legítimas desde el punto de vista aritmético pero desproporcionadas para el protocolo.

=== Diagnóstico del Defecto

El siguiente bloque muestra un asignador de lotes de telemetría que combina una cabecera fija con un arreglo de tamaño variable. La expresión `sizeof(BatchHeader) + count * sizeof(MetricItem)` realiza primero la multiplicación y luego la suma en `size_t` sin validar desbordamiento ni cota máxima de elementos.

#code-block(
  ```c
  /* Antipatrón CWE-190 -> CWE-122: multiplicación y suma sin verificar */
  #include <stddef.h>
  #include <stdint.h>
  #include <stdlib.h>

  typedef struct {
      uint64_t timestamp;
      double value;
  } MetricItem;

  typedef struct {
      size_t count;
      MetricItem items[];
  } BatchHeader;

  BatchHeader *batch_alloc_unsafe(size_t count) {
      /* Defecto: count * sizeof(MetricItem) puede envolver módulo 2^64 */
      size_t total = sizeof(BatchHeader) + count * sizeof(MetricItem);
      BatchHeader *batch = malloc(total);
      if (batch == NULL) {
          return NULL;
      }
      batch->count = count;
      return batch;
  }
  ```,
  lang: "c",
  title: "batch_alloc.c — Antipatrón de subdimensionamiento por desbordamiento entero",
)

El contraste entre el cálculo sin verificar y la compuerta de aritmética verificada se resume en el siguiente flujo.

#diagram-frame(caption: "Compuerta de dimensionamiento seguro: verificación aritmética y cuota de dominio antes de invocar al asignador.")[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.9pt + rgb("#1e3a8a"),
    node((0, 0), align(left)[*Entrada externa* \ `count` ($a$) \ `elem_sz` ($b$)], fill: rgb("#fcf6f3"), width: 38mm),
    node((1, 0), align(left)[*Compuerta C23* \ $a <= a_"max"$ \ `ckd_mul(&req, a, b)` \ `ckd_add(&tot, hdr, req)`], fill: rgb("#f3f6fb"), width: 48mm),
    node((2, 0), align(center)[*Reserva segura* \ `calloc(1, tot)` \ $S_"alloc" = S_"hdr" + a dot b$], fill: rgb("#f3f9f5"), width: 42mm),
    node((1, 1), align(center)[*Rechazo temprano* \ Retorna `NULL` \ sin tocar el montículo], fill: rgb("#fbf4f6"), stroke: 1pt + rgb("#881337"), width: 48mm),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[validar], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[sin\ desborde], label-side: top, label-sep: 4pt),
    edge((1, 0), (1, 1), "->", label: text(size: 7pt)[desborde\ o cuota], stroke: 0.9pt + rgb("#881337"), label-side: right, label-sep: 4pt),
  )
]

=== Verificación de Invariantes

La batería de pruebas defensivas debe incluir explícitamente valores frontera alrededor de $floor((2^w - 1) / b)$ y `SIZE_MAX`, compilados con sanitizadores de desbordamiento (`-fsanitize=undefined` y, en Clang, `-fsanitize=unsigned-integer-overflow`). Una función de dimensionamiento robusta debe rechazar todos los valores frontera retornando `NULL` sin emitir ninguna llamada a `malloc` ni `calloc`.

#code-block(
  ```c
  /* test_batch_overflow.c — Pruebas de frontera contra desbordamiento */
  #include <assert.h>
  #include <stdint.h>
  #include <stdlib.h>

  BatchHeader *batch_alloc_safe(size_t count);

  int main(void) {
      const size_t wrap_count = (SIZE_MAX / sizeof(MetricItem)) + 1;
      assert(batch_alloc_safe(wrap_count) == NULL);
      assert(batch_alloc_safe(SIZE_MAX) == NULL);
      assert(batch_alloc_safe(0) == NULL);

      BatchHeader *ok = batch_alloc_safe(8);
      assert(ok != NULL);
      assert(ok->count == 8);
      free(ok);
      return 0;
  }
  ```,
  lang: "c",
  title: "test_batch_overflow.c — Verificación de invariantes aritméticas en frontera",
)

=== Remediación

Para colecciones homogéneas sin cabecera adicional, `calloc(count, sizeof(Item))` garantiza por especificación la detección interna del desbordamiento multiplicativo además de inicializar la memoria a cero. Cuando existe una cabecera fija con miembro flexible de arreglo (*flexible array member*), el parche emplea las macros estandarizadas de C23 `ckd_mul` y `ckd_add` definidas en `<stdckdint.h>` (con respaldo equivalente mediante `__builtin_mul_overflow` y `__builtin_add_overflow` en GCC / Clang anteriores a C23), combinadas con una cuota explícita de dominio `BATCH_MAX_ITEMS`.

#code-block(
  ```diff
  --- a/batch_alloc.c
  +++ b/batch_alloc.c
  @@ -1,6 +1,9 @@
   #include <stddef.h>
   #include <stdint.h>
  +#include <stdckdint.h>
   #include <stdlib.h>
   
  +#define BATCH_MAX_ITEMS 65536u
  +
   typedef struct {
       uint64_t timestamp;
       double value;
  @@ -11,11 +14,19 @@
       MetricItem items[];
   } BatchHeader;
   
  -BatchHeader *batch_alloc_unsafe(size_t count) {
  -    /* Defecto: count * sizeof(MetricItem) puede envolver módulo 2^64 */
  -    size_t total = sizeof(BatchHeader) + count * sizeof(MetricItem);
  -    BatchHeader *batch = malloc(total);
  +BatchHeader *batch_alloc_safe(size_t count) {
  +    if (count == 0 || count > BATCH_MAX_ITEMS) {
  +        return NULL;
  +    }
  +    size_t payload_bytes = 0;
  +    size_t total = 0;
  +    if (ckd_mul(&payload_bytes, count, sizeof(MetricItem)) ||
  +        ckd_add(&total, sizeof(BatchHeader), payload_bytes)) {
  +        return NULL;
  +    }
  +    BatchHeader *batch = calloc(1, total);
       if (batch == NULL) {
           return NULL;
       }
       batch->count = count;
       return batch;
   }
  ```,
  lang: "diff",
  title: "Parche defensivo: aritmética verificada C23 (ckd_mul, ckd_add), cuota y calloc",
)

#callout(kind: "cian", title: "Aritmética Verificada en C23 y Alternativas Portables")[
  Las operaciones `ckd_mul` y `ckd_add` de `<stdckdint.h>` (ISO/IEC 9899:2024) devuelven `true` cuando el resultado matemático no cabe en el tipo destino, aprovechando directamente la bandera de acarreo (*carry / overflow flag*) de la CPU sin coste perceptible. En compiladores compatibles con C11 o C17 que aún no expongan `<stdckdint.h>`, los intrínsecos `__builtin_mul_overflow` y `__builtin_add_overflow` ofrecen exactamente la misma semántica y permiten mantener un código libre de divisiones costosas.
]

== Inspección Estática de Binarios Compilados

Revisar el código fuente de un proyecto no garantiza por sí solo que el artefacto desplegado en producción conserve todas las mitigaciones previstas. Bibliotecas estáticas de terceros, reglas de `Makefile` alteradas durante un cambio de infraestructura o enlaces implícitos contra funciones heredadas pueden reintroducir primitivas peligrosas o desactivar defensas del enlazador sin generar advertencias visibles. La auditoría estática del binario final en formato ELF (*Executable and Linkable Format*) cierra esta brecha verificando directamente lo que el cargador del sistema operativo va a ejecutar.

=== Fundamento Teórico

En entornos de despliegue, es habitual eliminar las tablas de depuración y símbolos internos mediante `strip --strip-all`, suprimiendo las secciones `.symtab` y `.strtab`. Como consecuencia, herramientas centradas en símbolos estáticos como `nm` informan simplemente que no existen símbolos. Sin embargo, todo binario enlazado dinámicamente con `glibc` necesita preservar metadatos obligatorios para que el enlazador dinámico (`ld-linux.so`) resuelva sus dependencias externas al arrancar:

- *Tabla de símbolos dinámicos (`.dynsym`) y tabla de cadenas (`.dynstr`)*: enumeran cada función importada de bibliotecas compartidas (como `strcpy`, `gets`, `sprintf`, `memcpy` o `__stack_chk_fail`) junto con su tipo y enlace.
- *Tabla de procedimientos (`.plt`) y reubicaciones (`.rela.plt`, `.got.plt`)*: vinculan las llamadas internas del ejecutable con las entradas de `.dynsym` que serán resueltas dinámicamente.
- *Cabeceras de programa (`PT_GNU_RELRO`, `PT_GNU_STACK`, `PT_DYNAMIC`) y cabecera ELF (`e_type`)*: codifican las propiedades de endurecimiento que el núcleo y el cargador aplican en tiempo de carga.

Una política de auditoría estática sobre un binario ELF sin `.symtab` puede verificar de forma determinista cuatro propiedades de seguridad verificables en el archivo en disco:

1. *Ausencia de símbolos prohibidos en `.dynsym` / `.rela.plt`*: ninguna importación externa pertenece al conjunto prohibido $B = {"gets", "strcpy", "strcat", "sprintf", "vsprintf"}$, de modo que $"Imports"("elf") inter B = emptyset$.
2. *Full RELRO*: presencia del segmento `PT_GNU_RELRO` combinada con el indicador `DF_BIND_NOW` (o `DT_BIND_NOW`) en `PT_DYNAMIC`, asegurando que `.got.plt` quede mapeada como solo lectura antes de transferir el control a `main`.
3. *Pila no ejecutable (NX)*: segmento `PT_GNU_STACK` sin el bit de permiso de ejecución `PF_X`.
4. *Ejecutable independiente de posición (PIE) y canarios de pila*: cabecera `e_type == ET_DYN` (con `DF_1_PIE` en `DT_FLAGS_1`) e importación de `__stack_chk_fail` cuando existen funciones con búferes locales en pila.

=== Fronteras de Confianza

La frontera de confianza se sitúa entre el sistema de compilación (compilador, enlazador, dependencias externas y guiones de empaquetado) y el repositorio de artefactos listos para despliegue. Tratar el binario compilado como una caja negra verificable impide regresiones silenciosas: si una dependencia enlaza una rutina heredada con `strcpy` o si un cambio de configuración omite `-Wl,-z,relro,-z,now`, la compuerta de auditoría ELF bloquea la publicación antes de alcanzar producción.

=== Diagnóstico del Defecto

El siguiente extracto combina una función auxiliar que invoca `strcpy` y `sprintf` con una regla de compilación deficiente que desactiva las protecciones del enlazador y elimina `.symtab` con `strip -s`, ocultando el problema ante revisiones superficiales.

#code-block(
  ```c
  /* Antipatrón CWE-676: funciones no acotadas en binario sin símbolos */
  #include <stdio.h>
  #include <string.h>

  void format_audit_tag(char *dst, const char *user, unsigned code) {
      char prefix[32];
      /* Defecto: strcpy y sprintf sin cota explícita de destino */
      strcpy(prefix, user);
      sprintf(dst, "%s:%u", prefix, code);
  }
  ```,
  lang: "c",
  title: "audit_tag.c — Antipatrón de primitivas de cadena no acotadas",
)

#diagram-frame(caption: "Flujo de auditoría estática en CI sobre binarios ELF sin tabla .symtab.")[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#334155"),
    node-corner-radius: 3pt,
    edge-stroke: 0.9pt + rgb("#1e3a8a"),
    node((0, 0), align(left)[*Artefacto ELF* \ sin `.symtab` \ (`strip --strip-all`)], fill: rgb("#f8fafc"), width: 40mm),
    node((1, 0), align(left)[*Inspector Python* \ Lee `.dynsym` y `.rela.plt` \ Verifica `PT_GNU_RELRO`, \ `PT_GNU_STACK`, `ET_DYN`], fill: rgb("#f3f6fb"), width: 48mm),
    node((2, 0), align(center)[*Veredicto CI* \ Aprobado si \ $"Imports" inter B = emptyset$ \ y endurecimiento total], fill: rgb("#f3f9f5"), width: 42mm),
    node((2, 1), align(center)[*Compuerta bloqueada* \ Reporte de símbolo \ o bandera ausente], fill: rgb("#fbf4f6"), stroke: 1pt + rgb("#881337"), width: 42mm),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[análisis], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[cumple], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 1), "->", label: text(size: 7pt)[regresión], stroke: 0.9pt + rgb("#881337"), label-side: left, label-sep: 4pt),
  )
]

=== Verificación de Invariantes

El siguiente módulo de pruebas en Python con `pytest` y `pyelftools` inspecciona directamente las secciones `.dynsym`, `.rela.plt` y las cabeceras de programa de un binario ELF despojado de símbolos. No ejecuta el binario ni depende de herramientas externas del sistema, por lo que resulta ideal para auditorías reproducibles en entornos aislados.

#code-block(
  ```python
  from pathlib import Path
  from elftools.elf.dynamic import DynamicSection
  from elftools.elf.elffile import ELFFile
  from elftools.elf.relocation import RelocationSection
  from elftools.elf.sections import SymbolTableSection

  BANNED_SYMBOLS = {"gets", "strcpy", "strcat", "sprintf", "vsprintf"}
  PF_X, DF_BIND_NOW = 0x1, 0x8
  TARGET_BIN = Path("./build/pukara_service_stripped")


  def inspect_elf_security(path: Path) -> dict:
      with path.open("rb") as fh:
          elf = ELFFile(fh)
          dynsym = elf.get_section_by_name(".dynsym")
          imported = {
              sym.name.split("@", 1)[0]
              for sym in (dynsym.iter_symbols() if isinstance(dynsym, SymbolTableSection) else [])
              if sym["st_shndx"] == "SHN_UNDEF" and sym.name
          }
          rela_plt = elf.get_section_by_name(".rela.plt")
          plt_syms = {
              dynsym.get_symbol(rel["r_info_sym"]).name.split("@", 1)[0]
              for rel in (rela_plt.iter_relocations() if isinstance(rela_plt, RelocationSection) else [])
              if isinstance(dynsym, SymbolTableSection) and dynsym.get_symbol(rel["r_info_sym"]).name
          }
          segs = list(elf.iter_segments())
          has_relro = any(s["p_type"] == "PT_GNU_RELRO" for s in segs)
          nx_ok = all((s["p_flags"] & PF_X) == 0 for s in segs if s["p_type"] == "PT_GNU_STACK")
          bind_now = any(
              tag.entry.d_tag == "DT_BIND_NOW"
              or (tag.entry.d_tag == "DT_FLAGS" and bool(tag.entry.d_val & DF_BIND_NOW))
              for sec in elf.iter_sections() if isinstance(sec, DynamicSection)
              for tag in sec.iter_tags()
          )
          return {
              "is_pie": elf.header["e_type"] == "ET_DYN",
              "full_relro": has_relro and bind_now,
              "nx": nx_ok,
              "banned_found": sorted((imported | plt_syms) & BANNED_SYMBOLS),
          }


  def test_stripped_elf_hardening_and_symbols() -> None:
      report = inspect_elf_security(TARGET_BIN)
      assert report["banned_found"] == [], f"Símbolos prohibidos: {report['banned_found']}"
      assert report["is_pie"], "El binario debe compilarse como PIE (-fPIE -pie)"
      assert report["full_relro"], "Falta Full RELRO (-Wl,-z,relro,-z,now)"
      assert report["nx"], "El segmento PT_GNU_STACK no debe ser ejecutable"
  ```,
  lang: "python",
  title: "test_elf_audit.py — Auditoría estática de .dynsym, .plt y endurecimiento ELF",
)

=== Remediación

La remediación aborda simultáneamente el código fuente y la cadena de compilación: se sustituyen `strcpy` y `sprintf` por `snprintf` con verificación explícita de truncamiento y se fijan las banderas obligatorias de endurecimiento del compilador y del enlazador en `Makefile`, manteniendo la verificación ELF como requisito bloqueante tras `strip --strip-all`.

#code-block(
  ```diff
  --- a/audit_tag.c
  +++ b/audit_tag.c
  @@ -1,10 +1,16 @@
  +#include <stddef.h>
   #include <stdio.h>
  -#include <string.h>
   
  -void format_audit_tag(char *dst, const char *user, unsigned code) {
  -    char prefix[32];
  -    /* Defecto: strcpy y sprintf sin cota explícita de destino */
  -    strcpy(prefix, user);
  -    sprintf(dst, "%s:%u", prefix, code);
  +int format_audit_tag(char *dst, size_t dst_cap, const char *user, unsigned code) {
  +    if (dst == NULL || dst_cap == 0 || user == NULL) {
  +        return -1;
  +    }
  +    int written = snprintf(dst, dst_cap, "%.31s:%u", user, code);
  +    if (written < 0 || (size_t)written >= dst_cap) {
  +        dst[0] = '\0';
  +        return -1;
  +    }
  +    return 0;
   }
  --- a/Makefile
  +++ b/Makefile
  @@ -1,4 +1,9 @@
  -CFLAGS  = -O2 -Wall
  -LDFLAGS =
  +CFLAGS  = -std=c23 -O2 -Wall -Wextra -Werror \
  +          -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=3
  +LDFLAGS = -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
   
   pukara_service_stripped: audit_tag.c main.c
   	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)
  -	strip -s $@
  +	strip --strip-all $@
  +	pytest -q test_elf_audit.py
  ```,
  lang: "diff",
  title: "Parche defensivo: sustitución por snprintf acotado y endurecimiento ELF en Makefile",
)

#callout(kind: "morado", title: "Auditoría Continua de Artefactos ELF sin Símbolos")[
  Al activar `-D_FORTIFY_SOURCE=3` con optimización (`-O2`), `glibc` redirige automáticamente llamadas con tamaños deducibles en tiempo de compilación hacia variantes verificadas como `__snprintf_chk` o `__memcpy_chk` visibles en `.dynsym`. Incorporar el inspector de Python sobre el artefacto ya procesado con `strip --strip-all` convierte la política de seguridad de memoria en una invariante auditable de extremo a extremo, independiente de cómo evolucione el sistema de compilación.
]
