#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "XIV",
  quechua: "Pukara",
  quechua-meaning: "Fortaleza del sistema operativo y contenedores",
  title: "Seguridad en el Núcleo Linux",
  summary: "Modelo formal de privilegios del kernel Linux, fronteras de confianza en identidades POSIX, capacidades granulares, políticas deterministas de delegación y arquitectura defensiva de aislamiento para contenedores y servicios de datos.",
  accent: rgb("#1e3a8a"),
)

== Modelo de Privilegios del Kernel Linux

En la tradición andina, una _pukara_ no es un muro aislado, sino un sistema de terrazas concéntricas donde cada nivel reduce el alcance de cualquier incursión y obliga a validar el paso hacia el núcleo. En la ingeniería de sistemas Linux modernos, la seguridad operativa adopta exactamente este principio de defensa en profundidad: ningún proceso de espacio de usuario debería disponer de una transición implícita hacia el control total del núcleo, y ningún contenedor debería compartir superficies administrativas críticas con el anfitrión. Comprender las garantías y los límites exactos de cada primitiva del kernel exige abandonar las intuiciones informales sobre «ser administrador» y formular las credenciales, las capacidades y los espacios de nombres como objetos matemáticos con reglas de transición verificables.

=== Modelo Formal de Identidades POSIX y Estructura de Credenciales

En el kernel Linux, todo hilo de ejecución (`struct task_struct`) referencia una estructura inmutable de credenciales (`struct cred`) que codifica su identidad de seguridad ante las comprobaciones del sistema de archivos virtual (VFS), el subsistema de señales y el control de procesos. Para el dominio de usuarios, una tarea $p$ mantiene cuatro identificadores numéricos enteros no negativos:

$ I_"uid"(p) = ("ruid", "euid", "suid", "fsuid") in NN^4 $

donde `"ruid"` (*Real UID*) identifica al propietario real de la sesión que inició el proceso, `"euid"` (*Effective UID*) determina los privilegios evaluados en la mayoría de las llamadas al sistema y operaciones administrativas, `"suid"` (*Saved Set-User-ID*) preserva un identificador privilegiado temporalmente suspendido para permitir alternancias controladas, y `"fsuid"` (*Filesystem UID*) gobierna de forma exclusiva la resolución de permisos DAC (*Discretionary Access Control*) sobre inodos del sistema de archivos. De forma simétrica, el dominio de grupos se expresa mediante la tupla:

$ I_"gid"(p) = ("rgid", "egid", "sgid", "fsgid", G_"supp") $

siendo $G_"supp" subset.eq NN$ el conjunto finito de grupos suplementarios heredados tras la autenticación. Una operación de acceso $"op"$ sobre un objeto $o$ con propietario $u_o$, grupo $g_o$ y máscara de permisos $(r_u, w_u, x_u, r_g, w_g, x_g, r_o, w_o, x_o)$ se evalúa en el modelo DAC tradicional comprobando primero si `"fsuid" = 0` (salvo restricciones adicionales por capacidades o LSM) y, en caso contrario, evaluando secuencialmente la coincidencia de usuario, pertenencia al grupo $g_o in {"fsgid"} union G_"supp"$, y finalmente los permisos de «otros».

Un error clásico en el diseño de software privilegiado consiste en confundir la identidad real con la efectiva o asumir que una llamada al sistema preserva invariantes de aislamiento al invocar programas externos. Si un ejecutable $e$ posee el bit `S_ISUID` activado y pertenece al usuario $u_e$, la llamada `execve(2)` realiza la transición de estado de credenciales $T_"exec"$ definida por:

$ T_"exec"(I_"uid"(p), e) = cases(
  ("ruid", u_e, u_e, u_e) & "si" "S_ISUID"(e) = 1 and "nosuid"("mnt") = 0 and "no_new_privs"(p) = 0,
  ("ruid", "euid", "euid", "euid") & "en otro caso."
) $

Obsérvese la condición de guarda conjunta: basta con activar el atributo por tarea `PR_SET_NO_NEW_PRIVS` (heredable e irreversible) o montar el sistema de archivos con la opción `nosuid` para anular por completo la elevación basada en metadatos del inodo, garantizando que `"euid"' = "euid"` bajo cualquier `execve(2)`.

=== Álgebra de Conjuntos de Linux Capabilities

El modelo binario clásico de Unix (`"euid" = 0` frente a `"euid" != 0`) viola el principio de mínimo privilegio al concentrar operaciones completamente disjuntas —desde enlazar un puerto TCP inferior a 1024 hasta cargar módulos en el kernel— bajo una única identidad omnipotente. Linux descompone este monolito mediante *Linux Capabilities*, representando los privilegios como subconjuntos del universo finito de capacidades $U_"cap"$ (actualmente $|U_"cap"| >= 41$, indexadas de `0` a `CAP_LAST_CAP`).

Cada proceso $p$ mantiene cinco conjuntos de capacidades en `struct cred`: el conjunto *Permitted* ($P_"perm"$), que constituye la cota superior de capacidades que el hilo puede activar; el conjunto *Effective* ($P_"eff"$), que es el único consultado por el kernel al autorizar una llamada privilegiada; el conjunto *Inheritable* ($P_"inh"$), destinado a preservar privilegios a través de `execve(2)` cuando el binario cooperante los solicita; el conjunto *Ambient* ($P_"amb"$), que permite heredar capacidades en binarios sin atributos extendidos propios; y el conjunto *Bounding* ($P_"bset"$), que actúa como techo descendente monotónico sobre las capacidades adquiribles. Estos conjuntos satisfacen en todo instante las invariantes estructurales:

$ P_"eff" subset.eq P_"perm", quad P_"amb" subset.eq (P_"perm" inter P_"inh"), quad P_"perm" subset.eq U_"cap" $

Por su parte, un archivo ejecutable en disco puede declarar atributos extendidos en `security.capability` compuestos por tres elementos: un conjunto permitido de archivo ($F_"perm"$), un conjunto heredable de archivo ($F_"inh"$) y un bit efectivo escalar $F_"eff" in {0, 1}$. Cuando el proceso $p$ ejecuta dicho binario mediante `execve(2)` en un entorno sin `no_new_privs` ni `nosuid`, el kernel calcula los nuevos conjuntos de capacidades conforme a las ecuaciones exactas de transición:

$ P'_"amb" = cases(emptyset & "si" "S_ISUID"(e) = 1 or "S_ISGID"(e) = 1 or F_"perm" != emptyset or F_"inh" != emptyset, P_"amb" & "en otro caso") $

$ P'_"perm" = (P_"inh" inter F_"inh") union (F_"perm" inter P_"bset") union P'_"amb" $

$ P'_"eff" = cases(P'_"perm" & "si" F_"eff" = 1, P'_"amb" & "si" F_"eff" = 0) $

$ P'_"inh" = P_"inh", quad P'_"bset" = P_"bset" $

Esta formulación revela una propiedad defensiva crítica: si un contenedor o servicio inicializa $P_"bset" = emptyset$ y descarta todas las capacidades heredables y ambientales ($P_"inh" = P_"amb" = emptyset$), entonces para cualquier binario $e$ del sistema de archivos se cumple $P'_"perm" = emptyset$ y $P'_"eff" = emptyset$, independientemente de los atributos `security.capability` que residan en disco.

=== Primitivas de Aislamiento de Contenedores en el Kernel

Un contenedor Linux no es una máquina virtual con hipervisor de hardware, sino un conjunto de procesos ordinarios del anfitrión confinados mediante cuatro subsistemas ortogonales del kernel:

1. *Namespaces (Espacios de Nombres)*: particionan recursos globales del kernel en instancias aisladas. Un proceso pertenece a un vector de espacios de nombres $N(p) = (N_"mnt", N_"pid", N_"net", N_"ipc", N_"uts", N_"user", N_"cgroup", N_"time")$. Cada recurso visible pertenece únicamente a la proyección de su espacio de nombres, excepto cuando se comparte deliberadamente el espacio de nombres del anfitrión o se montan sockets administrativos.
2. *Control Groups v2 (`cgroups v2`)*: estructuran los procesos en una jerarquía unificada de árbol que impone cuotas estrictas de CPU, memoria, E/S de bloque y número máximo de procesos (`pids.max`), mitigando agotamiento de recursos y fugas de rendimiento entre inquilinos.
3. *Seccomp-BPF*: adjunta un programa de filtro de paquetes de Berkeley (eBPF clásico en modo filtro) sobre el punto de entrada de llamadas al sistema. Dado un vector de invocación $(s_"nr", "arch", a_0, dots, a_5)$, el filtro evalúa una función determinista hacia el conjunto de veredictos `{"ALLOW", "ERRNO", "KILL_PROCESS", "LOG"}`, reduciendo la superficie de ataque del kernel de más de 350 llamadas al sistema a unas decenas estrictamente necesarias.
4. *Módulos de Seguridad de Linux (LSM)*: subsistemas como *AppArmor* y *SELinux* aplican Control de Acceso Obligatorio (MAC) ortogonal a DAC y a las capacidades, impidiendo accesos no autorizados sobre `/proc`, `/sys` o volúmenes incluso si el proceso opera con `"euid" = 0` dentro del contenedor.

#diagram-frame(caption: [Capas concéntricas de mediación de privilegios y aislamiento en el kernel Linux (*arquitectura Pukara*).])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Proceso de Usuario* \ `task_struct` \ (`ruid`, `euid`, `P_eff`)], stroke: 0.9pt + rgb("#005F73"), fill: rgb("#E0F2F1"), corner-radius: 4pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[`syscall`], label-side: top, label-sep: 4pt),
    node((1, 0), [*Frontera de Entrada* \ `seccomp-bpf` \ `no_new_privs`], stroke: 0.9pt + rgb("#CA6702"), fill: rgb("#FFF3E0"), corner-radius: 4pt, inset: 7pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[autorizado], label-side: top, label-sep: 4pt),
    node((2, 0), [*Mediación MAC / Cap* \ `LSM` (*AppArmor* / *SELinux*) \ Verificación `P_eff`], stroke: 0.9pt + rgb("#9B2226"), fill: rgb("#FCE8E6"), corner-radius: 4pt, inset: 7pt),
    edge((2, 0), (2, 1), "->", label: text(size: 7pt)[proyección], label-side: right, label-sep: 4pt),
    node((2, 1), [*Namespaces* \ `user`, `mnt`, `pid`, `net` \ Vista aislada], stroke: 0.9pt + rgb("#0A9396"), fill: rgb("#E8F5E9"), corner-radius: 4pt, inset: 7pt),
    edge((1, 0), (1, 1), "->", label: text(size: 7pt)[cuotas], label-side: right, label-sep: 4pt),
    node((1, 1), [*cgroups v2* \ `cpu`, `memory`, `pids` \ Límites de recursos], stroke: 0.9pt + rgb("#5C4D7D"), fill: rgb("#F3E5F5"), corner-radius: 4pt, inset: 7pt),
    edge((0, 0), (0, 1), "--", label: text(size: 7pt)[herencia], label-side: left, label-sep: 4pt),
    node((0, 1), [*Invariante `cred`* \ `P_eff <= P_perm` \ `P_bset` monotónico], stroke: 0.9pt + rgb("#005F73"), fill: rgb("#EDF6F9"), corner-radius: 4pt, inset: 7pt),
  )
]

La tabla siguiente sintetiza el dominio de protección y las fronteras estructurales de cada primitiva analizada en este capítulo.

#table(
  columns: (auto, auto, 1fr, 1fr),
  inset: 6pt,
  align: (left, left, left, left),
  stroke: 0.5pt + rgb("#CBD5E1"),
  fill: (_, row) => if row == 0 { rgb("#005F73") } else if calc.odd(row) { rgb("#F8FAFC") } else { white },
  table.header(
    text(fill: white, weight: "bold")[Primitiva],
    text(fill: white, weight: "bold")[Capa del Kernel],
    text(fill: white, weight: "bold")[Garantía Defensiva],
    text(fill: white, weight: "bold")[Límite Estructural],
  ),
  [*Identidades POSIX*], [`struct cred` / VFS], [Separa propiedad de archivos y ejecución por usuario/grupo.], [Modelo grueso: `"euid" = 0` concentra privilegios heterogéneos.],
  [*Capabilities*], [`kernel/capability.c`], [Particiona privilegios de administrador en bits independientes.], [Capacidades amplias (`CAP_SYS_ADMIN`) son funcionalmente equivalentes a `root`.],
  [*Namespaces*], [`kernel/nsproxy.c`], [Aísla visibilidad de procesos, red, montajes y UIDs (`userns`).], [No filtra la interfaz de llamadas al sistema ni limita consumo de CPU/RAM.],
  [*cgroups v2*], [`kernel/cgroup/`], [Impone cotas jerárquicas de memoria, CPU, E/S y tareas.], [No restringe permisos lógicos ni aislamiento de objetos del kernel.],
  [*Seccomp-BPF*], [`kernel/seccomp.c`], [Reduce la superficie de llamadas al sistema invocables.], [No inspecciona punteros en memoria de usuario sujetos a condiciones TOCTOU.],
  [*LSM (MAC)*], [`security/`], [Aplica políticas obligatorias ortogonales a DAC y `UID 0`.], [Requiere perfiles mantenidos con precisión para evitar políticas permisivas.],
)

#callout(kind: "azul", title: "Invariante Arquitectónica de Pukara")[
  La seguridad de un sistema Linux no depende de una única barrera, sino de la intersección de invariantes verificables: identidades mínimas sin elevación implícita (`no_new_privs`), conjuntos de capacidades reducidos al mínimo operativo, delegación determinista sin expansión de intérprete, y aislamiento estricto entre planos de control y de datos en entornos contenerizados.
]

== Identidades POSIX y Enlazado Dinámico

En numerosos sistemas de producción heredados persisten binarios auxiliares compilados en C con el bit `S_ISUID` habilitado para ejecutar tareas acotadas de mantenimiento —como respaldo de registros, rotación de archivos o diagnóstico de red— en nombre de operadores sin privilegios. Aunque la intención original suele ser restringir al operador a una única operación predefinida, el acoplamiento entre las identidades POSIX, la resolución dinámica de rutas mediante `$PATH` y el comportamiento del enlazador dinámico `ld.so` convierte cualquier invocación no determinista en una ruptura directa de la frontera de confianza.

=== Fundamento Teórico

Cuando un usuario no privilegiado ($"ruid" = u != 0$) ejecuta un binario $e$ propiedad de `root` con el bit `S_ISUID` activo, el kernel establece el vector de credenciales inicial en $I_"uid"(p) = (u, 0, 0, 0)$ y escribe la entrada `AT_SECURE = 1` en el vector auxiliar ELF (*Auxiliary Vector*, `getauxval(AT_SECURE)`). La condición formal bajo la cual el kernel activa el modo de ejecución segura en el enlazador dinámico se expresa como:

$ "AT_SECURE"(p) = 1 <==> ("ruid" != "euid") or ("rgid" != "egid") or (P'_"perm" != emptyset and "elevated"(p)) $

Bajo `"AT_SECURE" = 1`, el cargador dinámico `ld.so` aplica una función de saneamiento $S_"ld"$ sobre el entorno heredado $E_"in" subset.eq Sigma^* times Sigma^*$, descartando de forma incondicional variables críticas de carga de bibliotecas como `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `GCONV_PATH` y `ORIGIN` antes de transferir el control a `main()`:

$ E_"safe" = S_"ld"(E_"in") = { (k, v) in E_"in" | k in.not K_"ld_danger" } $

Sin embargo, esta protección se colapsa en dos situaciones arquitectónicas frecuentes:

1. *Resolución no determinista mediante `$PATH`*: la función `system(3)` (y variantes como `popen(3)` o `execvp(3)`) delega el comando a `/bin/sh -c`, el cual resuelve nombres de ejecutables sin barra inicial evaluando secuencialmente los directorios $D = (d_1, d_2, dots, d_m)$ codificados en `$PATH`. La función de resolución de ejecutable $R(D, "cmd")$ selecciona el primer índice mínimo:

$ R(D, "cmd") = d_k "/" "cmd", quad k = min { i in {1, dots, m} | "exec_ok"(d_i "/" "cmd") = 1 } $

Dado que `ld.so` *no* elimina `$PATH` bajo `AT_SECURE = 1`, cualquier prefijo $d_j$ controlable por el llamador con $j < k$ sustituye el binario esperado antes de alcanzar `/usr/bin` o `/bin`.

2. *Anulación inadvertida de `AT_SECURE` en procesos hijos*: si el binario C invoca explícitamente `setuid(0)` antes de bifurcar un subproceso, la transición de credenciales iguala las tres identidades a cero: $I_"uid"(p') = (0, 0, 0, 0)$. Al invocar posteriormente `execve(2)` sobre un subproceso, el kernel verifica `"ruid" = "euid" = 0` y fija `"AT_SECURE" = 0` en el proceso hijo. Como consecuencia, si el proceso padre no depuró explícitamente el arreglo `envp`, el entorno heredado vuelve a ser interpretado sin las salvaguardas del enlazador dinámico.

=== Fronteras de Confianza

Una frontera de confianza sólida para un binario auxiliar privilegiado exige tratar todo dato proveniente del proceso invocador —argumentos `argv`, variables de entorno `environ`, descriptores de archivo heredados y directorio de trabajo actual (`cwd`)— como entrada no confiable perteneciente a un dominio de menor privilegio.

#diagram-frame(caption: [Frontera de confianza en un binario C con transición POSIX: aislamiento entre entorno heredado y ejecución determinista.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Dominio Operador* \ `ruid = 1000` \ `argv`, `$PATH`, `LD_*`], stroke: 0.9pt + rgb("#CA6702"), fill: rgb("#FFF3E0"), corner-radius: 4pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[`execve` +\ `AT_SECURE`], label-side: top, label-sep: 4pt),
    node((1, 0), [*Wrapper C Endurecido* \ Valida `argv` (lista blanca) \ Descarta `environ` \ Cierra FDs `>= 3`], stroke: 0.9pt + rgb("#005F73"), fill: rgb("#E0F2F1"), corner-radius: 4pt, inset: 7pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[`execve`\ absoluto], label-side: top, label-sep: 4pt),
    node((2, 0), [*Binario Objetivo* \ `/usr/bin/tar` \ `envp` mínimo y fijo \ Sin subshell `/bin/sh`], stroke: 0.9pt + rgb("#0A9396"), fill: rgb("#E8F5E9"), corner-radius: 4pt, inset: 7pt),
    edge((1, 0), (1, 1), "--", label: text(size: 7pt)[invariante], label-side: right, label-sep: 4pt),
    node((1, 1), [*Saneamiento Activo* \ `PATH=/usr/sbin:/usr/bin` \ `LC_ALL=C` \ `setresuid` al terminar], stroke: 0.9pt + rgb("#5C4D7D"), fill: rgb("#F3E5F5"), corner-radius: 4pt, inset: 7pt),
  )
]

El diagrama evidencia el principio central de diseño: el intérprete de comandos `/bin/sh` queda completamente excluido de la cadena de invocación. El programa padre construye un vector de argumentos `argv[]` de longitud y estructura fijas, suministra un vector de entorno `envp[]` generado desde cero con constantes inmutables y transfiere la ejecución directamente mediante `execve(2)` usando una ruta canónica absoluta en un directorio propiedad de `root`.

=== Diagnóstico del Defecto

El siguiente fragmento en C ilustra este antipatrón: un utilitario de archivado de registros que eleva su identidad real con `setuid(0)` y delega la ejecución a `system(3)` con un nombre de binario relativo y concatenación de cadenas sin validación.

#code-block(
  title: "Antipatrón C en binario auxiliar privilegiado",
  lang: "c",
  ```c
  /* log_archiver.c - Implementacion insegura para analisis de causa raiz */
  #include <stdio.h>
  #include <stdlib.h>
  #include <unistd.h>

  int main(int argc, char *argv[]) {
      char cmd[256];
      if (argc != 2) {
          fprintf(stderr, "Uso: %s <etiqueta>\n", argv[0]);
          return 1;
      }

      /* ANTIPATRON 1: igualar RUID=EUID=0 desactiva AT_SECURE en hijos */
      if (setuid(0) != 0) {
          perror("setuid");
          return 1;
      }

      /* ANTIPATRON 2: system() invoca /bin/sh, confia en $PATH y permite
         inyeccion de metacaracteres en argv[1] */
      snprintf(cmd, sizeof(cmd),
               "tar -czf /var/backups/app-%s.tar.gz /var/log/app",
               argv[1]);
      return system(cmd);
  }
  ```
)

Las causas raíz son tres y actúan de forma sinérgica: (1) el uso de `system(3)` introduce un analizador léxico de shell (`/bin/sh`) sensible a metacaracteres y a la resolución relativa de `tar` mediante `$PATH`; (2) `setuid(0)` elimina la asimetría `RUID != EUID`, suprimiendo el filtro `AT_SECURE` en procesos descendientes si no se limpia `environ`; y (3) `argv[1]` se interpola sin restringir su alfabeto a identificadores alfanuméricos seguros, abriendo también recorridos de ruta (`..`).

Para detectar sistemáticamente este antipatrón durante la integración continua, se implementa una batería de verificación defensiva con `pytest` que combina inspección estática del código fuente y comprobación de invariantes sobre binarios compilados en el sistema de archivos.

#code-block(
  title: "Auditoría defensiva de binarios C y políticas de ejecución (pytest)",
  lang: "python",
  ```python
  import re
  import stat
  from pathlib import Path
  import pytest

  SOURCE_PATH = Path("src/log_archiver.c")
  FORBIDDEN_APIS = (
      r"\bsystem\s*\(",
      r"\bpopen\s*\(",
      r"\bexecvp\s*\(",
      r"\bexeclp\s*\(",
      r"\bexecvpe\s*\(",
  )

  def test_no_shell_or_path_dependent_exec_apis():
      source = SOURCE_PATH.read_text(encoding="utf-8")
      for pattern in FORBIDDEN_APIS:
          assert re.search(pattern, source) is None, (
              f"API no determinista detectada en codigo privilegiado: {pattern}"
          )

  def test_uses_execve_with_absolute_binary_path():
      source = SOURCE_PATH.read_text(encoding="utf-8")
      assert re.search(r'\bexecve\s*\(\s*"/usr/bin/tar"', source) is not None, (
          "El binario debe invocar execve() con ruta canonica absoluta"
      )
      assert "clean_envp" in source, (
          "Debe construirse un vector envp minimo y determinista"
      )

  def test_no_unconditional_root_ruid_promotion():
      source = SOURCE_PATH.read_text(encoding="utf-8")
      assert re.search(r"\bsetuid\s*\(\s*0\s*\)", source) is None, (
          "Evite setuid(0): mantiene la asimetria AT_SECURE o descarte privilegios"
      )

  @pytest.mark.parametrize("binary", [Path("/usr/local/sbin/log_archiver")])
  def test_installed_binary_permissions_if_present(binary: Path):
      if not binary.exists():
          pytest.skip("Binario no desplegado en entorno de CI")
      st = binary.stat()
      assert st.st_uid == 0, "El binario debe pertenecer a root"
      assert not (st.st_mode & stat.S_IWGRP), "No debe ser escribible por grupo"
      assert not (st.st_mode & stat.S_IWOTH), "No debe ser escribible por otros"
  ```
)

#callout(kind: "naranja", title: "Trampa Sutil de setuid(0) y AT_SECURE")[
  Muchos desarrolladores invocan `setuid(0)` dentro de un binario `S_ISUID` creyendo que «normaliza» la identidad del proceso. En realidad, al igualar `"ruid" = "euid" = 0`, el kernel deja de considerar la ejecución como una transición de privilegios en los hijos futuros (`AT_SECURE = 0`). Si un proceso necesita operar con privilegios temporales, la práctica segura es conservar la asimetría o, preferiblemente, eliminar `S_ISUID` por completo delegando la tarea a un servicio `systemd` aislado con socket Unix.
]

=== Remediación

La remediación completa reemplaza la invocación indirecta por una llamada directa a `fork(2)` y `execve(2)` apuntando a `/usr/bin/tar`, impone una lista blanca estricta sobre el parámetro `etiqueta` (solo `[A-Za-z0-9_-]` con longitud acotada), construye un vector `clean_envp` inmutable sin variables heredadas y fuerza el uso de `--` para impedir que los argumentos sean interpretados como opciones de `tar`.

#code-block(
  title: "Parche defensivo para log_archiver.c (ejecución determinista y saneamiento)",
  lang: "diff",
  ```diff
  --- a/src/log_archiver.c
  +++ b/src/log_archiver.c
  @@ -1,24 +1,68 @@
   #include <stdio.h>
   #include <stdlib.h>
  +#include <ctype.h>
  +#include <errno.h>
  +#include <string.h>
  +#include <sys/types.h>
  +#include <sys/wait.h>
   #include <unistd.h>
  +
  +static int is_valid_label(const char *s) {
  +    size_t len = strlen(s);
  +    if (len == 0 || len > 32) {
  +        return 0;
  +    }
  +    for (size_t i = 0; i < len; i++) {
  +        unsigned char c = (unsigned char)s[i];
  +        if (!(isalnum(c) || c == '_' || c == '-')) {
  +            return 0;
  +        }
  +    }
  +    return 1;
  +}
  +
   int main(int argc, char *argv[]) {
  -    char cmd[256];
  +    char archive_path[128];
       if (argc != 2) {
           fprintf(stderr, "Uso: %s <etiqueta>\n", argv[0]);
           return 1;
       }
  -
  -    /* ANTIPATRON 1: igualar RUID=EUID=0 desactiva AT_SECURE en hijos */
  -    if (setuid(0) != 0) {
  -        perror("setuid");
  +    if (!is_valid_label(argv[1])) {
  +        fprintf(stderr, "Error: etiqueta invalida (solo [A-Za-z0-9_-], max 32)\n");
           return 1;
       }
  -
  -    /* ANTIPATRON 2: system() invoca /bin/sh, confia en $PATH y permite
  -       inyeccion de metacaracteres en argv[1] */
  -    snprintf(cmd, sizeof(cmd),
  -             "tar -czf /var/backups/app-%s.tar.gz /var/log/app",
  -             argv[1]);
  -    return system(cmd);
  +    int written = snprintf(archive_path, sizeof(archive_path),
  +                           "/var/backups/app-%s.tar.gz", argv[1]);
  +    if (written < 0 || (size_t)written >= sizeof(archive_path)) {
  +        return 1;
  +    }
  +
  +    /* Entorno determinista: elimina $PATH heredado y cualquier variable LD_* */
  +    char *const clean_envp[] = {
  +        "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
  +        "LC_ALL=C",
  +        "TZ=UTC",
  +        NULL
  +    };
  +    char *const tar_argv[] = {
  +        "/usr/bin/tar", "-czf", archive_path, "--", "/var/log/app", NULL
  +    };
  +
  +    pid_t pid = fork();
  +    if (pid < 0) {
  +        perror("fork");
  +        return 1;
  +    }
  +    if (pid == 0) {
  +        execve("/usr/bin/tar", tar_argv, clean_envp);
  +        _exit(127);
  +    }
  +    int status = 0;
  +    if (waitpid(pid, &status, 0) < 0) {
  +        return 1;
  +    }
  +    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : 1;
   }
  ```
)

== Gobierno de Elevación y Tareas Programadas

La delegación controlada de tareas administrativas mediante `sudo` y la automatización periódica con `cron` constituyen dos pilares de la operación Linux diaria. Sin embargo, ambos subsistemas amplifican cualquier ambigüedad sintáctica o permiso laxo en el sistema de archivos: una política `sudoers` redactada con comodines abiertos convierte un comando acotado en una primitiva de ejecución arbitraria, y una tarea programada bajo `root` hereda la fragilidad del componente menos protegido en toda su cadena de rutas y directorios ancestros.

=== Fundamento Teórico

Una regla de autorización en `/etc/sudoers` o `/etc/sudoers.d/*` puede formalizarse como una quíntupla de control de acceso:

$ rho = (u, h, r_"target", c_"bin", A_"pattern") $

donde $u$ es el sujeto autorizado, $h$ el conjunto de anfitriones, $r_"target"$ la identidad destino (`Runas`), $c_"bin"$ la ruta absoluta del ejecutable y $A_"pattern"$ el patrón de coincidencia sobre la cadena de argumentos. El lenguaje de invocaciones aceptadas por la regla es el conjunto $L(rho) subset.eq Sigma^*$. Cuando $A_"pattern"$ omite argumentos o emplea el comodín globbing `*` sin acotación, la cardinalidad del lenguaje diverge ($|L(rho)| = infinity$) e incluye argumentos con significado semántico no previsto (como banderas de ejecución de subprocesos, lectura de archivos arbitrarios o recorrido `..`). Para que una política sea *determinista*, el conjunto de argumentos permitidos debe ser finito y explícitamente enumerado (o vacío mediante `""`):

$ "Determinista"(rho) <==> |L(rho)| < infinity and forall w in L(rho), "metachar"(w) = 0 $

Un segundo eje formal concierne a la transitividad de ejecución (`execve(2)`). Muchos utilitarios legítimos de lectura o paginación —editores, paginadores, intérpretes o herramientas de diagnóstico— incorporan funciones internas para invocar comandos secundarios. La etiqueta `NOEXEC` de `sudo` carga una biblioteca de interposición (`sudo_noexec.so` mediante `LD_PRELOAD`) que reemplaza la familia `execve` por retornos con `EACCES`, imponiendo la clausura de profundidad de proceso igual a uno:

$ "depth"(p_"sudo") = 1 <==> "child_exec"(p_"sudo") = emptyset $

Por su parte, la integridad de una tarea programada `cron` ejecutada con identidad $u_"cron" = 0$ sobre un guion $f$ ubicado en la ruta canónica $d_0 "/" d_1 "/" dots "/" d_k "/" f$ depende de la integridad conjunta de toda la cadena de ancestros $"Anc"(f) = {d_0, d_1, dots, d_k, f}$. Sea $W(x)$ el conjunto de identidades con permiso de escritura sobre el inodo $x$. El invariante de custodia para `cron` exige:

$ forall x in "Anc"(f), quad W(x) subset.eq {0} and "owner"(x) = 0 $

Si existe un único directorio intermedio $d_j in "Anc"(f)$ tal que un usuario no privilegiado $u in W(d_j)$ con $u != 0$, dicho usuario puede reemplazar atómicamente el enlace de directorio $f$ mediante `rename(2)` incluso cuando el archivo $f$ en sí mismo exhibe permisos restrictivos `0644` propiedad de `root`.

=== Fronteras de Confianza

El diseño seguro separa estrictamente las reglas de delegación en archivos modulares validados con `visudo -cf`, impone saneamiento obligatorio del entorno (`env_reset`, `secure_path`), aplica `NOEXEC` a toda herramienta susceptible de invocar subprocesos y aloja los guiones de `cron` exclusivamente bajo jerarquías inmutables propiedad de `root` (como `/usr/local/sbin`).

#diagram-frame(caption: [Frontera de control determinista en delegación `sudo` y automatización `crond`.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Operador / Planificador* \ Usuario `ops` \ o demonio `crond`], stroke: 0.9pt + rgb("#CA6702"), fill: rgb("#FFF3E0"), corner-radius: 4pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[solicitud], label-side: top, label-sep: 4pt),
    node((1, 0), [*Motor de Política* \ `env_reset` + `secure_path` \ Lista blanca exacta \ Etiqueta `NOEXEC`], stroke: 0.9pt + rgb("#005F73"), fill: rgb("#E0F2F1"), corner-radius: 4pt, inset: 7pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[autorizado], label-side: top, label-sep: 4pt),
    node((2, 0), [*Operación Acotada* \ Binario en `/usr/local/sbin` \ `0750 root:root` \ Profundidad `exec = 1`], stroke: 0.9pt + rgb("#0A9396"), fill: rgb("#E8F5E9"), corner-radius: 4pt, inset: 7pt),
    edge((1, 0), (1, 1), "--", label: text(size: 7pt)[verificación], label-side: right, label-sep: 4pt),
    node((1, 1), [*Cadena de Custodia* \ `Anc(f)` solo escribible \ por `uid = 0` \ Sin `$PATH` relativo], stroke: 0.9pt + rgb("#9B2226"), fill: rgb("#FCE8E6"), corner-radius: 4pt, inset: 7pt),
  )
]

=== Diagnóstico del Defecto

En el siguiente escenario de auditoría, dos errores de configuración coexisten en el sistema: una regla en `/etc/sudoers.d/ops-backup` que conserva `LD_PRELOAD` vía `env_keep` y delega un comando con comodines sin `NOEXEC`, y una entrada `/etc/cron.d/maintenance` que carece de `PATH` explícito e invoca un guion almacenado en un directorio escribible por operadores locales.

#code-block(
  title: "Antipatrones en políticas sudoers y tareas programadas cron",
  lang: "bash",
  ```bash
  # --- /etc/sudoers.d/ops-backup (INSEGURO: para analisis de causa raiz) ---
  Defaults env_keep += "LD_PRELOAD PYTHONPATH"
  # Comodin abierto sin NOEXEC y permisividad sobre rutas arbitrarias
  ops ALL=(root) NOPASSWD: /usr/bin/less /var/log/app/*, /usr/bin/rsync *

  # --- /etc/cron.d/maintenance (INSEGURO: sin PATH seguro y ruta manipulable) ---
  SHELL=/bin/sh
  # Invocacion relativa sin ruta absoluta y guion en directorio escribible (/opt/scripts)
  */15 * * * * root cleanup_logs.sh && /opt/scripts/rotate.sh
  ```
)

El análisis de causa raíz identifica cuatro rupturas concretas de las invariantes matemáticas: (1) `env_keep += "LD_PRELOAD PYTHONPATH"` deshabilita la barrera de saneamiento de entorno que `sudo` aplica por defecto; (2) delegar `/usr/bin/less` sin `NOEXEC` permite invocar subprocesos interactivos desde el paginador; (3) el comodín `*` en `/usr/bin/rsync *` abre opciones de ejecución arbitraria de comandos externos del propio `rsync`; y (4) la entrada `cron` confía en un `$PATH` no acotado para `cleanup_logs.sh` y ejecuta `/opt/scripts/rotate.sh` sin garantizar que todos los ancestros pertenezcan exclusivamente a `root` con bits de escritura desactivados para grupo y otros.

El siguiente verificador defensivo en Python audita tanto las reglas de `sudoers` como la cadena completa de ancestros de cualquier tarea programada en `cron`.

#code-block(
  title: "Verificador declarativo de políticas sudoers y custodia de cron (pytest)",
  lang: "python",
  ```python
  import re
  import stat
  from pathlib import Path
  import pytest

  DANGEROUS_ENV_VARS = {"LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "PERL5OPT"}
  INTERACTIVE_BINARIES = ("/usr/bin/less", "/usr/bin/more", "/usr/bin/vim", "/usr/bin/vi")

  def parse_sudoers_lines(path: Path) -> list[str]:
      return [
          line.strip()
          for line in path.read_text(encoding="utf-8").splitlines()
          if line.strip() and not line.strip().startswith("#")
      ]

  def test_sudoers_policy_is_deterministic():
      lines = parse_sudoers_lines(Path("configs/sudoers.d/ops-backup"))
      assert any("env_reset" in ln for ln in lines), "Falta Defaults env_reset"
      assert any("secure_path=" in ln for ln in lines), "Falta Defaults secure_path"
      for ln in lines:
          for var in DANGEROUS_ENV_VARS:
              assert not re.search(rf"env_keep.*\b{var}\b", ln), (
                  f"Variable critica conservada en sudoers: {var}"
              )
          if "ALL=" in ln:
              assert "*" not in ln, f"Comodin no determinista en regla sudoers: {ln}"
              for tool in INTERACTIVE_BINARIES:
                  if tool in ln:
                      assert "NOEXEC:" in ln, f"Falta etiqueta NOEXEC para {tool}"

  def assert_root_only_ancestry(target: Path) -> None:
      for node in [target, *target.parents]:
          st = node.stat()
          assert st.st_uid == 0, f"Propietario no root en cadena de custodia: {node}"
          assert not (st.st_mode & stat.S_IWOTH), f"Escritura para otros en: {node}"
          if node == target:
              assert not (st.st_mode & stat.S_IWGRP), f"Escritura de grupo en: {node}"

  def test_crontab_uses_absolute_paths_and_safe_path():
      cron_file = Path("configs/cron.d/maintenance")
      text = cron_file.read_text(encoding="utf-8")
      assert "PATH=/usr/sbin:/usr/bin:/sbin:/bin" in text, "Falta PATH explicito"
      for line in text.splitlines():
          s = line.strip()
          if not s or s.startswith("#") or "=" in s.split()[0]:
              continue
          cmd_tokens = s.split()[6:]
          assert cmd_tokens[0].startswith("/"), (
              f"Comando cron con ruta relativa prohibida: {cmd_tokens[0]}"
          )
  ```
)

#callout(kind: "rojo", title: "Transitividad de Permisos en Directorios Padre")[
  En sistemas POSIX, el permiso para desvincular (`unlink`) o renombrar (`rename`) un archivo no depende de los bits del archivo, sino exclusivamente del permiso de escritura (`w`) sobre el directorio contenedor (salvo cuando el *sticky bit* `S_ISVTX` está activo y el atacante no es propietario del archivo). Por ello, toda auditoría de `cron`, `systemd` o `sudoers` debe validar recursivamente cada directorio desde `/` hasta el ejecutable final.
]

=== Remediación

La solución endurecida aplica `Defaults env_reset`, `Defaults secure_path`, `Defaults use_pty`, encapsula las operaciones de respaldo y limpieza dentro de guiones dedicados en `/usr/local/sbin` con permisos `0750` propiedad de `root:root` y elimina por completo la delegación de herramientas interactivas o argumentos con comodines.

#code-block(
  title: "Parche defensivo para sudoers.d/ops-backup y cron.d/maintenance",
  lang: "diff",
  ```diff
  --- a/configs/sudoers.d/ops-backup
  +++ b/configs/sudoers.d/ops-backup
  @@ -1,3 +1,6 @@
  -Defaults env_keep += "LD_PRELOAD PYTHONPATH"
  -# Comodin abierto sin NOEXEC y permisividad sobre rutas arbitrarias
  -ops ALL=(root) NOPASSWD: /usr/bin/less /var/log/app/*, /usr/bin/rsync *
  +Defaults env_reset
  +Defaults use_pty
  +Defaults secure_path="/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"
  +
  +# Regla determinista: wrapper fijo sin argumentos variables y con NOEXEC
  +ops ALL=(root) NOEXEC: /usr/local/sbin/ops-sync-backup ""

  --- a/configs/cron.d/maintenance
  +++ b/configs/cron.d/maintenance
  @@ -1,3 +1,5 @@
   SHELL=/bin/sh
  -# Invocacion relativa sin ruta absoluta y guion en directorio escribible (/opt/scripts)
  -*/15 * * * * root cleanup_logs.sh && /opt/scripts/rotate.sh
  +PATH=/usr/sbin:/usr/bin:/sbin:/bin
  +
  +# Rutas absolutas bajo /usr/local/sbin (0750 root:root, cadena Anc(f) inmutable)
  +*/15 * * * * root /usr/local/sbin/cleanup-logs && /usr/local/sbin/rotate-logs
  ```
)

== Particionamiento con Linux Capabilities

Aunque las *Linux Capabilities* fueron diseñadas para fragmentar el monopolio histórico de `UID 0`, su adopción acrítica suele reproducir el mismo fallo estructural bajo una interfaz diferente. Otorgar capacidades amplias a intérpretes de propósito general (como `python3`, `perl`, `node` o `tar`) o configurar servicios con conjuntos efectivos activos de forma permanente anula el aislamiento y reintroduce una equivalencia funcional con `root`.

=== Fundamento Teórico

Para razonar rigurosamente sobre el alcance real de cada capacidad, introducimos una relación de preorden de poder operativo $c_1 prec.eq c_2$ sobre el conjunto potencia $2^(U_"cap")$, indicando que todo estado de sistema alcanzable con el conjunto de capacidades $c_1$ también es alcanzable con $c_2$. Definimos la clase de equivalencia de privilegio administrativo total $[U_"cap"]_approx$ como el conjunto de capacidades individuales (o pares mínimos) que permiten a un proceso con `"euid" != 0` adquirir control completo sobre las credenciales, el sistema de archivos o la memoria del kernel:

$ C_"root_eq" = { "CAP_SYS_ADMIN", "CAP_SETUID", "CAP_DAC_OVERRIDE", "CAP_SYS_PTRACE", "CAP_SYS_MODULE", "CAP_CHOWN", "CAP_FOWNER" } $

Para cualquier capacidad $c in C_"root_eq"$ asignada de forma persistente a un intérprete $e$ de lenguaje completo en el sentido de Turing, el espacio de transiciones disponibles satisface:

$ ({c} subset.eq F_"perm"(e) and F_"eff"(e) = 1) ==> "Power"(e) approx "Power"(U_"cap") $

En contraste, un diseño defensivo basado en capacidades acotadas exige tres axiomas operativos:

1. *Exclusión de intérpretes*: ningún binario de propósito general puede portar atributos extendidos `security.capability` no vacíos: $forall e in E_"interp", F_"perm"(e) = F_"inh"(e) = emptyset$.
2. *Conjunto efectivo vacío por defecto*: incluso en binarios especializados en C o Go que requieren una capacidad acotada (como `CAP_NET_BIND_SERVICE` para enlazar el puerto TCP `443`), el programa debe iniciar con $P_"eff" = emptyset$ y $P_"perm" = {c_"min"}$, elevar $P_"eff" <- {c_"min"}$ únicamente durante la llamada crítica (`bind(2)`), y vaciar permanentemente tanto $P_"eff"$ como $P_"perm"$ inmediatamente después:

$ (P_"perm", P_"eff")_0 = ({c_"min"}, emptyset) arrow.r_"bind" ({c_"min"}, {c_"min"}) arrow.r_"drop" (emptyset, emptyset) $

3. *Reducción monotónica del conjunto Bounding*: en el gestor de servicios (`systemd` o tiempo de ejecución OCI), todo proceso debe recibir una cota estricta $P_"bset" = C_"req"$ junto con `NoNewPrivileges=yes`, asegurando que $P'_"perm" subset.eq C_"req"$ para todo descendiente futuro.

=== Fronteras de Confianza

La arquitectura recomendada distingue entre la *fase de inicialización privilegiada* (o delegación al gestor de servicios mediante *socket activation*) y la *fase de procesamiento de datos de red*, que debe ejecutarse siempre con $P_"perm" = P_"eff" = P_"bset" = emptyset$.

#diagram-frame(caption: [Ciclo de vida de privilegio mínimo con capacidades y activación por socket.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*systemd (PID 1)* \ Abre socket `:443` \ Pasa FD `3` al servicio], stroke: 0.9pt + rgb("#005F73"), fill: rgb("#E0F2F1"), corner-radius: 4pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[`execve`\ + FD], label-side: top, label-sep: 4pt),
    node((1, 0), [*Proceso Servicio* \ `DynamicUser=yes` \ `NoNewPrivileges=yes` \ `P_bset = {}`], stroke: 0.9pt + rgb("#0A9396"), fill: rgb("#E8F5E9"), corner-radius: 4pt, inset: 7pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[solo si es\ ineludible], label-side: top, label-sep: 4pt),
    node((2, 0), [*Elevación Efímera* \ `P_eff = {}` inicial \ `cap_set_proc` puntual \ Descarte `P_perm = {}`], stroke: 0.9pt + rgb("#5C4D7D"), fill: rgb("#F3E5F5"), corner-radius: 4pt, inset: 7pt),
    edge((1, 0), (1, 1), "--", label: text(size: 7pt)[garantía], label-side: right, label-sep: 4pt),
    node((1, 1), [*Invariante en Disco* \ Intérpretes sin `xattr` \ `getcap` vacío en `/usr/bin` \ Auditoría continua], stroke: 0.9pt + rgb("#CA6702"), fill: rgb("#FFF3E0"), corner-radius: 4pt, inset: 7pt),
  )
]

Cuando se emplea *socket activation* (`systemd.socket`), el servicio de aplicación ni siquiera requiere `CAP_NET_BIND_SERVICE`: `PID 1` crea y enlaza el descriptor de escucha privilegiado y lo hereda al servicio sin privilegios, manteniendo un vector de capacidades estrictamente vacío desde el primer instante de ejecución.

=== Diagnóstico del Defecto

En este caso de estudio, el equipo de despliegue intenta evitar ejecutar un agente de telemetría como `root`, pero para resolver un fallo de permisos sobre registros y puertos asigna `cap_setuid+ep` directamente sobre el binario del intérprete Python y configura la unidad de servicio con `CAP_DAC_OVERRIDE` y `CAP_SYS_ADMIN` permanentes.

#code-block(
  title: "Antipatrón de asignación de capacidades en provisión y systemd",
  lang: "yaml",
  ```yaml
  # provisioning/telemetry-hardening.yml (INSEGURO: para analisis de causa raiz)
  file_capabilities:
    # ERROR CRITICO: capacidad equivalente a root asignada a un interprete general
    - path: /usr/bin/python3.11
      capability: "cap_setuid+ep"
    - path: /usr/bin/tar
      capability: "cap_dac_read_search+ep"

  systemd_unit:
    name: telemetry-agent.service
    User: telemetry
    # ERROR: capacidades excesivas heredables y sin NoNewPrivileges
    AmbientCapabilities:
      - CAP_NET_BIND_SERVICE
      - CAP_DAC_OVERRIDE
      - CAP_SYS_ADMIN
    CapabilityBoundingSet:
      - CAP_NET_BIND_SERVICE
      - CAP_DAC_OVERRIDE
      - CAP_SYS_ADMIN
    NoNewPrivileges: false
  ```
)

El análisis revela tres defectos críticos: (1) otorgar `cap_setuid+ep` sobre `/usr/bin/python3.11` convierte cualquier invocación local del intérprete por cualquier usuario del sistema en una transición directa hacia `UID 0`, ya que $F_"eff" = 1$ activa `CAP_SETUID` automáticamente al ejecutar el archivo; (2) asignar `cap_dac_read_search+ep` a `/usr/bin/tar` elude los controles de lectura DAC sobre todo el sistema de archivos (incluyendo `/etc/shadow` o claves privadas); y (3) otorgar `CAP_SYS_ADMIN` y `CAP_DAC_OVERRIDE` vía `AmbientCapabilities` en la unidad `systemd` anula la separación de privilegios del usuario `telemetry`.

La siguiente prueba unitaria con `pytest` codifica la política de auditoría sobre manifiestos y sobre la salida de inspección de atributos extendidos del sistema.

#code-block(
  title: "Auditoría declarativa de Linux Capabilities y unidades systemd (pytest)",
  lang: "python",
  ```python
  from pathlib import Path
  import yaml

  ROOT_EQUIVALENT_CAPS = {
      "CAP_SYS_ADMIN",
      "CAP_SETUID",
      "CAP_SETGID",
      "CAP_DAC_OVERRIDE",
      "CAP_DAC_READ_SEARCH",
      "CAP_SYS_PTRACE",
      "CAP_SYS_MODULE",
      "CAP_CHOWN",
      "CAP_FOWNER",
      "CAP_BPF",
  }

  FORBIDDEN_CAP_BINARIES = (
      "python", "perl", "ruby", "node", "bash", "sh", "tar", "awk", "vim"
  )

  def test_no_capabilities_on_general_interpreters_or_archivers():
      cfg = yaml.safe_load(Path("provisioning/telemetry-hardening.yml").read_text())
      for entry in cfg.get("file_capabilities", []):
          binary_name = Path(entry["path"]).name.lower()
          assert not any(tok in binary_name for tok in FORBIDDEN_CAP_BINARIES), (
              f"Capacidad prohibida en interprete o utilitario general: {entry}"
          )
          cap_upper = entry["capability"].upper()
          for bad in ROOT_EQUIVALENT_CAPS:
              assert bad not in cap_upper, (
                  f"Capacidad equivalente a root en archivo: {entry}"
              )

  def test_systemd_unit_enforces_minimal_bounding_set():
      cfg = yaml.safe_load(Path("provisioning/telemetry-hardening.yml").read_text())
      unit = cfg["systemd_unit"]
      assert unit.get("NoNewPrivileges") is True, "NoNewPrivileges debe ser true"
      assert unit.get("DynamicUser") is True or unit.get("User") != "root"
      for field in ("AmbientCapabilities", "CapabilityBoundingSet"):
          caps = set(unit.get(field, []))
          forbidden = caps & ROOT_EQUIVALENT_CAPS
          assert not forbidden, f"Capacidades de alto riesgo en {field}: {forbidden}"
  ```
)

#callout(kind: "morado", title: "Clasificación Defensiva de Capacidades")[
  En ingeniería de seguridad Linux no todas las capacidades tienen el mismo impacto. Mientras `CAP_NET_BIND_SERVICE` restringe su efecto al enlace de puertos `< 1024`, capacidades como `CAP_SYS_ADMIN`, `CAP_SETUID`, `CAP_DAC_OVERRIDE`, `CAP_SYS_PTRACE` o `CAP_SYS_MODULE` conforman el conjunto $C_"root_eq"$ y deben tratarse en toda revisión de arquitectura como funcionalmente equivalentes a conceder acceso completo de superusuario `root`.
]

=== Remediación

La remediación suprime todas las capacidades de archivo sobre intérpretes y utilitarios generales, elimina `CAP_DAC_OVERRIDE` y `CAP_SYS_ADMIN` del servicio, emplea grupos POSIX dedicados (`SupplementaryGroups`) para lectura selectiva de registros y utiliza *socket activation* con `CapabilityBoundingSet` vacío y `NoNewPrivileges: true`.

#code-block(
  title: "Parche defensivo para eliminación de capacidades excesivas",
  lang: "diff",
  ```diff
  --- a/provisioning/telemetry-hardening.yml
  +++ b/provisioning/telemetry-hardening.yml
  @@ -1,19 +1,18 @@
  -# provisioning/telemetry-hardening.yml (INSEGURO: para analisis de causa raiz)
  +# provisioning/telemetry-hardening.yml (ENDURECIDO: conjunto efectivo vacio)
   file_capabilities: []
  -  # ERROR CRITICO: capacidad equivalente a root asignada a un interprete general
  -  - path: /usr/bin/python3.11
  -    capability: "cap_setuid+ep"
  -  - path: /usr/bin/tar
  -    capability: "cap_dac_read_search+ep"

   systemd_unit:
     name: telemetry-agent.service
  -  User: telemetry
  -  # ERROR: capacidades excesivas heredables y sin NoNewPrivileges
  -  AmbientCapabilities:
  -    - CAP_NET_BIND_SERVICE
  -    - CAP_DAC_OVERRIDE
  -    - CAP_SYS_ADMIN
  -  CapabilityBoundingSet:
  -    - CAP_NET_BIND_SERVICE
  -    - CAP_DAC_OVERRIDE
  -    - CAP_SYS_ADMIN
  -  NoNewPrivileges: false
  +  DynamicUser: true
  +  SupplementaryGroups:
  +    - app-logs-ro
  +  SocketActivation: telemetry-agent.socket
  +  # Cero capacidades en ejecucion: systemd enlaza el socket privilegiado
  +  AmbientCapabilities: []
  +  CapabilityBoundingSet: []
  +  NoNewPrivileges: true
  +  ProtectSystem: strict
  +  ProtectHome: true
  +  PrivateTmp: true
  ```
)

== Aislamiento del Daemon de Contenedores

En plataformas de integración continua, agentes de observabilidad y orquestadores ligeros resulta habitual conceder a un contenedor acceso directo al socket de control `/var/run/docker.sock`. Desde el punto de vista de la arquitectura del kernel Linux, esta práctica colapsa la frontera de aislamiento completa entre el contenedor y el anfitrión, convirtiendo cualquier compromiso lógico del proceso contenedorizado en control administrativo total del sistema subyacente.

=== Fundamento Teórico

En la arquitectura clásica de Docker, el demonio `dockerd` se ejecuta en los espacios de nombres iniciales del anfitrión con `"euid" = 0` y expone su API REST administrativa sobre el socket de dominio Unix `/var/run/docker.sock` (habitualmente con permisos `0660` y propietario `root:docker`). Dado que el demonio no autentica ni limita las operaciones de creación de contenedores por cliente una vez aceptada la conexión Unix, cualquier proceso con capacidad de conectar y escribir en el socket hereda el poder transitivo del demonio para crear contenedores con montajes arbitrarios del sistema de archivos del anfitrión y espacios de nombres compartidos:

$ "Access"("/var/run/docker.sock") equiv "Control"("host", "uid" = 0) $

La alternativa estructural en el plano del kernel es *Rootless Docker* (o motores sin demonio privilegiado como *Podman* en modo *rootless*), que emplea `user_namespaces` (`CLONE_NEWUSER`) respaldado por las tablas de asignación `/etc/subuid` y `/etc/subgid`. El kernel aplica una función de traducción afín $M_"uid"$ sobre todo identificador de usuario dentro del espacio de nombres del contenedor:

$ M_"uid"(u_"cont") = u_"base" + u_"cont", quad u_"cont" in [0, L - 1], quad 0 << u_"base" $

De este modo, el identificador `0` visible dentro del contenedor y del propio demonio *rootless* se proyecta hacia un usuario no privilegiado $u_"base" != 0$ en el espacio de nombres inicial del anfitrión (por ejemplo, `100000`), acotando el radio de impacto ante fallos de aislamiento. Cuando un servicio de monitoreo requiere consultar metadatos de contenedores en un anfitrión existente, el control debe imponerse mediante un *proxy* de API con lista blanca estricta que restrinja el conjunto de verbos y rutas HTTP permitidas a un subconjunto de solo lectura $R_"ro" subset.eq R_"api"$ con `POST`, `PUT` y `DELETE` bloqueados.

=== Fronteras de Confianza

En el diseño endurecido, el contenedor de aplicación nunca recibe el montaje del socket Unix. En su lugar, se interpone un proxy mínimo en una red interna aislada que expone únicamente los puntos finales de telemetría estrictamente necesarios (como `GET /containers/json` e `INFO`) y rechaza toda operación de creación, ejecución (`exec`) o montaje de volúmenes.

#diagram-frame(caption: [Aislamiento de la API del daemon Docker mediante proxy con lista blanca y ejecución *rootless*.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Agente de Telemetría* \ `user: 65534:65534` \ `cap_drop: [ALL]` \ `read_only: true`], stroke: 0.9pt + rgb("#0A9396"), fill: rgb("#E8F5E9"), corner-radius: 4pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[HTTP `GET`\ interno], label-side: top, label-sep: 4pt),
    node((1, 0), [*Proxy API Lista Blanca* \ `CONTAINERS=1`, `INFO=1` \ `POST=0`, `EXEC=0` \ `VOLUMES=0`], stroke: 0.9pt + rgb("#005F73"), fill: rgb("#E0F2F1"), corner-radius: 4pt, inset: 7pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[socket\ aislado], label-side: top, label-sep: 4pt),
    node((2, 0), [*Daemon Rootless* \ `userns` (`subuid`) \ Sin `UID 0` real \ en el anfitrión], stroke: 0.9pt + rgb("#5C4D7D"), fill: rgb("#F3E5F5"), corner-radius: 4pt, inset: 7pt),
  )
]

=== Diagnóstico del Defecto

El manifiesto siguiente representa este antipatrón: un agente de métricas desplegado con `privileged: true`, usuario `root`, red compartida con el anfitrión y montaje directo del socket del daemon Docker.

#code-block(
  title: "Antipatrón de despliegue Docker con socket privilegiado",
  lang: "yaml",
  ```yaml
  # docker-compose.yml (INSEGURO: para analisis de causa raiz)
  services:
    monitor-agent:
      image: monitoring/agent:2.4
      user: "0:0"
      privileged: true
      network_mode: host
      volumes:
        # ERROR CRITICO: equivale a control root del anfitrion
        - /var/run/docker.sock:/var/run/docker.sock:ro
        - /:/hostfs:ro
  ```
)

El validador declarativo en `pytest` inspecciona todos los servicios del manifiesto `docker-compose.yml` para impedir regresiones de configuración antes de pasar a despliegue.

#code-block(
  title: "Verificador de endurecimiento de manifiestos Docker Compose (pytest)",
  lang: "python",
  ```python
  from pathlib import Path
  import yaml

  def test_application_containers_do_not_mount_docker_socket():
      compose = yaml.safe_load(Path("deploy/docker-compose.yml").read_text())
      for name, svc in compose.get("services", {}).items():
          if name == "docker-api-proxy":
              continue
          volumes = [str(v) for v in svc.get("volumes", [])]
          assert not any("docker.sock" in v for v in volumes), (
              f"El servicio {name} no debe montar docker.sock directamente"
          )
          assert not svc.get("privileged", False), f"{name} usa privileged: true"
          assert svc.get("network_mode") != "host", f"{name} usa network_mode: host"
          assert svc.get("pid") != "host", f"{name} comparte namespace PID"

  def test_runtime_hardening_invariants_present():
      compose = yaml.safe_load(Path("deploy/docker-compose.yml").read_text())
      agent = compose["services"]["monitor-agent"]
      assert agent.get("read_only") is True, "Falta read_only: true"
      assert "ALL" in agent.get("cap_drop", []), "Falta cap_drop: [ALL]"
      assert "no-new-privileges:true" in agent.get("security_opt", [])
      assert str(agent.get("user", "0")) not in ("0", "0:0", "root")
  ```
)

#callout(kind: "cian", title: "Por qué montar docker.sock con :ro No Mitiga el Riesgo")[
  El calificador `:ro` en un montaje de volumen (`bind mount`) solo impide modificar metadatos del inodo del socket en el sistema de archivos virtual (como borrarlo o cambiar su nombre). La llamada `connect(2)` seguida de solicitudes HTTP `POST` sobre el flujo bidireccional del socket Unix sigue siendo plenamente operativa en modo solo lectura; la única mediación efectiva exige un proxy en capa de aplicación (HTTP) que filtre verbos y rutas.
]

=== Remediación

El parche elimina `privileged: true`, `network_mode: host` y el montaje del socket en `monitor-agent`, delegando el acceso de telemetría a un contenedor `docker-api-proxy` minimalista en una red `internal: true`, con endurecimiento integral de capacidades y sistema de archivos de solo lectura.

#code-block(
  title: "Parche defensivo para aislamiento de la API Docker",
  lang: "diff",
  ```diff
  --- a/deploy/docker-compose.yml
  +++ b/deploy/docker-compose.yml
  @@ -1,10 +1,34 @@
   services:
  +  docker-api-proxy:
  +    image: tecnativa/docker-socket-proxy:0.3.0
  +    read_only: true
  +    tmpfs: ["/run"]
  +    cap_drop: ["ALL"]
  +    security_opt: ["no-new-privileges:true"]
  +    environment:
  +      CONTAINERS: 1
  +      INFO: 1
  +      POST: 0
  +      EXEC: 0
  +      VOLUMES: 0
  +      AUTH: 0
  +    volumes:
  +      - /var/run/docker.sock:/var/run/docker.sock:ro
  +    networks: ["telemetry_ctrl"]
  +
     monitor-agent:
       image: monitoring/agent:2.4
  -    user: "0:0"
  -    privileged: true
  -    network_mode: host
  -    volumes:
  -      # ERROR CRITICO: equivale a control root del anfitrion
  -      - /var/run/docker.sock:/var/run/docker.sock:ro
  -      - /:/hostfs:ro
  +    user: "65534:65534"
  +    read_only: true
  +    cap_drop: ["ALL"]
  +    security_opt: ["no-new-privileges:true"]
  +    environment:
  +      DOCKER_HOST: "tcp://docker-api-proxy:2375"
  +    networks: ["telemetry_ctrl"]
  +    depends_on: ["docker-api-proxy"]
  +
  +networks:
  +  telemetry_ctrl:
  +    driver: bridge
  +    internal: true
  ```
)

== Endurecimiento de Servicios de Datos

Incluso cuando los contenedores ejecutan procesos sin privilegios del kernel, una topología de red plana combinada con almacenes de datos sin autenticación o con credenciales de superusuario permite movimientos laterales inmediatos entre el plano de presentación y el plano de persistencia. La defensa arquitectónica combina segmentación estricta de subredes Docker internas con el principio de mínimo privilegio dentro de los motores de datos Redis y PostgreSQL.

=== Fundamento Teórico

Modelamos la conectividad de una pila de contenedores mediante un grafo dirigido de alcanzabilidad $G = (V, E)$, donde los vértices se particionan en cuatro planos: borde externo $v_"ext"$, proxy de entrada $V_"edge"$, lógica de aplicación $V_"app"$ y servicios de datos $V_"data"$. Una red puente Docker declarada con `internal: true` suprime la ruta por defecto hacia la pasarela de enmascaramiento del anfitrión, garantizando las invariantes de aislamiento del plano de datos:

$ forall v in V_"data", quad (v, v_"ext") in.not E and (v_"ext", v) in.not E $

$ forall u in V_"edge", forall v in V_"data", quad (u, v) in.not E $

En la capa de autorización de servicios de datos, el control de acceso se formaliza de manera independiente para cada motor:

1. *Listas de Control de Acceso en Redis (ACL)*: cada cuenta se define como una tupla $alpha_"redis" = ("user", H("secret"), C_"allow", K_"pat")$, donde el conjunto de comandos autorizados excluye explícitamente las categorías administrativas y de reconfiguración en tiempo de ejecución:

$ C_"allow" = C_"app" without (C_"dangerous" union C_"admin") $

Adicionalmente, el usuario `default` debe quedar deshabilitado (`off`), exigiendo autenticación explícita (`requirepass` / `aclfile`) y acotando el espacio de claves mediante prefijos (`~app:*`).

2. *Separación de Roles en PostgreSQL*: la cuenta empleada por la aplicación $r_"app"$ debe estar estrictamente separada del rol de administración $r_"dba"$, cumpliendo:

$ "rolsuper"(r_"app") = 0 and r_"app" in.not "Members"("pg_execute_server_program") union "Members"("pg_read_server_files") union "Members"("pg_write_server_files") $

La pertenencia a `pg_execute_server_program` permite invocar procesos del sistema operativo bajo el usuario `postgres` mediante `COPY ... FROM/TO PROGRAM`, rompiendo el aislamiento entre SQL y el sistema operativo del contenedor.

=== Fronteras de Confianza

La arquitectura de dos planos desacopla el tráfico entrante en `frontend_net` de la comunicación hacia los motores de estado en `backend_data_net` (`internal: true`). Ningún servicio de datos publica puertos hacia el anfitrión (`0.0.0.0`) ni dispone de salida a Internet.

#diagram-frame(caption: [Segmentación de subredes Docker internas y mínimo privilegio en Redis y PostgreSQL.])[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Proxy Inverso* \ Red `frontend_net` \ Único puerto `:443`], stroke: 0.9pt + rgb("#CA6702"), fill: rgb("#FFF3E0"), corner-radius: 4pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[`frontend_net`], label-side: top, label-sep: 4pt),
    node((1, 0), [*API Aplicación* \ Doble interfaz aislada \ Sin rol superusuario], stroke: 0.9pt + rgb("#005F73"), fill: rgb("#E0F2F1"), corner-radius: 4pt, inset: 7pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[`backend_data_net`], label-side: top, label-sep: 4pt),
    node((2, 0), [*Redis 7 Endurecido* \ `ACL`: usuario `app_svc` \ `-@dangerous -@admin`], stroke: 0.9pt + rgb("#0A9396"), fill: rgb("#E8F5E9"), corner-radius: 4pt, inset: 7pt),
    edge((1, 0), (2, 1), "->", label: text(size: 7pt)[`internal: true`], label-side: left, label-sep: 4pt),
    node((2, 1), [*PostgreSQL 16* \ Rol `app_service` \ `NOSUPERUSER` \ Sin `pg_execute_*`], stroke: 0.9pt + rgb("#5C4D7D"), fill: rgb("#F3E5F5"), corner-radius: 4pt, inset: 7pt),
  )
]

=== Diagnóstico del Defecto

En este escenario, la pila despliega Redis y PostgreSQL en la red por defecto exponiendo los puertos `6379` y `5432` sobre todas las interfaces del anfitrión, con Redis operando sin autenticación (`--protected-mode no`) y la aplicación conectándose a PostgreSQL como superusuario `postgres`.

#code-block(
  title: "Antipatrón de red plana y servicios de datos sin endurecimiento",
  lang: "yaml",
  ```yaml
  # data-stack/docker-compose.yml (INSEGURO: para analisis de causa raiz)
  services:
    redis:
      image: redis:7-alpine
      # ERROR: sin autenticacion y expuesto a todas las interfaces del host
      command: ["redis-server", "--protected-mode", "no", "--save", ""]
      ports:
        - "0.0.0.0:6379:6379"

    postgres:
      image: postgres:16-alpine
      environment:
        POSTGRES_USER: postgres
        POSTGRES_PASSWORD: devpassword
        POSTGRES_DB: pukara
      ports:
        - "0.0.0.0:5432:5432"
  ```
)

=== Verificación de Invariantes

La batería `pytest` siguiente verifica de manera automatizada las propiedades de red interna, ausencia de exposición pública, restricciones ACL de Redis y ausencia de superusuario o permisos de ejecución del sistema en PostgreSQL.

#code-block(
  title: "Auditoría defensiva de segmentación de red, ACL Redis y roles PostgreSQL (pytest)",
  lang: "python",
  ```python
  from pathlib import Path
  import yaml

  def test_data_services_are_isolated_on_internal_network():
      compose = yaml.safe_load(Path("data-stack/docker-compose.yml").read_text())
      nets = compose.get("networks", {})
      assert nets["backend_data_net"].get("internal") is True, (
          "La red de datos debe declarar internal: true"
      )
      for svc_name in ("redis", "postgres"):
          svc = compose["services"][svc_name]
          assert "ports" not in svc, f"{svc_name} no debe publicar puertos en el host"
          assert svc.get("networks") == ["backend_data_net"]

  def test_redis_acl_disables_default_and_dangerous_commands():
      acl = Path("data-stack/redis.acl").read_text(encoding="utf-8")
      assert "user default off" in acl, "Debe deshabilitarse el usuario default"
      assert "-@dangerous" in acl and "-@admin" in acl, (
          "La ACL de aplicacion debe bloquear categorias @dangerous y @admin"
      )

  def test_postgres_role_has_no_superuser_or_server_program_exec():
      sql = Path("data-stack/init-roles.sql").read_text(encoding="utf-8").upper()
      assert "NOSUPERUSER" in sql and "NOCREATEROLE" in sql
      assert "REVOKE PG_EXECUTE_SERVER_PROGRAM" in sql
      assert "REVOKE PG_READ_SERVER_FILES" in sql
  ```
)

#callout(kind: "verde", title: "Síntesis Defensiva de la Arquitectura Pukara")[
  Al encadenar las cinco capas estudiadas en este capítulo —ejecución C determinista con `execve` y entorno limpio, delegación `sudoers`/`cron` sin ambigüedad ni ancestros escribibles, capacidades acotadas con conjunto efectivo vacío, eliminación del montaje directo de `/var/run/docker.sock` y segmentación de subredes internas con roles mínimos en Redis y PostgreSQL— se consolida una defensa concéntrica verificable continuamente mediante pruebas declarativas.
]

=== Remediación

El parche completo segrega `backend_data_net` como red interna sin publicación de puertos, aplica `redis.acl` con el usuario `default` deshabilitado y comandos peligrosos vetados, e introduce `init-roles.sql` para aprovisionar un rol `app_service` estrictamente desprovisto de privilegios de superusuario y de ejecución de programas en el servidor.

#code-block(
  title: "Parche defensivo para red interna, ACL de Redis y roles PostgreSQL",
  lang: "diff",
  ```diff
  --- a/data-stack/docker-compose.yml
  +++ b/data-stack/docker-compose.yml
  @@ -1,15 +1,39 @@
   services:
     redis:
       image: redis:7-alpine
  -    # ERROR: sin autenticacion y expuesto a todas las interfaces del host
  -    command: ["redis-server", "--protected-mode", "no", "--save", ""]
  -    ports:
  -      - "0.0.0.0:6379:6379"
  +    command: ["redis-server", "--aclfile", "/usr/local/etc/redis/redis.acl", "--protected-mode", "yes"]
  +    read_only: true
  +    cap_drop: ["ALL"]
  +    security_opt: ["no-new-privileges:true"]
  +    volumes:
  +      - ./redis.acl:/usr/local/etc/redis/redis.acl:ro
  +    networks: ["backend_data_net"]

     postgres:
       image: postgres:16-alpine
  +    cap_drop: ["ALL"]
  +    security_opt: ["no-new-privileges:true"]
       environment:
  -      POSTGRES_USER: postgres
  -      POSTGRES_PASSWORD: devpassword
  +      POSTGRES_USER: dba_bootstrap
  +      POSTGRES_PASSWORD_FILE: /run/secrets/pg_bootstrap_pw
         POSTGRES_DB: pukara
  -    ports:
  -      - "0.0.0.0:5432:5432"
  +    volumes:
  +      - ./init-roles.sql:/docker-entrypoint-initdb.d/01-roles.sql:ro
  +    networks: ["backend_data_net"]
  +
  +networks:
  +  backend_data_net:
  +    driver: bridge
  +    internal: true
  +
  +--- /dev/null
  ++++ b/data-stack/redis.acl
  +@@ -0,0 +1,2 @@
  ++user default off
  ++user app_svc on #e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ~app:* +@read +@write -@dangerous -@admin -config -eval
  +
  +--- /dev/null
  ++++ b/data-stack/init-roles.sql
  +@@ -0,0 +1,6 @@
  ++CREATE ROLE app_service LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD 'managed-via-vault';
  ++REVOKE ALL ON SCHEMA public FROM PUBLIC;
  ++REVOKE pg_execute_server_program FROM app_service;
  ++REVOKE pg_read_server_files FROM app_service;
  ++REVOKE pg_write_server_files FROM app_service;
  ++GRANT USAGE ON SCHEMA app TO app_service;
  ```
)
