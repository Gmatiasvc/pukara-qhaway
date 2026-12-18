#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "XVIII",
  quechua: "Qhawariy",
  quechua-meaning: "Observación profunda de rastros y eventos del sistema",
  title: "Forense Digital e Instrumentación",
  summary: "Metodología no destructiva de adquisición forense sobre procfs y memoria volátil en Linux, reconstrucción cronológica mediante marcas MACB y registros inmutables, telemetría en tiempo real a nivel de llamadas al sistema con eBPF y clasificación estructural de artefactos mediante reglas YARA.",
  accent: rgb("#1e3a8a"),
)

== Principios de Adquisición y Evidencia Digital

La respuesta a incidentes sobre sistemas Linux en producción exige reconciliar dos objetivos que compiten entre sí: *preservar la integridad probatoria* del estado exacto del sistema y *mantener la disponibilidad operativa* mientras se determina el alcance real del evento. En el ámbito de la informática forense, esta disciplina descansa sobre la adaptación digital del principio de intercambio de Locard: toda ejecución de código, conexión de red o modificación de inodo deja rastros observables en memoria, cachés del kernel o almacenamiento persistente; sin embargo, el propio acto de observar un sistema vivo introduce perturbaciones que pueden sobrescribir dichos vestigios si no se ejecuta con rigor metodológico.

La norma técnica *RFC 3227* (*Guidelines for Evidence Collection and Archiving*) establece el *orden de volatilidad* como criterio rector de toda adquisición forense. Los artefactos deben recolectarse desde los estratos más efímeros —aquellos que desaparecen en microsegundos o al reiniciarse el equipo— hacia los soportes más estables y duraderos. En Linux, esto implica capturar primero el estado volátil expuesto por el núcleo (tablas de procesos, descriptores abiertos, conexiones activas y memoria física o páginas anónimas), continuar con el estado del sistema de archivos y las bitácoras locales, y reservar para las etapas posteriores el volcado de bloques de disco, copias de respaldo externas y registros de infraestructura perimetral.

La validez técnica y pericial de cualquier artefacto extraído depende de su *cadena de custodia criptográfica*. Todo archivo, volcado o flujo de telemetría recolectado debe acompañarse inmediatamente de metadatos inmutables: identificador único de la evidencia, instante exacto de captura en formato `UTC ISO-8601`, comando y versión de la herramienta empleada, y resumen criptográfico `SHA-256` calculado sobre los bytes crudos antes de su almacenamiento definitivo. Cuando el manifiesto resultante se firma con una clave asimétrica (por ejemplo `Ed25519`) y se almacena en un repositorio de escritura única y lectura múltiple (*WORM*, por sus siglas en inglés), cualquier modificación posterior —accidental o deliberada— queda demostrada matemáticamente al invalidar la verificación del digest o la firma.

#figure(
  kind: table,
  supplement: [Tabla],
  caption: [Orden de volatilidad adaptado a sistemas Linux según RFC 3227 y controles de preservación.],
  table(
    columns: (auto, 1.2fr, 1fr, 1.3fr),
    inset: 6pt,
    align: (center + horizon, left + horizon, left + horizon, left + horizon),
    stroke: 0.5pt + rgb("#cbd5e1"),
    fill: (_, row) => if row == 0 { rgb("#f3f6fb") } else if calc.odd(row) { rgb("#ffffff") } else { rgb("#f8fafc") },
    [*Nivel*], [*Artefacto en Linux*], [*Persistencia*], [*Mecanismo de adquisición segura*],
    [1], [Registros de CPU, caché L1 / L2 y tablas TLB], [Nanosegundos a milisegundos], [Inspección indirecta vía contadores de hardware y `perf` sin volcado invasivo],
    [2], [Memoria RAM, tablas `task_struct`, sockets activos y `tmpfs`], [Segundos a horas (hasta reinicio)], [Lectura de `/proc/<pid>`, consultas `netlink` (`INET_DIAG`) y captura de RAM firmada],
    [3], [Sistemas de archivos temporales (`/run`, `/dev/shm`) y caché de páginas], [Hasta desmontaje o presión de memoria], [Extracción por descriptor con `O_NOATIME` hacia destino remoto `append-only`],
    [4], [Sistemas de archivos persistentes (`ext4`, `xfs`) y metadatos de inodo `MACB`], [Días a años (mutable en vivo)], [Instantánea *copy-on-write* (`LVM` / `btrfs`), montaje `ro,noload` y `statx`],
    [5], [Bitácoras remotas (`syslog`, `auditd` centralizado) y respaldos WORM], [Meses a años (inmutable)], [Exportación verificada por cadena de hashes `SHA-256` y sello de tiempo `RFC 3161`],
  ),
)

#callout(kind: "azul", title: "Principio de Perturbación Mínima y Cadena de Custodia")[
  En sistemas en vivo no existe la observación de costo cero: invocar un intérprete pesado, escribir archivos temporales en `/tmp` o abrir ficheros sin el indicador `O_NOATIME` altera bloques libres, cachés de inodos y marcas de acceso (`atime`). Una recolección forense rigurosa emplea binarios estáticos verificados por hash, evita escribir en el sistema de archivos local investigado y transmite los artefactos junto con su manifiesto `SHA-256` firmado a un receptor externo aislado.
]

== Adquisición Forense en Sistemas Activos

=== Fundamento Teórico

Cuando un servidor de producción presenta indicios de compromiso o comportamiento anómalo, apagarlo abruptamente destruye la evidencia más valiosa: procesos residentes exclusivamente en memoria, descriptores de red efímeros, variables de entorno y binarios desvinculados del árbol de directorios. Linux ofrece una interfaz determinista para inspeccionar el estado del núcleo mediante el sistema de archivos virtual `procfs`, montado habitualmente en `/proc`. Cada entrada numérica `/proc/<pid>` proyecta campos específicos de la estructura interna `task_struct` del kernel y sus estructuras asociadas (`mm_struct`, `files_struct` y `nsproxy`).

Cuatro vistas de `procfs` resultan esenciales para caracterizar un proceso activo sin detener su ejecución ni alterar su memoria:

- `/proc/<pid>/exe`: enlace simbólico mágico mantenido por el núcleo hacia el inodo del ejecutable original. Incluso si el archivo fue eliminado del directorio mediante `unlink`, el núcleo conserva las páginas y el inodo vivos mientras el proceso siga en ejecución; `readlink` mostrará el sufijo `(deleted)`, pero abrir directamente `/proc/<pid>/exe` en modo lectura permite recuperar el binario íntegro desde el caché del kernel.
- `/proc/<pid>/fd` y `/proc/<pid>/fdinfo`: enumeran todos los descriptores abiertos por el proceso (archivos regulares, tuberías anónimas, sockets y regiones `memfd`), junto con su posición actual de lectura y banderas de apertura (`O_RDONLY`, `O_CLOEXEC`).
- `/proc/<pid>/maps` y `/proc/<pid>/cmdline`: revelan el mapa de regiones virtuales (`r-xp`, `rw-p`, segmentos anónimos y bibliotecas compartidas) así como los argumentos pasados originalmente a `execve`.
- Interfaces `netlink` (`SOCK_DIAG` / `INET_DIAG`) y `/proc/<pid>/net/tcp`: exponen el estado de las conexiones `TCP` y `UDP` dentro del espacio de nombres de red (*network namespace*) específico de cada proceso, evitando puntos ciegos habituales cuando existen contenedores o entornos aislados.

Para que la inspección sea estrictamente no destructiva, toda lectura de archivos regulares o metadatos debe abrirse con las banderas `O_RDONLY | O_NOATIME | O_NONBLOCK`. El indicador `O_NOATIME` impide que el núcleo actualice la marca de último acceso (`atime`) del inodo cuando el colector lee el archivo (requiere ser propietario del inodo o poseer `CAP_FOWNER`), preservando intacta la huella temporal previa al incidente. Complementariamente, el cálculo en flujo (*streaming*) del resumen `SHA-256` a medida que los bytes se transfieren hacia un receptor externo garantiza que no se consuman bloques ni inodos en el disco local del sistema analizado.

=== Fronteras de Confianza

Una premisa cardinal de la forense en vivo es que *el espacio de usuario del equipo investigado se considera parcialmente comprometido*, mientras que el núcleo actúa como árbitro de los datos expuestos siempre que no existan alteraciones a nivel de módulo del kernel. Consecuentemente, el recolector forense nunca debe depender de utilidades dinámicamente enlazadas residentes en el host (`/usr/bin`, `/lib`) ni heredar variables de entorno potencialmente manipuladas (`PATH`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `IFS`).

La frontera de confianza se establece en tres planos diferenciados: (1) el *volumen de herramientas de solo lectura* (imagen verificada o montaje `ro,nosuid,nodev` con binarios enlazados estáticamente), (2) la *frontera núcleo-usuario* donde el colector invoca llamadas al sistema directas sobre `/proc` y `netlink` sin intermediarios de shell, y (3) el *canal de custodia externo* que recibe los flujos cifrados mediante `TLS` mutuo (`mTLS`) y sella el manifiesto en un almacenamiento `WORM` inalcanzable en modo escritura para el host investigado.

#diagram-frame(
  caption: [Arquitectura de adquisición forense no destructiva y fronteras de confianza en sistemas Linux activos.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#1e3a8a"),
    edge-stroke: 0.8pt + rgb("#475569"),
    node((0, 0), [*Núcleo Linux* \ `task_struct` / `procfs` \ `netlink` (`INET_DIAG`)], fill: rgb("#f3f6fb"), inset: 7pt, corner-radius: 3pt),
    node((1, 0), [*Colector Estático* \ `O_RDONLY | O_NOATIME` \ Entorno saneado], fill: rgb("#ffffff"), inset: 7pt, corner-radius: 3pt),
    node((2, 0), [*Receptor WORM* \ Manifiesto `SHA-256` \ Firma `Ed25519`], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), inset: 7pt, corner-radius: 3pt),
    node((0, 1), [*Disco Comprometido* \ Solo lectura pasiva \ Sin escritura local], fill: rgb("#fbf4f6"), stroke: 0.8pt + rgb("#881337"), inset: 7pt, corner-radius: 3pt),
    node((1, 1), [*Medio Verificado* \ Binarios estáticos \ Montaje `ro,nosuid`], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), inset: 7pt, corner-radius: 3pt),
    node((2, 1), [*Registro de Custodia* \ Sello `UTC ISO-8601` \ Inmutable], fill: rgb("#f6f4fb"), stroke: 0.8pt + rgb("#4c1d95"), inset: 7pt, corner-radius: 3pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[lectura\ directa], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[flujo `mTLS`], label-side: top, label-sep: 4pt),
    edge((1, 1), (1, 0), "->", label: text(size: 7pt)[carga\ fiable], label-side: right, label-sep: 4pt),
    edge((0, 1), (0, 0), "--", label: text(size: 7pt)[inodos], label-side: left, label-sep: 4pt),
    edge((2, 0), (2, 1), "->", label: text(size: 7pt)[sellado], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

En la práctica operativa es frecuente encontrar guiones improvisados de recolección de emergencia que violan múltiples invariantes forenses al mismo tiempo. El siguiente fragmento ilustra un script incompleto de auditoría en vivo diseñado para inventariar procesos activos y respaldar sus binarios. Su análisis de causa raíz revela cuatro defectos críticos:

1. *Resolución ingenua de rutas*: emplea `os.path.realpath` sobre `/proc/<pid>/exe` y abre la ruta resultante en lugar de abrir el enlace mágico directamente, lo que falla sistemáticamente ante binarios desvinculados (`(deleted)`) y abre la puerta a condiciones de carrera *TOCTOU* (*Time-of-Check to Time-of-Use*).
2. *Contaminación de marcas temporales*: abre los archivos mediante `open(..., "rb")` estándar sin `O_NOATIME`, modificando `atime` en sistemas montados con `strictatime` o cuando supera el umbral de `relatime`.
3. *Escritura en el disco investigado*: almacena las copias extraídas dentro de `/tmp/forensics`, destruyendo bloques no asignados que podrían contener archivos eliminados recuperables.
4. *Ausencia de integridad y telemetría de red*: omite el cálculo de resúmenes `SHA-256` en flujo, no registra los descriptores abiertos en `/proc/<pid>/fd` ni enumera los sockets asociados al espacio de nombres del proceso.

#code-block(
  ```python
  import os
  import shutil
  from pathlib import Path

  def collect_live_process(pid: int) -> dict:
      proc_dir = Path(f"/proc/{pid}")
      # Defecto 1: realpath falla en binarios "(deleted)" y sufre TOCTOU
      exe_path = os.path.realpath(proc_dir / "exe")
      # Defecto 3: escribe evidencia en el disco local del host investigado
      out_dir = Path("/tmp/forensics")
      out_dir.mkdir(exist_ok=True)
      dest = out_dir / f"pid_{pid}.bin"
      # Defecto 2: copia estándar altera atime y omite digest SHA-256
      shutil.copyfile(exe_path, dest)
      # Defecto 4: no captura descriptores /fd ni sockets activos
      return {"pid": pid, "exe_path": exe_path, "saved_to": str(dest)}
  ```,
  lang: "python",
  title: "live_collector_incomplete.py — Colector en vivo con defectos forenses",
)

=== Verificación de Invariantes

Antes de desplegar un colector forense en producción, sus garantías de no alteración e integridad deben validarse automáticamente mediante pruebas reproducibles en `pytest`. Una suite defensiva rigurosa verifica tres propiedades irrenunciables: (1) la lectura de artefactos preserva las marcas `atime` y `mtime` del archivo fuente cuando el proceso posee permisos compatibles con `O_NOATIME`; (2) los ejecutables desvinculados en disco cuyo descriptor permanece abierto se leen directamente desde el enlace mágico del núcleo sin fallar ni depender de la ruta resuelta; y (3) el manifiesto generado incluye resúmenes `SHA-256` deterministas, inventario de descriptores y ausencia total de archivos temporales residuales en el directorio investigado.

#code-block(
  ```python
  import hashlib
  import io
  import os
  import pytest
  from pathlib import Path
  from live_collector import collect_live_process, verify_manifest

  def test_preserves_timestamps_and_hashes_stream(tmp_path: Path):
      fake_proc = tmp_path / "proc" / "4242"
      (fake_proc / "fd").mkdir(parents=True)
      exe_file = tmp_path / "service.elf"
      payload = b"\x7fELF" + b"\x00" * 124
      exe_file.write_bytes(payload)
      os.utime(exe_file, ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))
      (fake_proc / "exe").symlink_to(exe_file)
      (fake_proc / "fd" / "3").symlink_to("socket:[981234]")

      before = exe_file.stat()
      sink = io.BytesIO()
      manifest = collect_live_process(4242, proc_root=tmp_path / "proc", sink=sink)
      after = exe_file.stat()

      assert before.st_atime_ns == after.st_atime_ns
      assert before.st_mtime_ns == after.st_mtime_ns
      assert manifest["sha256"] == hashlib.sha256(payload).hexdigest()
      assert sink.getvalue() == payload
      assert "socket:[981234]" in manifest["fds"].values()
      assert verify_manifest(manifest, sink.getvalue())

  def test_detects_manifest_tampering(tmp_path: Path):
      fake_proc = tmp_path / "proc" / "5151"
      (fake_proc / "fd").mkdir(parents=True)
      exe_file = tmp_path / "worker.elf"
      exe_file.write_bytes(b"\x7fELF-valid-image")
      (fake_proc / "exe").symlink_to(exe_file)

      sink = io.BytesIO()
      manifest = collect_live_process(5151, proc_root=tmp_path / "proc", sink=sink)
      assert not verify_manifest(manifest, b"\x7fELF-altered-image")
  ```,
  lang: "python",
  title: "test_live_collector.py — Verificación de invariantes de adquisición en vivo",
)

=== Remediación

La remediación arquitectónica elimina toda escritura sobre el sistema de archivos local investigado y reemplaza la copia basada en rutas por lectura directa mediante descriptores de archivo protegidos con `O_NOATIME`. El colector calcula el digest `SHA-256` de forma incremental mientras escribe cada bloque hacia un sumidero externo (`sink`) conectado al receptor `WORM`, captura la tabla de descriptores `/proc/<pid>/fd` (incluyendo referencias de sockets `socket:[inode]`) y adjunta una marca temporal `UTC ISO-8601` junto con el metadato de si el enlace mostraba el estado `(deleted)`.

#code-block(
  ```diff
  --- a/live_collector.py
  +++ b/live_collector.py
  @@ -1,15 +1,47 @@
  +import datetime
  +import hashlib
   import os
  -import shutil
   from pathlib import Path
  +from typing import BinaryIO
   
  -def collect_live_process(pid: int) -> dict:
  -    proc_dir = Path(f"/proc/{pid}")
  -    # Defecto 1: realpath falla en binarios "(deleted)" y sufre TOCTOU
  -    exe_path = os.path.realpath(proc_dir / "exe")
  -    # Defecto 3: escribe evidencia en el disco local del host investigado
  -    out_dir = Path("/tmp/forensics")
  -    out_dir.mkdir(exist_ok=True)
  -    dest = out_dir / f"pid_{pid}.bin"
  -    # Defecto 2: copia estándar altera atime y omite digest SHA-256
  -    shutil.copyfile(exe_path, dest)
  -    # Defecto 4: no captura descriptores /fd ni sockets activos
  -    return {"pid": pid, "exe_path": exe_path, "saved_to": str(dest)}
  +def _open_readonly_noatime(path: Path) -> int:
  +    flags = os.O_RDONLY | getattr(os, "O_NOATIME", 0)
  +    try:
  +        return os.open(path, flags)
  +    except PermissionError:
  +        return os.open(path, os.O_RDONLY)
  +
  +def collect_live_process(pid: int, proc_root: Path = Path("/proc"), sink: BinaryIO = None) -> dict:
  +    proc_dir = proc_root / str(pid)
  +    exe_link = proc_dir / "exe"
  +    raw_target = os.readlink(exe_link)
  +    hasher = hashlib.sha256()
  +    size_bytes = 0
  +
  +    fd = _open_readonly_noatime(exe_link)
  +    try:
  +        while chunk := os.read(fd, 65536):
  +            hasher.update(chunk)
  +            size_bytes += len(chunk)
  +            if sink is not None:
  +                sink.write(chunk)
  +    finally:
  +        os.close(fd)
  +
  +    fds = {}
  +    fd_dir = proc_dir / "fd"
  +    if fd_dir.is_dir():
  +        for entry in sorted(fd_dir.iterdir(), key=lambda p: p.name):
  +            try:
  +                fds[entry.name] = os.readlink(entry)
  +            except OSError:
  +                continue
  +
  +    return {
  +        "pid": pid,
  +        "captured_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
  +        "exe_target": raw_target,
  +        "unlinked": raw_target.endswith(" (deleted)"),
  +        "size_bytes": size_bytes,
  +        "sha256": hasher.hexdigest(),
  +        "fds": fds,
  +    }
  +
  +def verify_manifest(manifest: dict, raw_bytes: bytes) -> bool:
  +    return hashlib.sha256(raw_bytes).hexdigest() == manifest.get("sha256")
  ```,
  lang: "diff",
  title: "live_collector.patch — Adquisición no destructiva con O_NOATIME y manifiesto SHA-256",
)

#callout(kind: "cian", title: "Preservación de Binarios Desvinculados en Memoria")[
  En Linux, desvincular un ejecutable con `unlink` elimina únicamente la entrada de directorio, pero no libera el inodo mientras exista al menos un proceso ejecutándolo o un descriptor abierto sobre él. Abrir directamente `/proc/<pid>/exe` (en lugar de resolver la ruta devuelta por `readlink`) aprovecha el conteo de referencias interno del kernel para extraer una copia exacta bit a bit y calcular su firma `SHA-256` sin depender del árbol de directorios.
]

== Reconstrucción Cronológica de Incidentes

=== Fundamento Teórico

Una investigación forense rigurosa transforma cientos de miles de artefactos heterogéneos —inodos del sistema de archivos, registros de `auditd`, entradas de `systemd-journald` y eventos de red— en una *línea temporal unificada* (_supertimeline_) que permita reconstruir causalmente la secuencia de eventos. En sistemas de archivos modernos de Linux (`ext4`, `xfs`, `btrfs`), cada inodo mantiene cuatro marcas temporales con precisión de nanosegundos conocidas por el acrónimo `MACB`:

- *M* (`mtime`, _Modified_): instante de la última modificación del contenido de datos del archivo.
- *A* (`atime`, _Accessed_): instante de la última lectura del archivo, sujeto a las políticas de montaje (`relatime`, `noatime` o `strictatime`).
- *C* (`ctime`, _Changed_): instante de la última modificación de los metadatos del inodo (permisos, propietario, enlaces duros o actualización explícita de `mtime` / `atime`).
- *B* (`btime` o `crtime`, _Birth_): instante de creación original del inodo, accesible desde el espacio de usuario mediante la llamada al sistema `statx` (introducida en Linux 4.11) con la máscara `STATX_BTIME`.

La correlación entre estas cuatro marcas proporciona un detector natural de inconsistencias cronológicas. Mientras que las llamadas `utimensat` o `futimens` permiten a un proceso ajustar `mtime` y `atime` a valores arbitrarios, el núcleo Linux actualiza forzosamente `ctime` al instante real del reloj del sistema cada vez que se invoca dicha modificación y prohíbe alterar `btime` desde las llamadas POSIX estándar. Por tanto, observar un inodo donde $t_"mtime" < t_"btime"$ sin restauración legítima desde un archivador (`tar` / `rsync`), o detectar marcas con parte sub-segundo exactamente nula (`000000000` ns) coexistiendo con un `ctime` reciente de precisión nanométrica, constituye un indicador técnico de alteración temporal que exige contraste inmediato con las bitácoras externas.

Sin embargo, la correlación multi-equipo carece de rigor si los relojes del sistema divergen. La disciplina temporal en Linux se confía habitualmente a `chrony` (implementación moderna de `NTP` con soporte para *Network Time Security*, `NTS`, según `RFC 8915`). A diferencia de ajustes bruscos (_step_) que generan saltos regresivos en los registros, `chrony` corrige desviaciones menores alterando suavemente la tasa de avance del reloj (_slew_) y registra continuamente el desplazamiento estimado ($Delta t_"offset"$), la deriva de frecuencia (*skew*) y el estrato de referencia. Documentar el desplazamiento de `chrony` en el instante de recolección permite trasladar toda marca local a una ventana acotada de tiempo universal coordinado (`UTC`).

=== Fronteras de Confianza

Las bitácoras almacenadas exclusivamente en el disco local (`/var/log/audit/audit.log`, `/var/log/syslog`) comparten el mismo dominio de fallo y privilegio que el equipo auditado: un proceso con privilegios administrativos locales puede truncar archivos, pausar el demonio de auditoría o ajustar `CLOCK_REALTIME` hacia atrás. Para establecer una frontera de confianza defensiva, los registros deben cumplir tres condiciones: (1) normalización estricta a `UTC ISO-8601` junto con el contador monótono del kernel (`CLOCK_MONOTONIC`), (2) encadenamiento criptográfico secuencial $H_i = "SHA256"(H_(i-1) || "rec"_i)$ que detecta borrados intermedios, y (3) reenvío inmediato sobre `mTLS` hacia un colector remoto `append-only` respaldado por almacenamiento `WORM` con sincronización `NTS` independiente.

#diagram-frame(
  caption: [Flujo de reconstrucción cronológica MACB, correlación NTP / chrony y custodia inmutable append-only.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#1e3a8a"),
    edge-stroke: 0.8pt + rgb("#475569"),
    node((0, 0), [*Fuentes Locales* \ `statx` (`MACB`) \ `auditd` / `journald`], fill: rgb("#f3f6fb"), inset: 7pt, corner-radius: 3pt),
    node((1, 0), [*Normalizador UTC* \ Offset `chrony` (`NTS`) \ Cadena `SHA-256`], fill: rgb("#ffffff"), inset: 7pt, corner-radius: 3pt),
    node((2, 0), [*Colector Append-Only* \ Almacén `WORM` \ Verificador de brechas], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), inset: 7pt, corner-radius: 3pt),
    node((0, 1), [*Reloj Local* \ `CLOCK_MONOTONIC` \ `CLOCK_REALTIME`], fill: rgb("#fcf6f3"), stroke: 0.8pt + rgb("#9a3412"), inset: 7pt, corner-radius: 3pt),
    node((1, 1), [*Detector MACB* \ Reglas `mtime < btime` \ Desfase sub-segundo], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), inset: 7pt, corner-radius: 3pt),
    node((2, 1), [*Línea Temporal* \ Correlación causal \ Peritaje reproducible], fill: rgb("#f6f4fb"), stroke: 0.8pt + rgb("#4c1d95"), inset: 7pt, corner-radius: 3pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[eventos], label-side: top, label-sep: 4pt),
    edge((0, 1), (1, 0), "->", label: text(size: 7pt)[offset], label-side: left, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[envío `mTLS`], label-side: top, label-sep: 4pt),
    edge((1, 0), (1, 1), "->", label: text(size: 7pt)[auditoría], label-side: right, label-sep: 4pt),
    edge((2, 0), (2, 1), "->", label: text(size: 7pt)[consolidación], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El siguiente colector cronológico incompleto ilustra los errores más frecuentes al construir líneas temporales de incidentes: consulta únicamente `os.stat` (omitiendo la marca de nacimiento `btime`), formatea las fechas usando la zona horaria local del servidor sin registro de desfase `chrony`, omite cualquier comprobación de coherencia entre `mtime`, `ctime` y `btime`, y escribe el resultado en un archivo plano mutable sin cadena de integridad ni envío remoto.

#code-block(
  ```python
  import datetime
  import json
  import os
  from pathlib import Path

  def record_file_timeline(target: Path, log_path: Path) -> dict:
      st = os.stat(target)
      # Defecto 1: omite btime (statx) y solo extrae mtime/atime/ctime
      # Defecto 2: usa zona horaria local ambigua y sin offset chrony
      entry = {
          "path": str(target),
          "mtime": datetime.datetime.fromtimestamp(st.st_mtime).isoformat(),
          "atime": datetime.datetime.fromtimestamp(st.st_atime).isoformat(),
          "ctime": datetime.datetime.fromtimestamp(st.st_ctime).isoformat(),
      }
      # Defecto 3: almacenamiento local mutable sin cadena de hashes ni reenvío
      with log_path.open("a", encoding="utf-8") as fh:
          fh.write(json.dumps(entry) + "\n")
      return entry
  ```,
  lang: "python",
  title: "timeline_recorder_incomplete.py — Registro cronológico vulnerable a desfases y alteración",
)

=== Verificación de Invariantes

La validación automatizada de la cadena cronológica comprueba tres invariantes estructurales mediante `pytest`: (1) toda entrada con anomalía `MACB` —en particular $t_"mtime" < t_"btime"$ o truncamiento artificial de nanosegundos acompañado de un `ctime` posterior— queda marcada explícitamente para revisión pericial; (2) cada registro normalizado almacena marcas en `UTC` estricto y rechaza o alerta desfases de `chrony` superiores al umbral configurado; y (3) la cadena criptográfica `append-only` detecta cualquier alteración o supresión de registros intermedios al recalcular secuencialmente los digests `SHA-256`.

#code-block(
  ```python
  import pytest
  from timeline_recorder import (
      AppendOnlySink,
      ChronoSnapshot,
      detect_macb_anomalies,
      record_file_timeline,
      verify_hash_chain,
  )

  def test_flags_mtime_preceding_birth_and_nanosecond_zeroing():
      anomalies = detect_macb_anomalies(
          mtime_ns=1_700_000_000_000_000_000,
          atime_ns=1_700_000_100_123_456_789,
          ctime_ns=1_700_000_200_987_654_321,
          btime_ns=1_700_000_050_555_000_111,
      )
      assert "mtime_before_btime" in anomalies
      assert "zeroed_mtime_subseconds" in anomalies

  def test_hash_chain_detects_deleted_or_modified_entry(tmp_path):
      target = tmp_path / "audit_sample.conf"
      target.write_text("policy=strict\n", encoding="utf-8")
      sink = AppendOnlySink()
      clock = ChronoSnapshot(offset_ms=1.4, stratum=2, nts_authenticated=True)

      r1 = record_file_timeline(target, sink=sink, clock=clock)
      r2 = record_file_timeline(target, sink=sink, clock=clock)
      assert r1["utc_normalized"] and r2["prev_hash"] == r1["entry_hash"]
      assert verify_hash_chain(sink.records)

      # Simula alteración retroactiva de un campo en el primer registro
      tampered = [dict(r) for r in sink.records]
      tampered[0]["chrony_offset_ms"] = 0.0
      assert not verify_hash_chain(tampered)
  ```,
  lang: "python",
  title: "test_timeline_recorder.py — Pruebas de coherencia MACB e integridad de cadena",
)

=== Remediación

El parche defensivo sustituye el almacenamiento local mutable por un registro normalizado en `UTC` que preserva los cuatro campos `MACB` con resolución de nanosegundos, incorpora la telemetría de sincronización de `chrony` (desfase en milisegundos, estrato y estado `NTS`), evalúa de forma determinista las anomalías temporales y encadena cada registro mediante `SHA-256` antes de remitirlo a un sumidero `append-only`.

#code-block(
  ```diff
  --- a/timeline_recorder.py
  +++ b/timeline_recorder.py
  @@ -1,19 +1,70 @@
   import datetime
  +import hashlib
   import json
   import os
  +from dataclasses import dataclass
   from pathlib import Path
  +from typing import List, Optional
   
  -def record_file_timeline(target: Path, log_path: Path) -> dict:
  +@dataclass(frozen=True)
  +class ChronoSnapshot:
  +    offset_ms: float
  +    stratum: int
  +    nts_authenticated: bool
  +
  +class AppendOnlySink:
  +    def __init__(self) -> None:
  +        self.records: List[dict] = []
  +        self.last_hash: str = "0" * 64
  +
  +    def append(self, record: dict) -> dict:
  +        canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
  +        entry_hash = hashlib.sha256((self.last_hash + ":").encode("utf-8") + canonical).hexdigest()
  +        sealed = dict(record, prev_hash=self.last_hash, entry_hash=entry_hash)
  +        self.records.append(sealed)
  +        self.last_hash = entry_hash
  +        return sealed
  +
  +def detect_macb_anomalies(mtime_ns: int, atime_ns: int, ctime_ns: int, btime_ns: Optional[int]) -> List[str]:
  +    flags: List[str] = []
  +    if btime_ns is not None and mtime_ns < btime_ns:
  +        flags.append("mtime_before_btime")
  +    if mtime_ns % 1_000_000_000 == 0 and ctime_ns % 1_000_000_000 != 0:
  +        flags.append("zeroed_mtime_subseconds")
  +    if ctime_ns < mtime_ns:
  +        flags.append("ctime_precedes_mtime")
  +    return flags
  +
  +def _iso_utc(ns: Optional[int]) -> Optional[str]:
  +    if ns is None:
  +        return None
  +    return datetime.datetime.fromtimestamp(ns / 1e9, tz=datetime.timezone.utc).isoformat()
  +
  +def record_file_timeline(target: Path, sink: AppendOnlySink, clock: ChronoSnapshot) -> dict:
       st = os.stat(target)
  -    # Defecto 1: omite btime (statx) y solo extrae mtime/atime/ctime
  -    # Defecto 2: usa zona horaria local ambigua y sin offset chrony
  +    btime_ns = getattr(st, "st_birthtime_ns", None)
  +    anomalies = detect_macb_anomalies(st.st_mtime_ns, st.st_atime_ns, st.st_ctime_ns, btime_ns)
       entry = {
           "path": str(target),
  -        "mtime": datetime.datetime.fromtimestamp(st.st_mtime).isoformat(),
  -        "atime": datetime.datetime.fromtimestamp(st.st_atime).isoformat(),
  -        "ctime": datetime.datetime.fromtimestamp(st.st_ctime).isoformat(),
  +        "utc_normalized": True,
  +        "mtime_utc": _iso_utc(st.st_mtime_ns),
  +        "atime_utc": _iso_utc(st.st_atime_ns),
  +        "ctime_utc": _iso_utc(st.st_ctime_ns),
  +        "btime_utc": _iso_utc(btime_ns),
  +        "chrony_offset_ms": clock.offset_ms,
  +        "chrony_stratum": clock.stratum,
  +        "nts_authenticated": clock.nts_authenticated,
  +        "anomalies": anomalies,
       }
  -    # Defecto 3: almacenamiento local mutable sin cadena de hashes ni reenvío
  -    with log_path.open("a", encoding="utf-8") as fh:
  -        fh.write(json.dumps(entry) + "\n")
  -    return entry
  +    return sink.append(entry)
  +
  +def verify_hash_chain(records: List[dict]) -> bool:
  +    expected_prev = "0" * 64
  +    for rec in records:
  +        if rec.get("prev_hash") != expected_prev:
  +            return False
  +        payload = {k: v for k, v in rec.items() if k not in ("prev_hash", "entry_hash")}
  +        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
  +        digest = hashlib.sha256((expected_prev + ":").encode("utf-8") + canonical).hexdigest()
  +        if digest != rec.get("entry_hash"):
  +            return False
  +        expected_prev = digest
  +    return True
  ```,
  lang: "diff",
  title: "timeline_recorder.patch — Normalización MACB UTC, chrony y encadenamiento SHA-256",
)

#callout(kind: "naranja", title: "Sincronización Temporal con Chrony y NTS")[
  En infraestructuras distribuidas, una deriva no controlada de pocos segundos basta para invertir el orden causal entre una autenticación remota, la creación de un proceso y una conexión saliente. Configurar `chrony` contra servidores de estrato 1 o 2 autenticados con `NTS` (`RFC 8915`) y registrar `chronyc tracking` al inicio y cierre de cada adquisición acota formalmente la incertidumbre temporal de la línea de hechos.
]

== Observabilidad en el Kernel con eBPF

=== Fundamento Teórico

Mientras que la adquisición sobre `procfs` ofrece una fotografía instantánea del estado actual, los procesos efímeros que nacen y concluyen en pocos milisegundos escapan fácilmente al muestreo periódico. La instrumentación moderna en Linux supera esta limitación mediante *eBPF* (*extended Berkeley Packet Filter*), una máquina virtual integrada directamente en el núcleo que permite adjuntar programas defensivos a puntos de observación del kernel sin compilar ni cargar módulos externos potencialmente inestables (`LKM`).

Antes de compilar el bytecode eBPF a código máquina nativo mediante *JIT*, el *verificador estático del kernel* analiza exhaustivamente todas las rutas de ejecución posibles para garantizar seguridad de memoria y terminación finita: comprueba que el grafo de flujo de control no contenga bucles no acotados, limita la pila local a `512` bytes, valida que todo puntero derivado de mapas o contextos se verifique contra `NULL` antes de desreferenciarse y rastrea cotas mínimas y máximas de cada registro para impedir lecturas fuera de límites. Mediante *CO-RE* (*Compile Once – Run Everywhere*) y *BTF* (*BPF Type Format*), un mismo programa defensivo se reubica automáticamente frente a distintas versiones de núcleo sin requerir cabeceras de compilación en los servidores de producción.

Para telemetría de seguridad estable, se prefieren los ganchos `tracepoint` del subsistema de llamadas al sistema sobre `kprobes` internos:

- `syscalls:sys_enter_execve` y `syscalls:sys_enter_execveat`: capturan cada invocación de ejecución junto con la ruta, argumentos, `UID`, `PID`, `PPID` y espacio de nombres, detectando lanzamientos desde directorios escribibles no estándar (`/tmp`, `/dev/shm`).
- `syscalls:sys_enter_memfd_create`: registra la creación de descriptores de archivo anónimos respaldados exclusivamente en RAM, empleados legítimamente por ciertos compiladores JIT o entornos gráficos, pero inusuales cuando son seguidos por `execveat` con `AT_EMPTY_PATH` desde servicios de red.
- `syscalls:sys_enter_ptrace`: supervisa operaciones de depuración e inspección de memoria entre procesos (`PTRACE_ATTACH`, `PTRACE_POKETEXT`), las cuales deben restringirse estrictamente en producción (complementadas por `kernel.yama.ptrace_scope`).

Los eventos recolectados se transfieren al espacio de usuario mediante `BPF_MAP_TYPE_RINGBUF`, un búfer circular compartido entre todos los núcleos de CPU con reserva sin copias (`bpf_ringbuf_reserve` / `bpf_ringbuf_submit`) que preserva el orden global de llegada y alimenta motores de reglas declarativas como *Falco*.

=== Modelo Matemático

La fidelidad forense de la telemetría eBPF exige acotar rigurosamente la probabilidad de pérdida de eventos ($P_"drop"$) cuando el productor en el kernel genera notificaciones más rápido de lo que el consumidor en espacio de usuario logra drenarlas. Modelamos el búfer circular `BPF_MAP_TYPE_RINGBUF` mediante una cola de capacidad finita $M / M / 1 / K$ caracterizada por:

- Tasa media de llegada de eventos desde los `tracepoints`: $lambda_"evt"$ (eventos/s).
- Tasa sostenida de consumo y evaluación de reglas en espacio de usuario: $mu_"srv"$ (eventos/s).
- Factor de utilización del canal: $rho = lambda_"evt" / mu_"srv"$.
- Tamaño acotado por registro serializado: $s_"rec"$ (bytes), y capacidad total del anillo $C_"buf"$ (bytes), múltiplo en potencia de dos del tamaño de página del núcleo $P_"page" = 4096$ B, que aloja $K = floor(C_"buf" / s_"rec")$ ranuras.

En régimen estacionario, la probabilidad exacta de rechazo por saturación del anillo (`bpf_ringbuf_reserve` devolviendo `NULL`) viene dada por:

$ P_"drop" = ((1 - rho) dot rho^K) / (1 - rho^(K + 1)) quad "si " rho != 1, wide P_"drop" = 1 / (K + 1) quad "si " rho = 1 $

Para garantizar estabilidad ($rho < 1$) y cumplir un presupuesto de pérdida máxima $P_"drop" <= epsilon_"max"$ (con $rho^K << 1$, de modo que $1 - rho^(K + 1) approx 1$), despejar el número mínimo de ranuras $K_"min"$ produce la cota cerrada:

$ K_"min" = ceil((ln(epsilon_"max" / (1 - rho))) / (ln(rho))) $

Adicionalmente, las cargas reales en servidores Linux exhiben micro-ráfagas correlacionadas (por ejemplo, despliegues masivos de contenedores o compilaciones paralelas) con tasa pico $lambda_"peak" > mu_"srv"$ durante una ventana de duración $tau_"burst"$. Para absorber deterministamente el excedente acumulado sin descartes, la capacidad efectiva de ranuras $K^*$ debe satisfacer ambas restricciones simultáneamente:

$ K_"burst" = ceil((lambda_"peak" - mu_"srv") dot tau_"burst"), wide K^* = max(K_"min", K_"burst") $

Finalmente, imponiendo la restricción de alineación a páginas en potencia de dos exigida por el núcleo Linux para `BPF_MAP_TYPE_RINGBUF`, el tamaño óptimo del anillo resulta:

$ C_"buf" = P_"page" dot 2^(ceil(log_2(ceil((K^* dot s_"rec") / P_"page")))) $

*Ejemplo numérico de dimensionamiento.* Considérese un nodo de cómputo con $lambda_"evt" = 40000$ eventos/s, consumidor Falco capaz de drenar $mu_"srv" = 50000$ eventos/s ($rho = 0.8$), registros de $s_"rec" = 256$ B y objetivo $epsilon_"max" = 10^(-6)$. Bajo llegadas estacionarias de Poisson bastarían $K_"min" = ceil(ln(5 times 10^(-6)) / ln(0.8)) = 55$ ranuras ($14.1$ KiB). Sin embargo, si el nodo experimenta una ráfaga de arranque con $lambda_"peak" = 250000$ eventos/s durante $tau_"burst" = 0.2$ s, el excedente a amortiguar asciende a $K_"burst" = (250000 - 50000) times 0.2 = 40000$ ranuras, es decir, $10.24$ MB; al ajustar a la siguiente potencia de dos alineada a $4096$ B se determina $C_"buf" = 16$ MiB ($16777216$ B).

=== Fronteras de Confianza

Una ventaja decisiva de eBPF reside en que la recolección ocurre en el espacio del núcleo (anillo 0), más allá del alcance de técnicas de evasión en espacio de usuario como la sustitución de bibliotecas compartidas o la manipulación de variables de entorno. No obstante, existen dos fronteras críticas que deben protegerse: (1) la carga y fijación (*pinning*) de programas en `/sys/fs/bpf` debe restringirse exclusivamente al arranque con capacidades mínimas (`CAP_BPF` y `CAP_PERFMON`), revocando dichos privilegios en el proceso consumidor; y (2) toda falla al reservar espacio en el `ringbuf` debe incrementar un contador atómico por CPU (`BPF_MAP_TYPE_PERCPU_ARRAY`), evitando que una saturación momentánea derive en ceguera silenciosa.

#diagram-frame(
  caption: [Instrumentación defensiva en el kernel con eBPF, dimensionamiento de ringbuf y evaluación tipo Falco.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#1e3a8a"),
    edge-stroke: 0.8pt + rgb("#475569"),
    node((0, 0), [*Tracepoints Kernel* \ `execve` / `memfd_create` \ `ptrace`], fill: rgb("#f3f6fb"), inset: 7pt, corner-radius: 3pt),
    node((1, 0), [*Verificador eBPF* \ `BPF_MAP_TYPE_RINGBUF` \ Contador `drop`], fill: rgb("#ffffff"), inset: 7pt, corner-radius: 3pt),
    node((2, 0), [*Motor Falco* \ Reglas declarativas \ Correlación de procesos], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), inset: 7pt, corner-radius: 3pt),
    node((0, 1), [*Espacio de Usuario* \ Procesos auditados \ Sin privilegio `CAP_BPF`], fill: rgb("#fcf6f3"), stroke: 0.8pt + rgb("#9a3412"), inset: 7pt, corner-radius: 3pt),
    node((1, 1), [*Control de Capacidad* \ $C_"buf" >= 16$ MiB \ $P_"drop" <= 10^(-6)$], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), inset: 7pt, corner-radius: 3pt),
    node((2, 1), [*Alerta SIEM* \ Evento + métricas \ Trazabilidad continua], fill: rgb("#f6f4fb"), stroke: 0.8pt + rgb("#4c1d95"), inset: 7pt, corner-radius: 3pt),
    edge((0, 1), (0, 0), "->", label: text(size: 7pt)[syscalls], label-side: left, label-sep: 4pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[reserva], label-side: top, label-sep: 4pt),
    edge((1, 1), (1, 0), "--", label: text(size: 7pt)[límite], label-side: right, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[cero\ copias], label-side: top, label-sep: 4pt),
    edge((2, 0), (2, 1), "->", label: text(size: 7pt)[despacho], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

La siguiente configuración incompleta de telemetría eBPF y reglas tipo Falco presenta tres fallos arquitectónicos graves: asigna un anillo `ringbuf` de apenas una página (`4096` B) —incapaz de absorber micro-ráfagas normales—, deshabilita el contador de descartes (`drop_alert_threshold: null`) ocultando pérdidas de telemetría, y supervisa únicamente `execve` sin vigilar `memfd_create` ni `ptrace`.

#code-block(
  ```yaml
  ebpf_telemetry:
    map_type: BPF_MAP_TYPE_RINGBUF
    # Defecto 1: anillo de 4 KiB insuficiente ante ráfagas (> 16 eventos de 256 B)
    ringbuf_bytes: 4096
    # Defecto 2: descartes silenciosos sin alerta operativa
    drop_alert_threshold: null
    tracepoints:
      - syscalls:sys_enter_execve

  rules:
    # Defecto 3: regla genérica sin cobertura para memfd_create ni ptrace
    - rule: Generic Execve Audit
      condition: evt.type = execve
      output: "execve detected (proc=%proc.name)"
      priority: INFO
  ```,
  lang: "yaml",
  title: "ebpf_falco_incomplete.yaml — Política eBPF subdimensionada y con cobertura parcial",
)

=== Verificación de Invariantes

La suite de pruebas `pytest` comprueba tanto el modelo matemático de dimensionamiento del anillo como el comportamiento del evaluador de reglas ante eventos sintéticos de `execve`, `memfd_create`, `ptrace` y descartes en el `ringbuf`.

#code-block(
  ```python
  import math
  import pytest
  from ebpf_policy import compute_ringbuf_bytes, evaluate_kernel_event, ringbuf_drop_prob

  def test_ringbuf_sizing_satisfies_drop_bound_and_page_alignment():
      size = compute_ringbuf_bytes(
          lambda_evt=40_000, mu_srv=50_000, record_bytes=256,
          eps_max=1e-6, lambda_peak=250_000, burst_sec=0.2,
      )
      assert size == 16 * 1024 * 1024
      assert size % 4096 == 0 and (size & (size - 1)) == 0
      slots = size // 256
      assert ringbuf_drop_prob(40_000 / 50_000, slots) <= 1e-6

  def test_detects_volatile_exec_memfd_and_ptrace_without_benign_noise():
      alerts = [
          evaluate_kernel_event({"syscall": "execve", "exe": "/dev/shm/worker", "uid": 1000}),
          evaluate_kernel_event({"syscall": "memfd_create", "proc": "nginx", "flags": "MFD_CLOEXEC"}),
          evaluate_kernel_event({"syscall": "ptrace", "request": "PTRACE_ATTACH", "proc": "app"}),
      ]
      assert all(a is not None and a["severity"] == "HIGH" for a in alerts)
      assert evaluate_kernel_event({"syscall": "execve", "exe": "/usr/bin/ls", "uid": 1000}) is None

  def test_nonzero_ringbuf_drop_triggers_integrity_alert():
      alert = evaluate_kernel_event({"metric": "ringbuf_drops", "count": 3})
      assert alert is not None and alert["rule"] == "Telemetry Ringbuf Saturation"
  ```,
  lang: "python",
  title: "test_ebpf_policy.py — Verificación de capacidad ringbuf y cobertura de tracepoints",
)

=== Remediación

El parche redimensiona `BPF_MAP_TYPE_RINGBUF` a `16` MiB (`16777216` B) conforme al modelo matemático anterior, habilita alertas inmediatas desde el primer descarte registrado por CPU y activa reglas defensivas específicas sobre los tres `tracepoints` críticos (`execve`, `memfd_create` y `ptrace`).

#code-block(
  ```diff
  --- a/ebpf_falco_policy.yaml
  +++ b/ebpf_falco_policy.yaml
  @@ -1,14 +1,33 @@
   ebpf_telemetry:
     map_type: BPF_MAP_TYPE_RINGBUF
  -  # Defecto 1: anillo de 4 KiB insuficiente ante ráfagas (> 16 eventos de 256 B)
  -  ringbuf_bytes: 4096
  -  # Defecto 2: descartes silenciosos sin alerta operativa
  -  drop_alert_threshold: null
  +  ringbuf_bytes: 16777216
  +  drop_counter_map: BPF_MAP_TYPE_PERCPU_ARRAY
  +  drop_alert_threshold: 1
     tracepoints:
       - syscalls:sys_enter_execve
  +    - syscalls:sys_enter_memfd_create
  +    - syscalls:sys_enter_ptrace
   
   rules:
  -  # Defecto 3: regla genérica sin cobertura para memfd_create ni ptrace
  -  - rule: Generic Execve Audit
  -    condition: evt.type = execve
  -    output: "execve detected (proc=%proc.name)"
  -    priority: INFO
  +  - rule: Execution From Volatile Directory
  +    condition: >
  +      evt.type = execve and
  +      (proc.exepath startswith /tmp/ or proc.exepath startswith /dev/shm/)
  +    output: "Volatile execve (user=%user.name pid=%proc.pid exe=%proc.exepath)"
  +    priority: HIGH
  +
  +  - rule: Anonymous Memory Descriptor Creation
  +    condition: >
  +      evt.type = memfd_create and
  +      not proc.name in (java, node, chrome, systemd)
  +    output: "Unexpected memfd_create (proc=%proc.name pid=%proc.pid)"
  +    priority: HIGH
  +
  +  - rule: Unauthorized Process Ptrace Attach
  +    condition: >
  +      evt.type = ptrace and
  +      evt.arg.request in (PTRACE_ATTACH, PTRACE_SEIZE, PTRACE_POKETEXT) and
  +      not proc.name in (gdb, strace, lldb)
  +    output: "Cross-process ptrace (proc=%proc.name target=%evt.arg.pid)"
  +    priority: HIGH
  ```,
  lang: "diff",
  title: "ebpf_falco_policy.patch — Dimensionamiento de 16 MiB y reglas defensivas sobre tracepoints",
)

#callout(kind: "rojo", title: "Detección de Ejecución Anónima sin Respaldo en Disco")[
  La secuencia `memfd_create` seguida de escritura en el descriptor anónimo y llamada `execveat` con `AT_EMPTY_PATH` evita dejar archivos en el sistema de archivos persistente, reduciendo la visibilidad de herramientas que solo inspeccionan disco. Observar ambos eventos directamente desde los `tracepoints` del núcleo y correlacionar `/proc/<pid>/fd` expone estas ejecuciones en tiempo real antes de que el proceso finalice.
]

== Clasificación de Artefactos mediante YARA

=== Fundamento Teórico

Tras adquirir binarios desde `/proc/<pid>/exe` o aislar archivos sospechosos de un incidente, los analistas necesitan clasificar rápidamente grandes volúmenes de artefactos mediante criterios reproducibles. *YARA* proporciona un motor declarativo de coincidencia de patrones que trasciende la simple búsqueda de cadenas literales gracias a sus módulos estructurales `elf` y `math`.

Las firmas basadas únicamente en cadenas ASCII resultan operativamente frágiles: una ligera recompilación las invalida y, peor aún, cadenas demasiado genéricas disparan falsos positivos masivos sobre utilidades del sistema operativo. La clasificación estructural robusta sobre binarios *ELF* (*Executable and Linkable Format*) combina tres dimensiones ortogonales:

1. *Validación de cabecera y límites*: comprobación del número mágico `ELF` en los primeros cuatro bytes (`uint32(0) == 0x464c457f` en orden *little-endian*) y restricción del tamaño máximo (`filesize < 10MB`) para descartar instantáneamente ficheros de texto, registros o volcados masivos.
2. *Invariantes de segmentos y secciones*: inspección de cabeceras de programa (`elf.segments`) y tablas de secciones (`elf.sections`) en busca de anomalías estructurales tales como segmentos `PT_LOAD` simultáneamente escribibles y ejecutables (`PF_W` y `PF_X`), incompatibles con la política defensiva `W^X` (*Write XOR Execute*) de compiladores modernos endurecidos.
3. *Entropía de Shannon por sección*: medida de incertidumbre estadística de la distribución de bytes en una sección de tamaño $N$, definida como:

$ H(X) = - sum_(i=0)^(255) p_i log_2(p_i) quad "bits/byte" $

donde $p_i$ representa la frecuencia empírica del valor de byte $i$ ($0 <= H(X) <= 8$). Mientras el código máquina nativo `x86-64` sin empaquetar suele situarse en $H in [5.5, 6.6]$, las secciones comprimidas, cifradas o empaquetadas de forma anómala superan habitualmente $H > 7.2$ bits/byte.

Ninguna regla YARA debe promoverse a producción sin validación empírica sobre un corpus de referencia benigno (binarios estándar de `/usr/bin`, `/usr/sbin` y `/lib`) y un conjunto de prueba controlado, midiendo formalmente la tasa de verdaderos positivos (`TPR`), la tasa de falsos positivos (`FPR`) y la precisión (`PPV`):

$ "TPR" = "TP" / ("TP" + "FN"), wide "FPR" = "FP" / ("FP" + "TN"), wide "PPV" = "TP" / ("TP" + "FP") $

En entornos corporativos donde un escáner evalúa $10^5$ binarios por ciclo, incluso una tasa aparentemente baja de $"FPR" = 10^(-2)$ generaría mil alertas falsas por barrido, saturando al equipo de respuesta; por ello, las reglas estructurales defensivas deben calibrarse para mantener $"FPR" <= 10^(-4)$ sobre corpus benignos representativos.

=== Fronteras de Confianza

Todo artefacto recolectado durante un incidente constituye *entrada binaria no confiable*. Un archivo `ELF` malformado —con tablas de secciones truncadas, desplazamientos solapados o tamaños declarados contradictorios— puede provocar consumo desmedido de memoria o degradación de CPU en expresiones regulares mal acotadas (*ReDoS*). En consecuencia, el motor YARA debe operar en un trabajador aislado sin privilegios (`seccomp`, espacios de nombres separados, montaje de solo lectura de los artefactos y tiempo límite estricto por archivo mediante `-a` / `timeout`), separando estrictamente la zona de análisis del almacenamiento maestro de evidencia.

#diagram-frame(
  caption: [Clasificación estructural de artefactos ELF con YARA en entorno aislado y calibración frente a corpus benignos.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#1e3a8a"),
    edge-stroke: 0.8pt + rgb("#475569"),
    node((0, 0), [*Artefactos Capturados* \ Binarios `/proc/<pid>/exe` \ Montaje solo lectura], fill: rgb("#f3f6fb"), inset: 7pt, corner-radius: 3pt),
    node((1, 0), [*Trabajador YARA* \ Sandbox `seccomp` \ Módulos `elf` + `math`], fill: rgb("#ffffff"), inset: 7pt, corner-radius: 3pt),
    node((2, 0), [*Evaluación Empírica* \ Métricas `TPR` / `FPR` \ Veredicto y triaje], fill: rgb("#f3f9f5"), stroke: 0.8pt + rgb("#14532d"), inset: 7pt, corner-radius: 3pt),
    node((0, 1), [*Corpus Benigno* \ `/usr/bin`, `/lib` \ Línea base de control], fill: rgb("#f2f8fa"), stroke: 0.8pt + rgb("#155e75"), inset: 7pt, corner-radius: 3pt),
    node((1, 1), [*Reglas Calibradas* \ Magia `ELF`, `W|X` \ $H(X) > 7.2$ bits/B], fill: rgb("#fcf6f3"), stroke: 0.8pt + rgb("#9a3412"), inset: 7pt, corner-radius: 3pt),
    node((2, 1), [*Cuarentena y Reporte* \ Hash `SHA-256` \ Caso documentado], fill: rgb("#f6f4fb"), stroke: 0.8pt + rgb("#4c1d95"), inset: 7pt, corner-radius: 3pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[muestras], label-side: top, label-sep: 4pt),
    edge((0, 1), (1, 0), "->", label: text(size: 7pt)[calibración], label-side: left, label-sep: 4pt),
    edge((1, 1), (1, 0), "->", label: text(size: 7pt)[política], label-side: right, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[coincidencias], label-side: top, label-sep: 4pt),
    edge((2, 0), (2, 1), "->", label: text(size: 7pt)[clasificación], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

La siguiente regla YARA incompleta ejemplifica un antipatrón clásico de ingeniería de detección: busca una única cadena ASCII genérica (`/tmp/`) sin verificar la cabecera `ELF`, sin acotar el tamaño del archivo y sin inspeccionar permisos de segmentos ni entropía. En un servidor Linux real, esta regla dispara falsos positivos sobre decenas de binarios legítimos, scripts de administración y bibliotecas del sistema.

#code-block(
  ```yara
  rule Suspicious_Linux_Artifact_Incomplete {
      meta:
          description = "Regla sobregeneralizada sin guardas estructurales"
      strings:
          // Defecto 1: cadena ASCII genérica presente en utilidades benignas
          $tmp_path = "/tmp/" ascii
      condition:
          // Defecto 2: omite verificación mágica ELF, filesize, flags W|X y entropía
          $tmp_path
  }
  ```,
  lang: "yara",
  title: "elf_structural_incomplete.yar — Regla YARA sobregeneralizada propensa a falsos positivos",
)

=== Verificación de Invariantes

La validación en `pytest` verifica la exactitud del cálculo de entropía de Shannon, asegura una tasa de falsos positivos igual a cero ($"FPR" = 0.0$) sobre un conjunto sintético de utilidades y guiones benignos que contienen rutas temporales legítimas, y comprueba la detección positiva sobre artefactos `ELF` con anomalías estructurales combinadas (`W|X` más sección de alta entropía).

#code-block(
  ```python
  import pytest
  from yara_classifier import (
      ElfSample,
      evaluate_corpus,
      match_structural_rule,
      shannon_entropy,
  )

  def test_shannon_entropy_bounds():
      assert shannon_entropy(b"\x00" * 4096) == pytest.approx(0.0, abs=1e-9)
      uniform_bytes = bytes(range(256)) * 16
      assert shannon_entropy(uniform_bytes) == pytest.approx(8.0, abs=1e-6)

  def test_zero_false_positives_on_benign_corpus_and_detects_wx_packed_elf():
      benign_corpus = [
          ElfSample(magic=b"#!/b", size=512, has_wx_segment=False, max_sec_entropy=4.8, text=b"/tmp/app"),
          ElfSample(magic=b"\x7fELF", size=65_536, has_wx_segment=False, max_sec_entropy=6.1, text=b"/tmp/sock"),
          ElfSample(magic=b"\x7fELF", size=120_000, has_wx_segment=False, max_sec_entropy=7.4, text=b"zlib_data"),
      ]
      anomalous_corpus = [
          ElfSample(magic=b"\x7fELF", size=48_000, has_wx_segment=True, max_sec_entropy=7.65, text=b""),
      ]
      metrics = evaluate_corpus(anomalous_corpus, benign_corpus)
      assert metrics["fpr"] == 0.0
      assert metrics["tpr"] == 1.0
      assert metrics["ppv"] == 1.0
      assert not match_structural_rule(benign_corpus[1])
  ```,
  lang: "python",
  title: "test_yara_classifier.py — Evaluación empírica de entropía, TPR y FPR",
)

=== Remediación

El parche reemplaza la búsqueda ingenua de cadenas por una regla estructural defensiva que importa los módulos `elf` y `math`, exige cabecera `ELF` válida y cota de tamaño (`filesize < 10MB`), verifica la existencia simultánea de un segmento `PT_LOAD` con permisos `PF_W` y `PF_X` junto con una sección de entropía de Shannon superior a `7.2` bits/byte, eliminando drásticamente los falsos positivos sobre el sistema base.

#code-block(
  ```diff
  --- a/elf_structural.yar
  +++ b/elf_structural.yar
  @@ -1,10 +1,22 @@
  -rule Suspicious_Linux_Artifact_Incomplete {
  +import "elf"
  +import "math"
  +
  +rule ELF_WX_High_Entropy_Anomaly {
       meta:
  -        description = "Regla sobregeneralizada sin guardas estructurales"
  -    strings:
  -        // Defecto 1: cadena ASCII genérica presente en utilidades benignas
  -        $tmp_path = "/tmp/" ascii
  +        description = "Detecta binarios ELF con segmento PT_LOAD W|X y sección de alta entropía"
  +        confidence = "high"
  +        calibration = "validated_against_linux_base_corpus"
       condition:
  -        // Defecto 2: omite verificación mágica ELF, filesize, flags W|X y entropía
  -        $tmp_path
  +        uint32(0) == 0x464c457f and
  +        filesize < 10MB and
  +        for any i in (0 .. elf.number_of_segments - 1) : (
  +            elf.segments[i].type == elf.PT_LOAD and
  +            (elf.segments[i].flags & elf.PF_W) != 0 and
  +            (elf.segments[i].flags & elf.PF_X) != 0
  +        ) and
  +        for any s in (0 .. elf.number_of_sections - 1) : (
  +            elf.sections[s].size >= 4096 and
  +            math.entropy(elf.sections[s].offset, elf.sections[s].size) > 7.2
  +        )
   }
  ```,
  lang: "diff",
  title: "elf_structural.patch — Regla YARA estructural con validación ELF, W|X y entropía",
)

#callout(kind: "morado", title: "Calibración Empírica frente a Corpus Benignos")[
  La calidad de una regla YARA no se mide únicamente por su sensibilidad (`TPR`) ante muestras anómalas conocidas, sino por su especificidad frente a compilaciones legítimas de la distribución Linux en uso. Mantener un repositorio continuo de control con binarios firmados de `/usr/bin` y `/lib`, y ejecutar pruebas de regresión automáticas antes de publicar cada regla, previene tormentas de falsos positivos en producción y preserva la capacidad de respuesta del equipo forense.
]
