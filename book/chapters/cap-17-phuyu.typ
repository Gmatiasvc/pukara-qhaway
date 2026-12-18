#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "XVII",
  quechua: "Phuyu",
  quechua-meaning: "Gobierno de identidad, clústeres y suministros",
  title: "Infraestructura Nativa de Nube",
  summary: "Modelado formal de políticas Cloud IAM y metadatos IMDSv2, endurecimiento del plano de control de Kubernetes mediante RBAC y PodSecurity, aislamiento de pipelines CI/CD con federación OIDC e integridad criptográfica de la cadena de suministro de software.",
  accent: rgb("#1e3a8a"),
)

== Gobierno de Infraestructura en la Nube

En las arquitecturas nativas de la nube (_cloud-native_), el perímetro de red tradicional deja de constituir la frontera primaria de autorización. Los recursos de cómputo, almacenamiento y orquestación se aprovisionan de manera declarativa y efímera, de modo que la seguridad del sistema depende de tres estructuras matemáticas verificables: el álgebra de evaluación de identidades y accesos (_Identity and Access Management_, IAM), el aislamiento formal del plano de control de contenedores (Kubernetes) y la integridad criptográfica del grafo dirigido acíclico de dependencias y artefactos de compilación.

El concepto quechua _Phuyu_ (nube) captura esta dualidad operativa: una infraestructura elástica que abstrae el hardware físico, pero cuya superficie de confianza se fragmenta en identidades delegadas, metadatos de instancia, _tokens_ de servicio, corredores de integración continua y repositorios de paquetes. El diseño defensivo riguroso exige reemplazar las configuraciones implícitas por invariantes verificables en tiempo de compilación, admisión y ejecución.

=== Evaluación Formal de Políticas IAM y Grafos de Delegación

Una solicitud de acceso en un proveedor de nube se modela como una tupla $q = (p, a, r, c)$, donde $p in P$ representa el principal autenticado, $a in A$ la acción invocada, $r in R$ el recurso destino y $c in C$ el conjunto de claves de contexto (como dirección IP origen, etiqueta de recurso o atributos de sesión OIDC). Cada política aplicable $pi in Pi(q)$ aporta declaraciones de efecto `"allow"` o `"deny"` condicionadas por un predicado booleano sobre $c$.

La función de decisión $E(q) in {"allow", "deny"}$ obedece la regla de precedencia estricta _Explicit Deny > Allow_ con denegación implícita por defecto:

$ E(q) = "allow" <==> (exists pi in Pi_"id"(q) union Pi_"res"(q) : "Allow"(pi, q)) and (forall pi in Pi_"all"(q) : not "Deny"(pi, q)) and "Bound"(q) $

donde $Pi_"all"(q)$ incluye políticas de identidad ($Pi_"id"$), políticas basadas en recursos ($Pi_"res"$), políticas de control de servicio organizacional (_Service Control Policies_, SCP) y límites de permisos (_Permission Boundaries_). El término $"Bound"(q)$ exige la intersección positiva de todas las capas restrictivas activas:

$ "Eff"(p) = ("Allow"_"id"(p) inter "Allow"_"scp"(p) inter "Allow"_"pb"(p)) without "Deny"_"all"(p) $

Para auditar escalaciones de privilegios no triviales, el conjunto de identidades y roles asumibles se representa como un grafo dirigido de delegación $G_"iam" = (V, E_"del")$, donde cada arista $(u, v) in E_"del"$ indica que la identidad $u$ posee permiso para asumir o invocar privilegios efectivos de $v$ (por ejemplo, mediante `sts:AssumeRole` o `iam:PassRole`). La clausura transitiva $E_"del"^+$ determina el conjunto de identidades alcanzables desde un principal inicial $u_0$:

$ "Reach"(u_0) = { v in V : (u_0, v) in E_"del"^+ } $

Un diseño de mínimo privilegio requiere que, para todo principal operativo no administrativo $u_0$, el conjunto $"Reach"(u_0)$ permanezca disjunto del conjunto de nodos administrativos críticos $V_"admin"$, es decir:

$ "Reach"(u_0) inter V_"admin" = emptyset $

=== Matriz de Autorización RBAC y Retículo PodSecurity en Kubernetes

En Kubernetes, toda operación sobre el servidor de API (`kube-apiserver`) se evalúa mediante la matriz de control de acceso basado en roles (_Role-Based Access Control_, RBAC). Cada sujeto $s$ (usuario, grupo o `ServiceAccount`) acumula permisos aditivos sin reglas de denegación explícita dentro de RBAC nativo. Sea $M_"rbac"(s, n)$ el conjunto de pares verbo-recurso autorizados para el sujeto $s$ dentro del espacio de nombres (_namespace_) $n in N$:

$ M_"rbac"(s, n) = union.big_(b in B_"ns"(s, n)) "Rules"(b) union union.big_(g in B_"cl"(s)) "Rules"(g) $

donde $B_"ns"$ denota los `RoleBinding` locales al _namespace_ $n$ y $B_"cl"$ los `ClusterRoleBinding` de alcance global. La ausencia de un operador de denegación implica que cualquier asignación excesiva en $B_"cl"$ propaga privilegios sobre todos los _namespaces_ del clúster. Complementariamente, los estándares de admisión `PodSecurity` definen un orden parcial sobre los perfiles de aislamiento de contenedores:

$ "privileged" << "baseline" << "restricted" $

Un _pod_ $k$ satisface el invariante defensivo en producción si su especificación de seguridad $"Spec"(k)$ pertenece al conjunto de configuraciones admitidas bajo el perfil `"restricted"` y no monta volúmenes del anfitrión (`hostPath`) ni proyecta credenciales innecesarias del plano de control.

=== Integridad Criptográfica en Grafos de Dependencias y Artefactos

El ecosistema moderno de compilación transforma código fuente en artefactos desplegables a través de un grafo dirigido acíclico de dependencias $D_"dep" = (U, E_"dep")$, donde cada vértice $u_i in U$ representa un paquete, acción de CI o capa de imagen OCI con una versión declarada $v_i$ y un contenido binario $b_i$. La integridad de la compilación se verifica mediante un predicado criptográfico basado en funciones _hash_ resistentes a colisiones (`SHA-256`):

$ "Verify"(D_"dep") <==> forall u_i in U : H_"sha"(b_i) = h_i^* and "Src"(u_i) in R_"trust"(u_i) $

donde $h_i^*$ es el resumen criptográfico fijado en un archivo de bloqueo (_lockfile_) o manifiesto inmutable, y $R_"trust"(u_i)$ especifica el registro autorizado para el espacio de nombres de $u_i$. Cuando una herramienta de resolución omite la verificación de $h_i^*$ o prioriza versiones numéricamente superiores procedentes de registros públicos externos sobre registros privados internos, el invariante $"Verify"(D_"dep")$ colapsa y la cadena de suministro queda expuesta a sustitución de código.

#diagram-frame(
  caption: [Plano unificado de confianza _cloud-native_: interacción entre el plano de identidades IAM/OIDC, el plano de control de Kubernetes y la cadena criptográfica de suministro.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Identidad Cloud & OIDC*\ Políticas IAM, SCP\ e IMDSv2], shape: rect, fill: rgb("#e8f1fa"), stroke: rgb("#1e3a5f")),
    node((1, 0), [*Plano de Control K8s*\ RBAC por _namespace_\ y `PodSecurity`], shape: rect, fill: rgb("#e8f5e9"), stroke: rgb("#1b5e20")),
    node((2, 0), [*Cadena de Suministro*\ Pipelines OIDC, _hashes_\ y _digests_ OCI], shape: rect, fill: rgb("#f3e8ff"), stroke: rgb("#4a148c")),
    node((0, 1), [Tokens efímeros\ TTL acotado ($h <= 1$)], shape: rect, fill: rgb("#f8fafc"), stroke: rgb("#64748b")),
    node((1, 1), [Admisión declarativa\ sin `hostPath` ni `root`], shape: rect, fill: rgb("#f8fafc"), stroke: rgb("#64748b")),
    node((2, 1), [Procedencia SLSA\ y verificación `SHA-256`], shape: rect, fill: rgb("#f8fafc"), stroke: rgb("#64748b")),
    edge((0, 0), (1, 0), "<->", label: text(size: 7pt)[Federación], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", label: text(size: 7pt)[Admisión], label-side: top, label-sep: 4pt),
    edge((0, 0), (0, 1), "->"),
    edge((1, 0), (1, 1), "->"),
    edge((2, 0), (2, 1), "->"),
  )
]

La siguiente tabla sintetiza las cuatro fronteras críticas que se analizan y endurecen a lo largo de este capítulo, vinculando cada propiedad matemática con su control de ingeniería verificable.

#table(
  columns: (auto, 1fr, 1fr),
  align: left,
  inset: 7pt,
  [*Dominio y Frontera*], [*Invariante Formal*], [*Control Defensivo Principal*],
  [Cloud IAM, IMDS y S3], [$E(q) = "allow"$ con $h <= 1$ y $"Reach"(u) inter V_"admin" = emptyset$], [`IMDSv2` obligatorio, límite de saltos en 1, ARN acotado y bloqueo público en S3],
  [Plano de Control Kubernetes], [$M_"rbac"(s, n)$ local y $"Spec"(k) in "restricted"$], [`automountServiceAccountToken: false`, `Role` por _namespace_ y sin `hostPath`],
  [Aislamiento CI/CD y OIDC], [$"Trust"("PR") != "Trust"("main")$ y $Delta t_"oidc" << Delta t_"static"$], [Separación de disparadores, OIDC efímero con `sub` acotado y acciones por SHA],
  [Cadena de Suministro], [$forall u_i : H_"sha"(b_i) = h_i^*$ y $"Src"(u_i) in R_"trust"$], [_Hash pinning_ en `pip` / `npm`, reserva de _scopes_ privados y _digests_ `@sha256`],
)

#callout(kind: "azul", title: "Principio Rector: Confianza Cero Verificable en Infraestructura Declarativa")[
  En entornos _cloud-native_, la seguridad no se demuestra inspeccionando manualmente instancias activas, sino verificando invariantes sobre las definiciones declarativas (Terraform, manifiestos YAML, flujos CI/CD y _lockfiles_) antes de su despliegue. Todo permiso implícito, secreto estático de larga duración o artefacto no fijado criptográficamente introduce una desviación medible respecto al principio de mínimo privilegio.
]


== Control de Identidad IAM y Metadatos

Esta sección examina tres superficies críticas de infraestructura en la nube que suelen fallar de manera acoplada: la concesión de permisos excesivos en políticas IAM, la exposición de credenciales temporales a través del servicio de metadatos de instancia (_Instance Metadata Service_, IMDS) y la configuración laxa de acceso a depósitos de objetos (`S3`). Desde la perspectiva de ingeniería defensiva, el objetivo es establecer fronteras estrictas tanto en el plano de red local de la instancia como en el motor de evaluación de políticas del proveedor.

=== Fundamento Teórico

La autorización efectiva sobre un objeto $r in R_"s3"$ bajo una solicitud $q = (p, a, r, c)$ depende de la conjunción entre las políticas de identidad asociadas al rol asumido por la instancia, las políticas de recurso del depósito y la configuración global de bloqueo de acceso público (_Block Public Access_, BPA). Sea $B_"pub"(r) in {0, 1}$ la bandera que indica si los cuatro controles BPA del depósito $r$ están activos. El conjunto de operaciones permitidas al exterior de la cuenta $A_"ext"(r)$ satisface:

$ B_"pub"(r) = 1 ==> forall p in.not P_"acct" : E(p, a, r, c) = "deny" $

Para solicitudes internas procedentes de un rol $p in P_"acct"$, el principio de mínimo privilegio exige que el conjunto de acciones autorizadas $A_p$ y el conjunto de prefijos de recurso $R_p$ sean subconjuntos finitos y explícitos, excluyendo comodines universales (`"*"`):

$ "LeastPriv"(pi) <==> ("*" in.not "Actions"(pi)) and ("*" in.not "Resources"(pi)) and (forall a in "Actions"(pi) : a in A_"req") $

En el plano de emisión de credenciales de instancia, el servicio de metadatos escucha en la dirección de enlace local `169.254.169.254`. En su primera versión (`IMDSv1`), el protocolo sigue un modelo petición-respuesta sin estado basado exclusivamente en `GET`, lo que permite que cualquier componente capaz de emitir una lectura HTTP arbitraria hacia el enlace local obtenga credenciales temporales `STS`. La segunda versión (`IMDSv2`) introduce un protocolo orientado a sesiones en dos fases: primero exige una petición `PUT` hacia `/latest/api/token` con el encabezado `X-aws-ec2-metadata-token-ttl-seconds` (acotando la vida útil $tau_"tok"$), y posteriormente valida el _token_ recibido en el encabezado `X-aws-ec2-metadata-token`.

Adicionalmente, el parámetro `http_put_response_hop_limit` fija el valor inicial del campo _Time-To-Live_ (TTL) IPv4 de la respuesta `PUT` del servicio de metadatos. Si una instancia ejecuta contenedores detrás de un puente de red virtual o un _proxy_ inverso, cada salto de encaminamiento decrementa el TTL en una unidad. Modelando el número de saltos de capa 3 entre el origen de la petición y el hipervisor como $h in NN$, la recepción del _token_ de sesión está gobernada por:

$ "DeliverToken"(h, L_"hop") <==> (h <= L_"hop") and ("Method" = "PUT") and ("X-Forwarded-For" in.not H_"req") $

Fijar $L_"hop" = 1$ garantiza matemáticamente que la respuesta que transporta el _token_ de sesión `IMDSv2` sea descartada por la pila IP al atravesar un salto adicional de enrutamiento hacia subredes de contenedores o _proxies_ intermedios ($h >= 2 ==> "DeliverToken" = "false"$).

=== Fronteras de Confianza

Una arquitectura resiliente separa la identidad del sistema operativo anfitrión de las cargas de trabajo que procesan entradas no confiables. Al combinar `http_tokens = "required"` con `http_put_response_hop_limit = 1`, la interfaz de metadatos queda confinada al espacio de red inmediato del anfitrión. Paralelamente, las credenciales temporales emitidas por `STS` quedan restringidas mediante una política IAM sin comodines, vinculada a un único prefijo de depósito `S3` y reforzada con una condición de transporte cifrado (`aws:SecureTransport = true`).

#diagram-frame(
  caption: [Fronteras de confianza en nube: aislamiento de sesión `IMDSv2` mediante límite de saltos `TTL = 1` y evaluación estricta de mínimo privilegio sobre `S3`.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Carga de Trabajo*\ Contenedor / Proxy\ ($h >= 2$ saltos)], shape: rect, fill: rgb("#fdecea"), stroke: rgb("#b71c1c")),
    node((1, 0), [*Anfitrión EC2*\ Pila IPv4\ `hop_limit = 1`], shape: rect, fill: rgb("#fff4e5"), stroke: rgb("#e65100")),
    node((2, 0), [*IMDSv2 & STS*\ Token `PUT`\ `http_tokens = required`], shape: rect, fill: rgb("#e8f1fa"), stroke: rgb("#1e3a5f")),
    node((1, 1), [*Política IAM*\ Acciones finitas\ y ARN acotado], shape: rect, fill: rgb("#e8f5e9"), stroke: rgb("#1b5e20")),
    node((2, 1), [*Bucket S3*\ BPA activo +\ `SecureTransport`], shape: rect, fill: rgb("#e8f5e9"), stroke: rgb("#1b5e20")),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[Descartado], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", label: text(size: 7pt)[Sesión PUT], label-side: top, label-sep: 4pt),
    edge((2, 0), (1, 1), "->", label: text(size: 7pt)[Credencial], label-side: left, label-sep: 4pt),
    edge((1, 1), (2, 1), "->", label: text(size: 7pt)[Lectura], label-side: bottom, label-sep: 4pt),
  )
]

Obsérvese cómo la defensa actúa en profundidad: incluso si un error de aplicación permite redirigir peticiones HTTP internas, la ausencia de soporte para `PUT` con encabezados personalizados y el límite de saltos impiden adquirir el _token_ `IMDSv2`; y aun si una identidad válida operara desde el anfitrión, la política IAM impide listar otros depósitos, modificar configuraciones de cifrado o acceder a prefijos ajenos al servicio.

=== Diagnóstico del Defecto

El siguiente manifiesto declarativo en formato Terraform JSON (`infra_insecure.tf.json`) ilustra tres defectos arquitectónicos recurrentes en auditorías de nube: metadatos configurados en modo `optional` con límite de saltos permisivo (`2`), una política IAM con acciones y recursos comodín (`"s3:*"` sobre `"*"`), y un depósito `S3` sin bloqueo de acceso público habilitado.

#code-block(
  title: "Definición IaC vulnerable para análisis de causa raíz (src/cloud/infra_insecure.tf.json)",
  lang: "json",
  ```json
  {
    "resource": {
      "aws_instance": {
        "app_node": {
          "ami": "ami-0c55b159cbfafe1f0",
          "instance_type": "t3.micro",
          "metadata_options": {
            "http_endpoint": "enabled",
            "http_tokens": "optional",
            "http_put_response_hop_limit": 2
          }
        }
      },
      "aws_iam_policy": {
        "app_storage_policy": {
          "name": "app-storage-policy",
          "policy": {
            "Version": "2012-10-17",
            "Statement": [
              {
                "Sid": "BroadStorageAccess",
                "Effect": "Allow",
                "Action": ["s3:*"],
                "Resource": "*"
              }
            ]
          }
        }
      },
      "aws_s3_bucket_public_access_block": {
        "telemetry_bpa": {
          "bucket": "pukara-telemetry-prod",
          "block_public_acls": false,
          "block_public_policy": false,
          "ignore_public_acls": false,
          "restrict_public_buckets": false
        }
      }
    }
  }
  ```
)

La causa raíz combina la persistencia de compatibilidad heredada (`IMDSv1` permitido mediante `"http_tokens": "optional"`) con permisos excesivamente amplios que incumplen la condición $"LeastPriv"(pi)$. Para detectar automáticamente estas desviaciones antes de aplicar cambios de infraestructura, se implementa una batería de pruebas unitarias defensivas en `pytest` que valida las invariantes estructurales del archivo JSON y evalúa formalmente una denegación explícita frente a accesos no cifrados.

#code-block(
  title: "Validador unitario defensivo de IAM, IMDSv2 y S3 (src/cloud/test_cloud_policy.py)",
  lang: "python",
  ```python
  import json
  from pathlib import Path

  SPEC_PATH = Path("src/cloud/infra.tf.json")

  def load_spec():
      return json.loads(SPEC_PATH.read_text(encoding="utf-8"))

  def test_imdsv2_required_and_single_hop():
      spec = load_spec()
      meta = spec["resource"]["aws_instance"]["app_node"]["metadata_options"]
      assert meta["http_endpoint"] == "enabled"
      assert meta["http_tokens"] == "required"
      assert meta["http_put_response_hop_limit"] == 1

  def test_iam_policy_least_privilege_and_tls():
      spec = load_spec()
      policy = spec["resource"]["aws_iam_policy"]["app_storage_policy"]["policy"]
      statements = policy["Statement"]
      allow_stmts = [s for s in statements if s["Effect"] == "Allow"]
      deny_stmts = [s for s in statements if s["Effect"] == "Deny"]
      assert len(allow_stmts) >= 1
      for stmt in allow_stmts:
          actions = stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]]
          resources = stmt["Resource"] if isinstance(stmt["Resource"], list) else [stmt["Resource"]]
          assert all("*" not in act for act in actions), "Wildcard action forbidden"
          assert all(res != "*" and res.startswith("arn:aws:s3:::pukara-telemetry-prod/ingest/") for res in resources)
      assert any(
          s.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport") == "false"
          for s in deny_stmts
      ), "Explicit Deny for non-TLS transport required"

  def test_s3_block_public_access_enabled():
      spec = load_spec()
      bpa = spec["resource"]["aws_s3_bucket_public_access_block"]["telemetry_bpa"]
      for flag in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"):
          assert bpa[flag] is True
  ```
)

=== Remediación

La remediación integral aplica tres transformaciones simultáneas sobre la plantilla declarativa: exige `IMDSv2` con `http_put_response_hop_limit` fijado en `1`, sustituye la política IAM comodín por una declaración de mínimo privilegio limitada a `s3:GetObject` y `s3:PutObject` sobre el prefijo `ingest/` acompañada de una cláusula `Deny` explícita para tráfico sin TLS (`aws:SecureTransport = false`), y activa las cuatro protecciones de bloqueo de acceso público del depósito `S3`.

#code-block(
  title: "Parche defensivo de infraestructura IAM, IMDSv2 y S3 (src/cloud/hardening.diff)",
  lang: "diff",
  ```diff
  --- a/src/cloud/infra.tf.json
  +++ b/src/cloud/infra.tf.json
  @@ -6,8 +6,8 @@
           "instance_type": "t3.micro",
           "metadata_options": {
             "http_endpoint": "enabled",
  -          "http_tokens": "optional",
  -          "http_put_response_hop_limit": 2
  +          "http_tokens": "required",
  +          "http_put_response_hop_limit": 1
           }
         }
       },
  @@ -18,10 +18,22 @@
           "policy": {
             "Version": "2012-10-17",
             "Statement": [
               {
  -              "Sid": "BroadStorageAccess",
  +              "Sid": "ScopedIngestObjectRW",
                 "Effect": "Allow",
  -              "Action": ["s3:*"],
  -              "Resource": "*"
  +              "Action": ["s3:GetObject", "s3:PutObject"],
  +              "Resource": ["arn:aws:s3:::pukara-telemetry-prod/ingest/*"]
  +            },
  +            {
  +              "Sid": "DenyInsecureTransport",
  +              "Effect": "Deny",
  +              "Action": ["s3:*"],
  +              "Resource": ["arn:aws:s3:::pukara-telemetry-prod", "arn:aws:s3:::pukara-telemetry-prod/*"],
  +              "Condition": { "Bool": { "aws:SecureTransport": "false" } }
               }
             ]
           }
  @@ -31,10 +43,10 @@
       "aws_s3_bucket_public_access_block": {
         "telemetry_bpa": {
           "bucket": "pukara-telemetry-prod",
  -        "block_public_acls": false,
  -        "block_public_policy": false,
  -        "ignore_public_acls": false,
  -        "restrict_public_buckets": false
  +        "block_public_acls": true,
  +        "block_public_policy": true,
  +        "ignore_public_acls": true,
  +        "restrict_public_buckets": true
         }
       }
     }
  ```
)

#callout(kind: "verde", title: "Defensa en Profundidad con SCP y VPC Endpoints")[
  A escala organizacional, el endurecimiento individual de instancias debe complementarse con una _Service Control Policy_ (SCP) que rechace la creación de instancias sin `ec2:MetadataHttpTokens = required` y con puntos de enlace _Gateway_ en la VPC (`aws:SourceVpce`) para restringir las lecturas de `S3` exclusivamente a tráfico originado dentro de la red privada autorizada.
]


== Endurecimiento del Plano Kubernetes

Esta sección aborda la protección del plano de control de Kubernetes y de los nodos de ejecución (_worker nodes_). En un clúster multiinquilino, dos decisiones de configuración definen la contención de un compromiso en espacio de usuario: la exposición innecesaria de credenciales de `ServiceAccount` hacia el servidor de API (`kube-apiserver`) y el grado de aislamiento del núcleo y del sistema de archivos anfitrión impuesto a los contenedores durante la fase de admisión.

=== Fundamento Teórico

Cada petición autenticada al servidor de API de Kubernetes se representa como una tupla $(s, v, r, g, n)$, donde $s$ es el sujeto (por ejemplo, `system:serviceaccount:payments:worker`), $v in V_"k8s"$ es el verbo HTTP semántico (`get`, `list`, `watch`, `create`, `patch`, `delete`), $r$ es el tipo de recurso, $g$ el grupo de API y $n in N$ el _namespace_ objetivo. Dado que RBAC es estrictamente aditivo, la concesión efectiva de permisos se evalúa por unión:

$ "Authz"_"k8s"(s, v, r, g, n) <==> exists rho in "Bindings"(s, n) : (v, r, g) in "Policy"(rho) $

Para contener el radio de impacto (_blast radius_) de una carga de trabajo desplegada en el _namespace_ $n_0$, el diseño defensivo impone dos invariantes formales. En primer lugar, el invariante de acotamiento por _namespace_ prohíbe vincular cuentas de servicio de aplicación a `ClusterRoleBinding` con verbos amplios o acceso a secretos globales:

$ forall s in S_"app"(n_0) : "ClusterBindings"(s) = emptyset and (forall n != n_0 : M_"rbac"(s, n) = emptyset) $

En segundo lugar, el invariante de proyección mínima de identidad establece que un _pod_ $k$ que no necesita comunicarse con `kube-apiserver` no debe recibir un _token_ JWT montado en `/var/run/secrets/kubernetes.io/serviceaccount/token`. Sea $"MountTok"(k) in {0, 1}$ el indicador efectivo heredado de la `ServiceAccount` y del `PodSpec`:

$ "NeedsAPI"(k) = 0 ==> "MountTok"(k) = 0 $

Finalmente, el estándar `PodSecurity` modela las propiedades del contenedor como un vector de restricciones booleanas sobre el contexto de seguridad $"SecCtx"(k)$ y el conjunto de volúmenes $"Vols"(k)$. El perfil `"restricted"` exige la conjunción de los siguientes predicados:

$ "Restricted"(k) <==> "NonRoot"(k) and not "PrivEsc"(k) and ("DropCap"(k) = "ALL") and ("Seccomp"(k) = "RuntimeDefault") and ("hostPath" in.not "VolTypes"(k)) $

donde la exclusión de `"hostPath"` evita que un contenedor atraviese la frontera del espacio de nombres de montaje (_mount namespace_) para leer o modificar archivos sensibles del nodo anfitrión.

=== Fronteras de Confianza

En el flujo de creación de un _pod_, el controlador de admisión integrado `PodSecurity` intercepta el manifiesto antes de su persistencia en `etcd`, comparando la especificación declarada contra las etiquetas del _namespace_ (`pod-security.kubernetes.io/enforce: restricted`). Si el manifiesto declara volúmenes `hostPath`, ejecución como UID `0` o capacidades POSIX no eliminadas, la solicitud se rechaza de forma determinista antes de que el planificador (`kube-scheduler`) asigne un nodo.

#diagram-frame(
  caption: [Fronteras defensivas en Kubernetes: validación de admisión `PodSecurity` (`restricted`), eliminación de _tokens_ automáticos y acotamiento RBAC por _namespace_.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Pod de Aplicación*\ `automountToken: false`\ sin `hostPath` ni `root`], shape: rect, fill: rgb("#e8f5e9"), stroke: rgb("#1b5e20")),
    node((1, 0), [*Admisión K8s*\ `PodSecurity: restricted`\ Validación declarativa], shape: rect, fill: rgb("#e8f1fa"), stroke: rgb("#1e3a5f")),
    node((2, 0), [*Plano de Control*\ `kube-apiserver`\ y almacén `etcd`], shape: rect, fill: rgb("#f3e8ff"), stroke: rgb("#4a148c")),
    node((1, 1), [*RBAC Local*\ `Role` y `RoleBinding`\ en `ns: telemetry`], shape: rect, fill: rgb("#fff4e5"), stroke: rgb("#e65100")),
    node((2, 1), [*Recursos Acotados*\ Solo `ConfigMap` `get`\ en `ns: telemetry`], shape: rect, fill: rgb("#f8fafc"), stroke: rgb("#64748b")),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[Manifiesto], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[Admitido], label-side: top, label-sep: 4pt),
    edge((2, 0), (1, 1), "<->", label: text(size: 7pt)[Autoriza], label-side: left, label-sep: 4pt),
    edge((1, 1), (2, 1), "->", label: text(size: 7pt)[Alcance], label-side: bottom, label-sep: 4pt),
  )
]

Separar la identidad de los componentes que consultan la API de aquellos que únicamente sirven tráfico de aplicación simplifica la auditoría: cada `Deployment` utiliza una `ServiceAccount` dedicada con `automountServiceAccountToken: false` por defecto, y únicamente los controladores que justifican interacción con el clúster reciben un `Role` local con lista explícita de nombres de recurso (`resourceNames`).

=== Diagnóstico del Defecto

El manifiesto YAML siguiente (`k8s_insecure.yaml`) ilustra cuatro configuraciones de alto riesgo frecuentes en despliegues heredados: un `ClusterRoleBinding` que otorga lectura global sobre todos los `secrets` y `pods` del clúster, montaje automático del _token_ de servicio, ejecución privilegiada sin restricciones `seccomp` ni eliminación de capacidades, y un volumen `hostPath` apuntando al directorio `/var/log` del nodo anfitrión.

#code-block(
  title: "Manifiesto Kubernetes inseguro para análisis de causa raíz (src/k8s/k8s_insecure.yaml)",
  lang: "yaml",
  ```yaml
  apiVersion: v1
  kind: Namespace
  metadata:
    name: telemetry
  ---
  apiVersion: v1
  kind: ServiceAccount
  metadata:
    name: collector-sa
    namespace: telemetry
  automountServiceAccountToken: true
  ---
  apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata:
    name: collector-cluster-reader
  rules:
    - apiGroups: [""]
      resources: ["pods", "secrets", "configmaps"]
      verbs: ["get", "list", "watch"]
  ---
  apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata:
    name: collector-cluster-binding
  subjects:
    - kind: ServiceAccount
      name: collector-sa
      namespace: telemetry
  roleRef:
    apiGroup: rbac.authorization.k8s.io
    kind: ClusterRole
    name: collector-cluster-reader
  ---
  apiVersion: apps/v1
  kind: Deployment
  metadata:
    name: telemetry-collector
    namespace: telemetry
  spec:
    replicas: 2
    selector:
      matchLabels:
        app: telemetry-collector
    template:
      metadata:
        labels:
          app: telemetry-collector
      spec:
        serviceAccountName: collector-sa
        containers:
          - name: collector
            image: registry.internal/telemetry@sha256:4a91f3b2c1d0e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3
            volumeMounts: [{ name: host-logs, mountPath: /mnt/node-logs }]
        volumes: [{ name: host-logs, hostPath: { path: /var/log } }]
  ```
)

El análisis de causa raíz demuestra que la combinación de `automountServiceAccountToken: true` con `ClusterRoleBinding` rompe el principio de aislamiento por _namespace_: cualquier compromiso dentro del contenedor `collector` hereda un _token_ válido para enumerar secretos en todo el clúster, mientras que el volumen `hostPath` expone la jerarquía de archivos del nodo. El siguiente conjunto de pruebas en `pytest` actúa como compuerta de validación previa al despliegue (_policy-as-code_).

#code-block(
  title: "Validador defensivo de RBAC y PodSecurity restricted (src/k8s/test_k8s_security.py)",
  lang: "python",
  ```python
  import yaml
  from pathlib import Path

  DOCS = list(yaml.safe_load_all(Path("src/k8s/k8s.yaml").read_text(encoding="utf-8")))

  def by_kind(kind):
      return [d for d in DOCS if d and d.get("kind") == kind]

  def test_namespace_enforces_restricted_pod_security():
      ns_list = by_kind("Namespace")
      assert len(ns_list) == 1
      labels = ns_list[0]["metadata"].get("labels", {})
      assert labels.get("pod-security.kubernetes.io/enforce") == "restricted"
      assert labels.get("pod-security.kubernetes.io/audit") == "restricted"

  def test_no_cluster_wide_rbac_and_no_secret_access():
      assert by_kind("ClusterRole") == []
      assert by_kind("ClusterRoleBinding") == []
      roles = by_kind("Role")
      assert len(roles) == 1
      assert roles[0]["metadata"]["namespace"] == "telemetry"
      for rule in roles[0]["rules"]:
          assert "secrets" not in rule["resources"]
          assert "*" not in rule["verbs"]

  def test_service_account_and_pod_hardening():
      sa = by_kind("ServiceAccount")[0]
      assert sa.get("automountServiceAccountToken") is False
      dep = by_kind("Deployment")[0]
      pod_spec = dep["spec"]["template"]["spec"]
      assert pod_spec.get("automountServiceAccountToken") is False
      for vol in pod_spec.get("volumes", []):
          assert "hostPath" not in vol, "hostPath volumes violate restricted profile"
      pod_ctx = pod_spec.get("securityContext", {})
      assert pod_ctx.get("runAsNonRoot") is True
      assert pod_ctx.get("seccompProfile", {}).get("type") == "RuntimeDefault"
      for container in pod_spec["containers"]:
          c_ctx = container.get("securityContext", {})
          assert c_ctx.get("allowPrivilegeEscalation") is False
          assert c_ctx.get("readOnlyRootFilesystem") is True
          assert c_ctx.get("capabilities", {}).get("drop") == ["ALL"]
  ```
)

=== Remediación

El parche defensivo transforma el manifiesto en cuatro ejes complementarios: activa las etiquetas de cumplimiento `restricted` en el `Namespace`, deshabilita el montaje del _token_ tanto en la `ServiceAccount` como en el `PodSpec`, reemplaza el `ClusterRole` / `ClusterRoleBinding` por un `Role` / `RoleBinding` confinado al _namespace_ `telemetry` con acceso de solo lectura a un `ConfigMap` específico, y sustituye el volumen `hostPath` por un `emptyDir` efímero acompañado de un `securityContext` estricto.

#code-block(
  title: "Parche defensivo de manifiesto Kubernetes (src/k8s/hardening.diff)",
  lang: "diff",
  ```diff
  --- a/src/k8s/k8s.yaml
  +++ b/src/k8s/k8s.yaml
  @@ -2,32 +2,37 @@
   kind: Namespace
   metadata:
     name: telemetry
  +  labels:
  +    pod-security.kubernetes.io/enforce: restricted
  +    pod-security.kubernetes.io/audit: restricted
  +    pod-security.kubernetes.io/warn: restricted
   ---
   apiVersion: v1
   kind: ServiceAccount
   metadata:
     name: collector-sa
     namespace: telemetry
  -automountServiceAccountToken: true
  +automountServiceAccountToken: false
   ---
   apiVersion: rbac.authorization.k8s.io/v1
  -kind: ClusterRole
  +kind: Role
   metadata:
  -  name: collector-cluster-reader
  +  name: collector-config-reader
  +  namespace: telemetry
   rules:
     - apiGroups: [""]
  -    resources: ["pods", "secrets", "configmaps"]
  -    verbs: ["get", "list", "watch"]
  +    resources: ["configmaps"]
  +    resourceNames: ["collector-settings"]
  +    verbs: ["get"]
   ---
   apiVersion: rbac.authorization.k8s.io/v1
  -kind: ClusterRoleBinding
  +kind: RoleBinding
   metadata:
  -  name: collector-cluster-binding
  +  name: collector-config-binding
  +  namespace: telemetry
   subjects:
     - kind: ServiceAccount
       name: collector-sa
       namespace: telemetry
   roleRef:
     apiGroup: rbac.authorization.k8s.io
  -  kind: ClusterRole
  -  name: collector-cluster-reader
  +  kind: Role
  +  name: collector-config-reader
   ---
   apiVersion: apps/v1
   kind: Deployment
  @@ -43,12 +48,25 @@
           app: telemetry-collector
       spec:
         serviceAccountName: collector-sa
  +      automountServiceAccountToken: false
  +      securityContext:
  +        runAsNonRoot: true
  +        runAsUser: 10001
  +        seccompProfile: { type: RuntimeDefault }
         containers:
           - name: collector
             image: registry.internal/telemetry@sha256:4a91f3b2c1d0e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3
  +          securityContext:
  +            allowPrivilegeEscalation: false
  +            readOnlyRootFilesystem: true
  +            capabilities: { drop: ["ALL"] }
  -          volumeMounts: [{ name: host-logs, mountPath: /mnt/node-logs }]
  -      volumes: [{ name: host-logs, hostPath: { path: /var/log } }]
  +          volumeMounts: [{ name: tmp-buffer, mountPath: /tmp/buffer }]
  +      volumes: [{ name: tmp-buffer, emptyDir: { sizeLimit: 64Mi } }]
  ```
)

#callout(kind: "naranja", title: "Adopción Progresiva de PodSecurity sin Interrupciones Operativas")[
  Antes de activar `pod-security.kubernetes.io/enforce: restricted` en clústeres existentes, se recomienda habilitar simultáneamente los modos `audit` y `warn` para registrar qué cargas de trabajo aún dependen de UID `0` o montajes privilegiados. Una vez remediadas y verificadas mediante pruebas automatizadas en CI, la transición a `enforce: restricted` convierte el aislamiento en un invariante garantizado por el plano de control.
]


== Seguridad en Tuberías de Integración

Esta sección analiza la seguridad de los sistemas de integración y despliegue continuo (CI/CD), que operan como puentes privilegiados entre el código fuente y los entornos de producción. Cuando un repositorio recibe contribuciones mediante _pull requests_ (PR) externos, el motor de automatización ejecuta código potencialmente no confiable; si ese mismo contexto posee acceso a secretos estáticos o permisos de escritura sobre el repositorio, la frontera entre desarrollo y despliegue colapsa.

=== Fundamento Teórico

Un sistema CI/CD seguro particiona los eventos disparadores en dos clases disjuntas: eventos de código no confiable $T_"untrust"$ (como `pull_request` desde bifurcaciones externas) y eventos de código revisado y protegido $T_"trust"$ (como `push` hacia la rama protegida `main` tras aprobación de revisión). Sea $W$ un flujo de trabajo (_workflow_) que ejecuta un conjunto de trabajos $J(W)$. El invariante de no interferencia exige que ningún trabajo desencadenado por $T_"untrust"$ tenga acceso a secretos de despliegue ni a permisos de escritura:

$ forall w in W : "Trig"(w) in T_"untrust" ==> ("Perms"(w) subset.eq {"contents: read"}) and ("Secrets"(w) = emptyset) $

Para los flujos de despliegue pertenecientes a $T_"trust"$, las credenciales estáticas de larga duración (claves de acceso almacenadas como secretos permanentes) introducen una ventana de exposición no acotada ($Delta t_"static" -> infinity$). La federación basada en _OpenID Connect_ (OIDC) reemplaza esos secretos por _tokens_ JWT firmados por el proveedor de identidad del sistema CI/CD e intercambiados dinámicamente por credenciales temporales `STS` de corta vida útil ($Delta t_"oidc" <= 900 "s"$):

$ Delta t_"oidc" << Delta t_"static" $

El servicio de nube acepta el intercambio de identidad únicamente si el _token_ JWT $tau$ satisface el predicado de verificación criptográfica y contextual sobre sus reclamaciones (_claims_):

$ "VerifyOIDC"(tau) <==> "SigOK"(tau, K_"jwks") and (tau_"iss" = I^*) and (tau_"aud" = A^*) and (tau_"sub" = S_"prod"^*) and (t_"now" < tau_"exp") $

donde $S_"prod"^*$ vincula el rol asumible a un repositorio, rama y entorno de despliegue exactos (por ejemplo, `repo:org/pukara:environment:production`), impidiendo que cualquier otra rama o _pull request_ obtenga credenciales válidas.

=== Fronteras de Confianza

La arquitectura defensiva separa físicamente la validación de contribuciones externas respecto al despliegue en nube. Los eventos `pull_request` ejecutan pruebas unitarias y análisis estáticos en corredores efímeros con permiso exclusivo de lectura (`contents: read`) y sin acceso a secretos ni a `id-token: write`. Únicamente cuando el código supera la revisión de pares y se fusiona en `main`, un trabajo independiente protegido por reglas de entorno (`environment: production`) solicita un JWT OIDC al emisor, lo presenta ante `STS` y recibe credenciales efímeras de mínimo privilegio.

#diagram-frame(
  caption: [Aislamiento CI/CD: separación entre _pull requests_ sin secretos y despliegues en rama protegida mediante federación OIDC efímera.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*PR Externo*\ Código no confiable\ (`pull_request`)], shape: rect, fill: rgb("#fdecea"), stroke: rgb("#b71c1c")),
    node((1, 0), [*Job de Pruebas*\ `contents: read`\ sin secretos ni OIDC], shape: rect, fill: rgb("#fff4e5"), stroke: rgb("#e65100")),
    node((2, 0), [*Estado Check*\ Aprobación humana\ requerida], shape: rect, fill: rgb("#f8fafc"), stroke: rgb("#64748b")),
    node((0, 1), [*Rama `main`*\ Fusión protegida\ (`push` + entorno)], shape: rect, fill: rgb("#e8f5e9"), stroke: rgb("#1b5e20")),
    node((1, 1), [*Runner OIDC*\ `id-token: write`\ acciones por SHA], shape: rect, fill: rgb("#e8f1fa"), stroke: rgb("#1e3a5f")),
    node((2, 1), [*Cloud STS*\ Valida `sub` exacto\ y emite TTL 15 min], shape: rect, fill: rgb("#f3e8ff"), stroke: rgb("#4a148c")),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[Aislado], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[Reporte], label-side: top, label-sep: 4pt),
    edge((2, 0), (0, 1), "->", label: text(size: 7pt)[Merge], label-side: left, label-sep: 4pt),
    edge((0, 1), (1, 1), "->", label: text(size: 7pt)[Despliegue], label-side: bottom, label-sep: 4pt),
    edge((1, 1), (2, 1), "<->", label: text(size: 7pt)[JWT OIDC], label-side: bottom, label-sep: 4pt),
  )
]

Adicionalmente, toda acción externa invocada por el _runner_ debe fijarse mediante su identificador de _commit_ completo de 40 dígitos hexadecimales (SHA-1 / SHA-256 de Git) en lugar de etiquetas mutables como `@v4`, garantizando que una reasignación maliciosa de etiquetas en el repositorio de origen no modifique el código ejecutado en el flujo privilegiado.

=== Diagnóstico del Defecto

El flujo CI/CD inseguro siguiente (`ci_insecure.yml`) presenta cuatro vulnerabilidades estructurales: utiliza el disparador `pull_request_target` (que se ejecuta en el contexto privilegiado de la rama base con acceso a secretos) mientras descarga explícitamente el código no revisado del _pull request_ (`head.sha`), concede `permissions: write-all`, consume credenciales estáticas de larga duración (`AWS_ACCESS_KEY_ID` y `AWS_SECRET_ACCESS_KEY`), y referencia acciones de terceros mediante etiquetas mutables.

#code-block(
  title: "Flujo CI/CD inseguro para análisis de causa raíz (src/cicd/ci_insecure.yml)",
  lang: "yaml",
  ```yaml
  name: Build and Deploy
  on:
    pull_request_target:
      branches: ["main"]
  permissions: write-all
  jobs:
    build-and-deploy:
      runs-on: ubuntu-latest
      steps:
        - name: Checkout untrusted PR head
          uses: actions/checkout@v4
          with:
            ref: ${{ github.event.pull_request.head.sha }}
        - name: Run unit tests
          run: pytest -q
        - name: Configure static cloud credentials
          uses: aws-actions/configure-aws-credentials@v4
          with:
            aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}
            aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
            aws-region: us-east-1
        - name: Deploy artifact
          run: ./scripts/deploy.sh
  ```
)

La causa raíz reside en violar la propiedad de no interferencia: `pull_request_target` expone los secretos de la rama base al proceso `pytest` ejecutado sobre código arbitrario de una contribución externa. El validador defensivo siguiente verifica programáticamente que los flujos de automatización cumplan la separación de disparadores, el principio de mínimo permiso en `GITHUB_TOKEN`, la fijación por SHA completo de todas las acciones y el uso exclusivo de federación OIDC.

#code-block(
  title: "Validador estático defensivo de pipelines CI/CD (src/cicd/test_pipeline_isolation.py)",
  lang: "python",
  ```python
  import re
  import yaml
  from pathlib import Path

  SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
  WF = yaml.safe_load(Path("src/cicd/ci.yml").read_text(encoding="utf-8"))

  def test_no_pull_request_target_and_minimal_top_permissions():
      triggers = WF.get("on", WF.get(True, {}))
      assert "pull_request_target" not in triggers
      assert "pull_request" in triggers and "push" in triggers
      assert WF.get("permissions") == {"contents": "read"}

  def test_all_actions_pinned_by_full_commit_sha():
      for job in WF["jobs"].values():
          for step in job.get("steps", []):
              if "uses" in step:
                  assert SHA_PIN_RE.match(step["uses"]), f"Unpinned action: {step['uses']}"

  def test_deploy_job_isolated_to_main_with_oidc():
      deploy = WF["jobs"]["deploy"]
      assert deploy.get("environment") == "production"
      assert "github.event_name == 'push'" in deploy.get("if", "")
      assert deploy.get("permissions") == {"contents": "read", "id-token": "write"}
      serialized = yaml.safe_dump(deploy)
      assert "AWS_ACCESS_KEY_ID" not in serialized
      assert "AWS_SECRET_ACCESS_KEY" not in serialized
      assert "role-to-assume" in serialized
  ```
)

=== Remediación

El parche sustituye `pull_request_target` por la pareja segura `pull_request` y `push` (acotada a `main`), restringe `permissions` globalmente a `contents: read`, divide la ejecución en dos trabajos independientes (`test` sin privilegios y `deploy` restringido a `push` en `main` bajo `environment: production`), reemplaza las claves estáticas por intercambio OIDC (`role-to-assume` con `role-duration-seconds: 900`) y fija todas las acciones a _commits_ SHA inmutables.

#code-block(
  title: "Parche defensivo de aislamiento CI/CD y OIDC (src/cicd/hardening.diff)",
  lang: "diff",
  ```diff
  --- a/src/cicd/ci.yml
  +++ b/src/cicd/ci.yml
  @@ -1,22 +1,41 @@
   name: Build and Deploy
   on:
  -  pull_request_target:
  +  pull_request:
  +    branches: ["main"]
  +  push:
       branches: ["main"]
  -permissions: write-all
  +permissions:
  +  contents: read
   jobs:
  -  build-and-deploy:
  +  test:
       runs-on: ubuntu-latest
       steps:
  -      - name: Checkout untrusted PR head
  -        uses: actions/checkout@v4
  -        with:
  -          ref: ${{ github.event.pull_request.head.sha }}
  +      - name: Checkout repository safely
  +        uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
         - name: Run unit tests
           run: pytest -q
  -      - name: Configure static cloud credentials
  -        uses: aws-actions/configure-aws-credentials@v4
  +
  +  deploy:
  +    needs: [test]
  +    if: github.event_name == 'push' && github.ref == 'refs/heads/main'
  +    runs-on: ubuntu-latest
  +    environment: production
  +    permissions:
  +      contents: read
  +      id-token: write
  +    steps:
  +      - name: Checkout verified commit
  +        uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
  +        with:
  +          persist-credentials: false
  +      - name: Assume ephemeral OIDC role
  +        uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502
           with:
  -          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}
  -          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
  +          role-to-assume: arn:aws:iam::123456789012:role/pukara-prod-deployer
  +          role-duration-seconds: 900
             aws-region: us-east-1
         - name: Deploy artifact
           run: ./scripts/deploy.sh
  ```
)

#callout(kind: "cian", title: "Acotamiento del Claim sub en la Política de Confianza IAM")[
  La migración a OIDC solo elimina el riesgo de delegación lateral si la política de confianza del rol en la nube restringe explícitamente la reclamación `sub` mediante `StringEquals` al patrón exacto `repo:org/pukara:environment:production` (nunca con comodines amplios como `repo:org/pukara:*`). Combinar esta condición con `persist-credentials: false` en el paso de descarga evita que el _token_ de Git permanezca escrito en `.git/config`.
]


== Integridad de la Cadena de Suministro

Esta sección examina los riesgos estructurales en la resolución de dependencias de software y en la construcción de imágenes de contenedores. A diferencia de los fallos en tiempo de ejecución, un defecto en la cadena de suministro introduce código no verificado durante la fase de compilación o empaquetado, heredando automáticamente los privilegios del binario final. La defensa exige eliminar la ambigüedad en la resolución de nombres, fijar cada artefacto a su resumen criptográfico `SHA-256` y garantizar la inmutabilidad direccionable por contenido de las imágenes OCI.

=== Fundamento Teórico

Considérese un gestor de paquetes que resuelve un identificador de librería $u$ consultando simultáneamente un registro privado interno $R_"priv"$ y un registro público externo $R_"pub"$ (como sucede al emplear `--extra-index-url` en `pip` o nombres sin ámbito en `npm`). Cuando el algoritmo de resolución selecciona la versión semántica máxima sobre la unión de índices sin aislar espacios de nombres, surge la condición formal de _Dependency Confusion_:

$ "Confused"(u) <==> (u in N_"priv") and (exists v_"pub" in R_"pub"(u) : v_"pub" > v_"priv") and not "Scoped"(u, R_"priv") $

La mitigación matemática requiere que la función de enrutamiento de paquetes $rho(u)$ sea determinista y particione el dominio de nombres mediante ámbitos reservados (_scoped registries_) o mediante un único índice curado interno que bloquee el reenvío de nombres internos hacia registros públicos:

$ forall u in N_"priv" : rho(u) = R_"priv" and "ReservedPublic"(u) = 1 $

Sobre el grafo completo de dependencias directas y transitivas $D_"dep" = (U, E_"dep")$, la integridad binaria se formaliza mediante la fijación criptográfica (_hash pinning_), que exige que cada paquete $u_i in U$ disponga de una versión exacta $v_i^*$ y un resumen criptográfico $h_i^*$ verificable localmente antes de instalar o ejecutar código:

$ "Pinned"(D_"dep") <==> forall u_i in U : ("Lock"(u_i) = (v_i^*, h_i^*)) and (H_"sha"(b_i) = h_i^*) $

En el nivel de empaquetado de contenedores OCI, las etiquetas textuales como `:latest` o `:3.12-slim` son punteros mutables que pueden reasignarse a capas distintas entre compilaciones consecutivas. Una imagen de contenedor $I$ compuesta por $m$ capas $L_1, dots, L_m$ y un manifiesto $M_"oci"(I)$ satisface el invariante de inmutabilidad verificable solo cuando se referencia por su _digest_ criptográfico (`@sha256:...`):

$ "ImmutableOCI"(I) <==> ("TagOnly"(I) = 0) and (H_"sha"(M_"oci"(I)) = d_I^*) and (product_(j=1)^m "ValidLayer"(L_j) = 1) $

=== Fronteras de Confianza

Una cadena de suministro endurecida impone tres barreras consecutivas desde el código fuente hasta el clúster de producción. Primero, los gestores de dependencias (`pip` con `--require-hashes` y `npm ci --ignore-scripts`) consumen exclusivamente archivos de bloqueo con resúmenes `SHA-256` a través de un _proxy_ privado que aísla los paquetes internos (`@pukara`) del registro público. Segundo, el compilador de contenedores consume imágenes base fijadas por _digest_ inmutable y genera una lista de materiales de software (_Software Bill of Materials_, SBOM) junto con atestaciones de procedencia SLSA. Tercero, un controlador de admisión en Kubernetes verifica el _digest_ y la firma criptográfica antes de admitir la imagen en ejecución.

#diagram-frame(
  caption: [Cadena de suministro verificable: aislamiento de registros privados, fijación de _hashes_ `SHA-256` y verificación de _digests_ OCI inmutables.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Lockfiles & Scopes*\ `requirements.lock`\ `.npmrc` privado], shape: rect, fill: rgb("#e8f1fa"), stroke: rgb("#1e3a5f")),
    node((1, 0), [*Proxy Curado*\ Sin `--extra-index-url`\ _scope_ `@pukara`], shape: rect, fill: rgb("#fff4e5"), stroke: rgb("#e65100")),
    node((2, 0), [*Build Inmutable*\ `--require-hashes`\ imagen `@sha256`], shape: rect, fill: rgb("#e8f5e9"), stroke: rgb("#1b5e20")),
    node((1, 1), [*SBOM & SLSA*\ Atestación firmada\ del grafo $D_"dep"$], shape: rect, fill: rgb("#f3e8ff"), stroke: rgb("#4a148c")),
    node((2, 1), [*Admisión Runtime*\ Rechaza etiquetas\ mutables sin firma], shape: rect, fill: rgb("#f8fafc"), stroke: rgb("#64748b")),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[Resolución], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[SHA-256], label-side: top, label-sep: 4pt),
    edge((2, 0), (1, 1), "->", label: text(size: 7pt)[Procedencia], label-side: left, label-sep: 4pt),
    edge((1, 1), (2, 1), "->", label: text(size: 7pt)[Verificación], label-side: bottom, label-sep: 4pt),
  )
]

Reservar preventivamente los nombres o ámbitos organizacionales en los registros públicos (`PyPI` y `npm`) complementa el aislamiento del _proxy_ interno, cerrando la superficie de confusión incluso en estaciones de trabajo de desarrolladores fuera de la red corporativa.

=== Diagnóstico del Defecto

El descriptor de compilación siguiente (`supply_chain_insecure.yaml`) consolida los cuatro defectos característicos de una cadena de suministro vulnerable: uso de `--extra-index-url` en `pip` sin verificación de resúmenes, especificación de rangos de versión flotantes (`>=1.2.0`), consumo de un paquete interno sin ámbito reservado (`pukara-auth-core`) con ejecución automática de _scripts_ de instalación en `npm`, y construcción de contenedor desde una etiqueta mutable (`python:3.12-slim`).

#code-block(
  title: "Descriptor de compilación inseguro para análisis de causa raíz (src/supply_chain/supply_chain_insecure.yaml)",
  lang: "yaml",
  ```yaml
  python_build:
    install_command: "pip install --extra-index-url https://pypi.internal.local/simple -r requirements.txt"
    require_hashes: false
    dependencies:
      - name: "pukara-auth-core"
        spec: ">=1.2.0"
        sha256: ""
      - name: "cryptography"
        spec: ">=42.0.0"
        sha256: ""
  node_build:
    install_command: "npm install"
    scoped_registries: {}
    ignore_scripts: false
    dependencies:
      - name: "pukara-ui-kit"
        spec: "^2.1.0"
        integrity: ""
  container_build:
    base_image: "python:3.12-slim"
    sbom_attestation: false
    verify_digest_at_admission: false
  ```
)

La causa raíz reside en la ausencia de anclaje criptográfico en cada transición del grafo $D_"dep"$: `--extra-index-url` permite que un paquete con versión superior publicado en un índice público desplace a `pukara-auth-core`, mientras que `python:3.12-slim` delega la integridad del sistema base a una etiqueta mutable. La batería `pytest` defensiva siguiente impone las invariantes $"Pinned"(D_"dep")$ e $"ImmutableOCI"(I)$ en cada compilación.

#code-block(
  title: "Validador defensivo de cadena de suministro e imágenes OCI (src/supply_chain/test_supply_chain.py)",
  lang: "python",
  ```python
  import re
  import yaml
  from pathlib import Path

  HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
  OCI_DIGEST_RE = re.compile(r"^[a-z0-9._/-]+@sha256:[0-9a-f]{64}$")
  CFG = yaml.safe_load(Path("src/supply_chain/supply_chain.yaml").read_text(encoding="utf-8"))

  def test_pip_uses_single_curated_index_and_hash_pinning():
      py = CFG["python_build"]
      assert "--extra-index-url" not in py["install_command"]
      assert "--index-url" in py["install_command"]
      assert "--require-hashes" in py["install_command"]
      assert py["require_hashes"] is True
      for dep in py["dependencies"]:
          assert dep["spec"].startswith("=="), f"Floating version forbidden: {dep['name']}"
          assert HEX64_RE.match(dep["sha256"]), f"Missing SHA-256 hash: {dep['name']}"

  def test_npm_enforces_private_scope_and_disables_lifecycle_scripts():
      node = CFG["node_build"]
      assert node["install_command"] == "npm ci --ignore-scripts"
      assert node["ignore_scripts"] is True
      assert "@pukara" in node["scoped_registries"]
      for dep in node["dependencies"]:
          assert dep["name"].startswith("@pukara/")
          assert not dep["spec"].startswith(("^", "~"))
          assert dep["integrity"].startswith("sha512-")

  def test_container_base_image_pinned_by_sha256_digest():
      ctr = CFG["container_build"]
      assert OCI_DIGEST_RE.match(ctr["base_image"]), "Base image must use @sha256 digest"
      assert ctr["sbom_attestation"] is True
      assert ctr["verify_digest_at_admission"] is True
  ```
)

=== Remediación

El parche endurece integralmente la cadena de suministro: elimina `--extra-index-url` en favor de un índice curado único con `--require-hashes` y versiones exactas acompañadas de su resumen `SHA-256`, migra los paquetes internos de `npm` al ámbito reservado `@pukara` ejecutando `npm ci --ignore-scripts` con integridad verificada, y fija la imagen base del contenedor a su _digest_ inmutable `@sha256:...` con generación de SBOM y verificación en admisión habilitadas.

#code-block(
  title: "Parche defensivo de integridad en cadena de suministro (src/supply_chain/hardening.diff)",
  lang: "diff",
  ```diff
  --- a/src/supply_chain/supply_chain.yaml
  +++ b/src/supply_chain/supply_chain.yaml
  @@ -1,23 +1,24 @@
   python_build:
  -  install_command: "pip install --extra-index-url https://pypi.internal.local/simple -r requirements.txt"
  -  require_hashes: false
  +  install_command: "pip install --index-url https://registry.internal.local/pypi/simple --require-hashes -r requirements.lock"
  +  require_hashes: true
     dependencies:
       - name: "pukara-auth-core"
  -      spec: ">=1.2.0"
  -      sha256: ""
  +      spec: "==1.2.4"
  +      sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
       - name: "cryptography"
  -      spec: ">=42.0.0"
  -      sha256: ""
  +      spec: "==42.0.8"
  +      sha256: "3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b"
   node_build:
  -  install_command: "npm install"
  -  scoped_registries: {}
  -  ignore_scripts: false
  +  install_command: "npm ci --ignore-scripts"
  +  scoped_registries:
  +    "@pukara": "https://registry.internal.local/npm/"
  +  ignore_scripts: true
     dependencies:
  -    - name: "pukara-ui-kit"
  -      spec: "^2.1.0"
  -      integrity: ""
  +    - name: "@pukara/ui-kit"
  +      spec: "2.1.3"
  +      integrity: "sha512-7s8d9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e=="
   container_build:
  -  base_image: "python:3.12-slim"
  -  sbom_attestation: false
  -  verify_digest_at_admission: false
  +  base_image: "registry.internal.local/base/python-distroless@sha256:6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"
  +  sbom_attestation: true
  +  verify_digest_at_admission: true
  ```
)

#callout(kind: "morado", title: "Verificación Continua del Ciclo de Vida: SLSA, SBOM y Admisión Criptográfica")[
  La fijación de dependencias y _digests_ alcanza su máxima eficacia cuando se integra en un marco de niveles de procedencia como SLSA (_Supply-chain Levels for Software Artifacts_). Al firmar las atestaciones de compilación con identidades OIDC efímeras (sección de tuberías CI/CD), adjuntar el SBOM en formato CycloneDX o SPDX y exigir su verificación criptográfica en el controlador de admisión de Kubernetes (sección de plano Kubernetes), se cierra el ciclo completo de integridad desde el _commit_ firmado hasta el contenedor en producción.
]
