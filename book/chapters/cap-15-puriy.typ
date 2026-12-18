#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "XV",
  quechua: "Puriy",
  quechua-meaning: "Desplazamiento controlado entre fronteras",
  title: "Segmentación y Tránsito en Red",
  summary: "Ingeniería de segmentación de redes DMZ, cifrado mutuo en tránsito, normalización canónica de analizadores HTTP, auditoría forense de mecanismos de arranque en Linux y detección estadística de anomalías en series temporales de telemetría saliente.",
  accent: rgb("#1e3a8a"),
)

== Topología Defensiva y Telemetría de Red

En quechua, _puriy_ significa caminar, recorrer un territorio o transitar a través de un sistema de caminos. En ingeniería de seguridad defensiva, comprender cómo se recorren los grafos de red, los analizadores de protocolos y los ciclos de arranque de un sistema operativo resulta indispensable para construir arquitecturas resilientes. Cuando una frontera perimetral sufre una degradación parcial, la contención efectiva depende de cuatro propiedades verificables: la *no transitividad* entre zonas de red, la *autenticación criptográfica mutua* en el plano de datos, la *equivalencia semántica* entre filtros y ejecutores de aplicaciones, y la *observabilidad determinista y estadística* tanto en el arranque del host como en el tráfico saliente.

=== Alcanzabilidad Transitiva en Grafos Dirigidos de Red

Modelamos una infraestructura segmentada como un grafo dirigido $G = (V, E)$, donde cada vértice $v in V$ representa un nodo de red (host, contenedor, bastión o servicio) y cada arista dirigida $(u, v) in E$ representa un flujo de transporte permitido por las políticas de encaminamiento y filtrado. Los vértices se particionan en zonas de confianza disjuntas:

$ V = V_"ext" union V_"dmz" union V_"int" union V_"mgmt", quad V_i inter V_j = emptyset " para " i != j $

Sea $A in {0, 1}^(n times n)$ la matriz de adyacencia de $G$, con $A_(i j) = 1$ si y solo si $(v_i, v_j) in E$. La relación de alcanzabilidad transitiva en a lo sumo $k$ saltos se expresa mediante la clausura booleana de potencias de $A$:

$ R = A plus.o A^2 plus.o dots plus.o A^(n-1) $

donde la suma booleana determina si existe al menos un camino dirigido $v_i -> dots -> v_j$. El principio de microsegmentación exige el invariante de frontera estricta: ningún nodo en zona desmilitarizada puede actuar como puente no autorizado hacia la subred interna. Formalmente, dada una política explícita de acceso $P_"allow" subset.eq V times V$:

$ forall u in V_"dmz", forall w in V_"int": quad (u, w) in R ==> (u, w) in P_"allow" $

Cuando un bastión SSH habilita reenvío de puertos (`AllowTcpForwarding`) o cuando un contenedor comparte simultáneamente una red puente pública y una red interna sin aislamiento, introduce aristas virtuales $E_"fwd"$ tales que el nuevo grafo $G' = (V, E union E_"fwd")$ viola el invariante anterior y colapsa la partición de zonas.

=== Equivalencia de Gramáticas y Normalización Canónica

En el borde HTTP, la seguridad falla frecuentemente por discrepancias de análisis (*parser differentials*) entre un filtro perimetral (WAF) y el servidor de aplicaciones. Sea $Sigma^*$ el conjunto de cadenas de entrada, $C_"waf": Sigma^* -> {"allow", "deny"}$ el clasificador del filtro perimetral basado en expresiones regulares (lenguaje regular $L_"waf" in "REG"$), y $D_"app": Sigma^* -> Omega$ el decodificador e intérprete de la aplicación hacia el dominio semántico $Omega$. Definimos el conjunto de discrepancia semántica como:

$ Delta_"parse" = { x in Sigma^* : C_"waf"(x) = "allow" and D_"app"(x) in Omega_"unsafe" } $

Para reducir $Delta_"parse"$ al conjunto vacío, la defensa arquitectónica no consiste en acumular expresiones regulares, sino en imponer un operador de normalización canónica $N: Sigma^* -> Sigma^* union {bot}$ justo antes de la validación estructural y la ejecución. El operador $N$ debe satisfacer dos axiomas formales: *idempotencia* sobre entradas válidas y *rechazo explícito* ($bot$) ante ambigüedad o sobrecodificación iterativa:

$ forall x in Sigma^*: quad N(x) != bot ==> N(N(x)) = N(x) $

$ forall x in Sigma^*: quad C_"val"(N(x)) = "allow" <==> D_"app"(N(x)) in Omega_"safe" $

=== Modelo de Intervalos Periódicos con Jitter y Coeficiente de Variación

En la telemetría de tráfico saliente (registros DNS y HTTP), las comunicaciones automatizadas periódicas suelen incorporar una perturbación aleatoria controlada (*jitter*) para suavizar picos de carga o dispersar cadencias regulares. Dado un periodo base $Delta > 0$ y una fracción de dispersión $j in [0, 1)$, cada intervalo consecutivo entre eventos $T_k = t_k - t_(k-1)$ se modela como una variable aleatoria independiente:

$ T_k = Delta dot (1 + U[-j, +j]) $

donde $U[-j, +j]$ denota la distribución uniforme continua en $[-j, +j]$. Los dos primeros momentos analíticos de la serie temporal son:

$ mu = E[T_k] = Delta, quad sigma^2 = "Var"(T_k) = (Delta^2 dot j^2) / 3, quad sigma = (Delta dot j) / sqrt(3) $

En consecuencia, el coeficiente de variación adimensional $"CV"$ depende exclusivamente del parámetro de *jitter* y permanece acotado estrictamente por debajo del régimen de tráfico interactivo de Poisson (donde los tiempos entre llegadas son exponenciales y $"CV" approx 1$) o de ráfagas de cola pesada ($"CV" > 1$):

$ "CV" = sigma / mu = j / sqrt(3) < 1 / sqrt(3) approx 0.577 $

Combinando $"CV"$ con medidas de estabilidad intercuartílica y entropía de Shannon $H(X) = - sum_i p_i log_2 p_i$ sobre nombres de dominio consultados, un sistema de monitoreo defensivo distingue de forma reproducible las cadencias automatizadas anómalas del tráfico humano legítimo.

#diagram-frame(
  caption: [Arquitectura integrada de defensa en profundidad del Capítulo IX: fronteras de segmentación de red, normalización canónica, integridad de arranque y telemetría estadística.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Zona DMZ* \ Bastión SSH endurecido \ Normalización HTTP], stroke: 0.8pt + rgb("#2b5c8f"), fill: rgb("#eef4fa"), corner-radius: 4pt, inset: 7pt),
    node((1, 0), [*Frontera Interna* \ Red Docker aislada \ mTLS 1.3 + DAI], stroke: 0.8pt + rgb("#2e7d32"), fill: rgb("#edf7ed"), corner-radius: 4pt, inset: 7pt),
    node((2, 0), [*Host y Telemetría* \ Auditoría systemd/PAM \ Motor CV y Entropía], stroke: 0.8pt + rgb("#6a1b9a"), fill: rgb("#f5eef8"), corner-radius: 4pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[Tráfico\ canónico], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[Eventos\ y flujos], label-side: top, label-sep: 4pt),
    edge((2, 0), (1, 0), "--", bend: 28deg, label: text(size: 7pt)[Verificación\ continua], label-side: auto, label-sep: 4pt),
  )
]

#table(
  columns: (auto, 1fr, 1fr),
  inset: 6pt,
  align: left,
  stroke: 0.5pt + luma(180),
  fill: (_, row) => if row == 0 { rgb("#eef2f7") } else { none },
  [*Dominio Técnico*], [*Falla Estructural*], [*Control Arquitectónico*],
  [Segmentación DMZ y SSH], [Aristas transitivas vía túneles SSH y puentes duales], [Bastión sin reenvío (`AllowTcpForwarding no`) y redes Docker `internal`],
  [Tránsito L2 y L4], [Protocolos en texto claro y ARP sin autenticación], [Cifrado mTLS 1.3 con verificación SAN y *Dynamic ARP Inspection*],
  [Analizadores HTTP], [Discrepancia entre regex WAF y decodificación backend], [Normalización canónica idempotente y validación tipada estricta],
  [Arranque en Linux], [Persistencia no auditada en `systemd`, PAM o claves], [Verificación forense de hashes SHA-256 contra línea base inmutable],
  [Telemetría saliente], [Reglas rígidas ciegas al *jitter* temporal], [Detector estadístico por $"CV"$, autocorrelación y entropía DNS],
)

#callout(
  kind: "azul",
  title: "Principio de Contención en Capas (Puriy)",
)[
  Ningún perímetro único garantiza aislamiento absoluto a lo largo del ciclo de vida de un sistema distribuido. El diseño defensivo riguroso presupone que cada capa debe imponer su propio invariante verificable: segmentación explícita en red, identidad criptográfica en transporte, normalización determinista en aplicación, integridad verificable en el sistema operativo y detección estadística continua en la telemetría de salida.
]

== Microsegmentación y Control de Bastiones

=== Fundamento Teórico

En una topología de tres zonas ($V_"ext"$, $V_"dmz"$, $V_"int"$), un servidor bastión $v_b$ cumple una función estrictamente administrativa: autenticar operadores autorizados y registrar sesiones auditables. Sin embargo, si el demonio SSH en $v_b$ permite reenvío TCP local, remoto o dinámico (`AllowTcpForwarding yes`) o interfaces de túnel de capa 3 (`PermitTunnel yes`), el bastión se transforma en un enrutador de plano de aplicación que crea nuevas aristas transitivas:

$ E_"fwd" = { (u, w) : u in V_"ext", w in V_"int", (u, v_b) in E and (v_b, w) in E } $

Bajo esta configuración permisiva, la distancia de grafo entre la zona externa y los servicios internos pasa de $d(u, w) = infinity$ (aislamiento estricto) a $d(u, w) = 2$, anulando las reglas de filtrado de red diseñadas para impedir conexiones directas hacia bases de datos o APIs de administración. Un problema análogo ocurre en despliegues de contenedores cuando un servicio expuesto en DMZ se adjunta a una red puente por defecto con conectividad sin restricciones hacia contenedores de respaldo.

Para restaurar la propiedad de aislamiento en este entorno controlado, imponemos dos restricciones conjuntas. Primero, el conjunto de capacidades de reenvío del bastión debe ser nulo ($"Fwd"(v_b) = emptyset$). Segundo, las redes internas de contenedores deben declararse como segmentos sin puerta de enlace hacia el exterior (`internal: true`), de modo que la matriz de adyacencia interzona solo admita conexiones mediadas por un proxy de aplicación explícito con política de mínimo privilegio:

$ forall u in V_"dmz", forall w in V_"int": quad (u, w) in E ==> (u, w) in P_"proxy" and "Fwd"(u) = emptyset $

=== Fronteras de Confianza

La frontera crítica separa el segmento de acceso público (donde operan proxies inversos y el bastión administrativo) del segmento interno donde residen almacenes de datos y microservicios privados. En la arquitectura endurecida, el bastión SSH deshabilita todo mecanismo de multiplexación de red, exige autenticación basada en claves públicas con certificados de corta duración y opera sin capacidad de enrutamiento IP en el núcleo (`net.ipv4.ip_forward = 0`). Paralelamente, los contenedores de la zona interna se asignan exclusivamente a una red Docker declarada con `internal: true`, lo que suprime la ruta por defecto hacia el exterior e impide que un servicio interno inicie conexiones salientes arbitrarias.

#diagram-frame(
  caption: [Frontera de microsegmentación: el bastión endurecido bloquea túneles SSH mientras la red Docker interna elimina rutas salientes directas.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Zona Externa* \ Operador autorizado \ Cliente HTTP], stroke: 0.8pt + rgb("#b71c1c"), fill: rgb("#fdecea"), corner-radius: 4pt, inset: 7pt),
    node((1, 0), [*Zona DMZ* \ Bastión SSH endurecido \ Proxy inverso L7], stroke: 0.8pt + rgb("#e65100"), fill: rgb("#fff3e0"), corner-radius: 4pt, inset: 7pt),
    node((2, 0), [*Red Interna Docker* \ `internal: true` \ API y Base de Datos], stroke: 0.8pt + rgb("#1b5e20"), fill: rgb("#e8f5e9"), corner-radius: 4pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[SSH /\ HTTPS], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[Solo\ puerto API], label-side: top, label-sep: 4pt),
    edge((0, 0), (2, 0), "--", bend: -28deg, label: text(size: 7pt)[Bloqueado:\ sin túneles], label-side: auto, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

La causa raíz más habitual de ruptura de microsegmentación combina dos omisiones de configuración: mantener activas las directivas de reenvío en `/etc/ssh/sshd_config` (por compatibilidad heredada con herramientas de administración) y desplegar contenedores de DMZ y núcleo interno en la misma red puente Docker con capacidades POSIX sin restringir. El bloque siguiente muestra una configuración insegura típica que permite establecer puentes de tráfico entre zonas.

#code-block(
  title: "Configuración insegura de bastión SSH y topología Docker sin aislamiento",
  lang: "yaml",
  ```yaml
  # Fragmento inseguro de /etc/ssh/sshd_config
  # PermitRootLogin yes
  # PasswordAuthentication yes
  # AllowTcpForwarding yes
  # GatewayPorts yes
  # PermitTunnel yes
  # X11Forwarding yes

  # docker-compose.yml (topología plana sin segmentación)
  services:
    dmz_gateway:
      image: nginx:1.27-alpine
      ports:
        - "8080:80"
      networks:
        - flat_bridge
    internal_ledger:
      image: python:3.12-slim
      networks:
        - flat_bridge
  networks:
    flat_bridge:
      driver: bridge
  ```
)

Para prevenir regresiones de configuración antes del despliegue en producción, se integra una batería de pruebas de política con `pytest` en el flujo de integración continua. Estas pruebas analizan tanto las directivas efectivas del bastión SSH como el grafo de redes declarado en `docker-compose.yml`, verificando que ningún servicio expuesto comparta directamente una red no aislada con almacenes internos y que todas las opciones de reenvío estén explícitamente deshabilitadas.

#code-block(
  title: "Validador defensivo de políticas SSH y aislamiento de redes Docker (pytest)",
  lang: "python",
  ```python
  import yaml

  REQUIRED_SSH_DIRECTIVES = {
      "allowtcpforwarding": "no",
      "permittunnel": "no",
      "gatewayports": "no",
      "x11forwarding": "no",
      "allowagentforwarding": "no",
      "permitrootlogin": "no",
      "passwordauthentication": "no",
  }


  def parse_sshd_config(raw_text: str) -> dict[str, str]:
      directives: dict[str, str] = {}
      for line in raw_text.splitlines():
          stripped = line.strip()
          if not stripped or stripped.startswith("#"):
              continue
          parts = stripped.split(None, 1)
          if len(parts) == 2:
              directives[parts[0].lower()] = parts[1].strip().lower()
      return directives


  def test_bastion_disables_all_forwarding(sshd_config_text: str) -> None:
      cfg = parse_sshd_config(sshd_config_text)
      for key, expected in REQUIRED_SSH_DIRECTIVES.items():
          assert cfg.get(key) == expected, f"Directiva insegura o ausente: {key}"


  def test_internal_docker_network_is_isolated(compose_yaml: str) -> None:
      spec = yaml.safe_load(compose_yaml)
      internal_net = spec["networks"]["internal_net"]
      assert internal_net.get("internal") is True
      ledger = spec["services"]["internal_ledger"]
      assert ledger["networks"] == ["internal_net"]
      assert "ports" not in ledger
      assert "ALL" in ledger.get("cap_drop", [])
  ```
)

=== Remediación

La remediación separa estrictamente el plano de entrada en `dmz_net` del plano de datos privado en `internal_net` con `internal: true`, elimina la publicación de puertos en el servicio interno, retira las capacidades de núcleo innecesarias (`cap_drop: [ALL]`) y bloquea cualquier forma de túnel o reenvío en el bastión SSH.

#code-block(
  title: "Parche defensivo de endurecimiento SSH y microsegmentación Docker",
  lang: "diff",
  ```diff
  --- a/etc/ssh/sshd_config
  +++ b/etc/ssh/sshd_config
  @@ -1,7 +1,11 @@
  -PermitRootLogin yes
  -PasswordAuthentication yes
  -AllowTcpForwarding yes
  -GatewayPorts yes
  -PermitTunnel yes
  -X11Forwarding yes
  +PermitRootLogin no
  +PasswordAuthentication no
  +PubkeyAuthentication yes
  +AllowTcpForwarding no
  +AllowAgentForwarding no
  +GatewayPorts no
  +PermitTunnel no
  +PermitOpen none
  +X11Forwarding no
  +ForceCommand internal-sftp
  --- a/deploy/docker-compose.yml
  +++ b/deploy/docker-compose.yml
  @@ -1,14 +1,24 @@
   services:
     dmz_gateway:
       image: nginx:1.27-alpine
       ports:
         - "8080:80"
  +    read_only: true
  +    cap_drop:
  +      - ALL
       networks:
  -      - flat_bridge
  +      - dmz_net
  +      - internal_net
     internal_ledger:
       image: python:3.12-slim
  +    read_only: true
  +    cap_drop:
  +      - ALL
  +    security_opt:
  +      - no-new-privileges:true
       networks:
  -      - flat_bridge
  +      - internal_net
   networks:
  -  flat_bridge:
  +  dmz_net:
  +    driver: bridge
  +  internal_net:
       driver: bridge
  +    internal: true
  ```
)

#callout(
  kind: "verde",
  title: "Verificación Complementaria a Nivel de Núcleo",
)[
  Además de endurecer `sshd_config` y la definición de contenedores, la microsegmentación requiere validar que el bastión mantenga desactivado el reenvío IP en el núcleo (`net.ipv4.ip_forward = 0` y `net.ipv6.conf.all.forwarding = 0`) y que las políticas `nftables` de salida restrinjan estrictamente los pares `(IP, puerto)` autorizados desde la zona DMZ hacia `internal_net`.
]

== Confidencialidad en Tránsito Interno

=== Fundamento Teórico

La segmentación en capa 3 resulta insuficiente si dos servicios dentro de una misma VLAN o subred intercambian credenciales y datos operativos sobre protocolos en texto claro. En redes Ethernet compartidas (capa 2), el protocolo de resolución de direcciones ARP opera sin estado ni autenticación criptográfica: cada host mantiene una tabla dinámica $M_"arp": "IP" -> "MAC"$ que se actualiza al recibir tramas de respuesta no solicitadas. Bajo un modelo de canal abierto de Dolev-Yao, cualquier participante en el dominio de difusión puede observar, reordenar o modificar tramas en texto claro si el conmutador no valida la correspondencia legítima entre direcciones IP, direcciones MAC y puertos físicos.

Para eliminar esta suposición implícita de confianza en la red local (*zero-trust transport*), la arquitectura de referencia articula dos controles ortogonales: uno en capa de enlace y otro en capa de transporte. En capa 2, la inspección dinámica de ARP (*Dynamic ARP Inspection*, DAI) construye una tabla vinculante confiable $B_"dhcp" subset.eq "IP" times "MAC" times "Port"$ derivada de *DHCP Snooping* o entradas estáticas firmadas. Una trama ARP $f = ("IP"_f, "MAC"_f, "Port"_f)$ recibida en un puerto no confiable se acepta si y solo si satisface el predicado:

$ "Valid"_"DAI"(f) <==> ("IP"_f, "MAC"_f, "Port"_f) in B_"dhcp" $

En capa 4 y aplicación, el cifrado mutuo TLS 1.3 (mTLS) vincula cada extremo a una identidad criptográfica verificable mediante certificados X.509 emitidos por una autoridad certificadora interna (`CA_"int"`). Sean $"Cert"_c$ y $"Cert"_s$ las cadenas de certificados del cliente y del servidor respectivamente, y $"SAN"("Cert")$ la extensión *Subject Alternative Name* (por ejemplo, un identificador SPIFFE). Una sesión mutua solo se establece cuando ambos extremos verifican firma, vigencia, cadena de confianza y política de identidad:

$ "Auth"_"mTLS"(c, s) <==> "Verify"("Cert"_s, "CA"_"int") and "Verify"("Cert"_c, "CA"_"int") and "SAN"("Cert"_c) in P_"clients" $

Incluso si el medio de capa 2 sufriera una interceptación total, la confidencialidad con secreto perfecto hacia adelante (ECDHE) y la integridad autenticada (AEAD en TLS 1.3) impiden la lectura o manipulación del tráfico en tránsito.

=== Fronteras de Confianza

En el diseño defensivo, los puertos de acceso del conmutador operan como *untrusted* para DAI y DHCP Snooping, mientras que únicamente el enlace hacia el servidor DHCP autorizado se marca como *trusted*. Por encima del plano de enlace, todo microservicio interno exige mTLS 1.3 con `ssl.CERT_REQUIRED`, rechazando conexiones en texto claro, versiones obsoletas de TLS (1.0, 1.1 o 1.2 sin necesidad explícita) y certificados cuyo campo `SAN` no pertenezca a la lista de identidades autorizadas para ese punto final.

#diagram-frame(
  caption: [Protección combinada en tránsito: validación de tramas en capa 2 mediante DAI y autenticación criptográfica mutua TLS 1.3 con validación SAN en capa de transporte.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Servicio Cliente* \ Certificado X.509 \ Identidad SAN], stroke: 0.8pt + rgb("#1565c0"), fill: rgb("#e3f2fd"), corner-radius: 4pt, inset: 7pt),
    node((1, 0), [*Conmutador L2* \ Tabla DHCP Snooping \ Filtro DAI estricto], stroke: 0.8pt + rgb("#ef6c00"), fill: rgb("#fff3e0"), corner-radius: 4pt, inset: 7pt),
    node((2, 0), [*Servicio Interno* \ TLS 1.3 `CERT_REQUIRED` \ Política CA + SAN], stroke: 0.8pt + rgb("#2e7d32"), fill: rgb("#e8f5e9"), corner-radius: 4pt, inset: 7pt),
    edge((0, 0), (1, 0), "<->", label: text(size: 7pt)[Tramas ARP\ validadas], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", label: text(size: 7pt)[Túnel\ mTLS 1.3], label-side: top, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

En implementaciones heredadas de microservicios internos, suele delegarse la seguridad del transporte a la suposición errónea de que la subred privada es confiable. El siguiente fragmento ilustra un servidor de sincronización interna que atiende peticiones sobre HTTP en texto claro y autentica clientes únicamente por la dirección IP de origen, quedando expuesto ante redirecciones de capa 2 o interceptación en la misma VLAN.

#code-block(
  title: "Servicio interno en texto claro sin autenticación criptográfica mutua",
  lang: "python",
  ```python
  import http.server
  import json

  TRUSTED_IPS = {"10.20.0.15", "10.20.0.16"}


  class InternalSyncHandler(http.server.BaseHTTPRequestHandler):
      def do_POST(self) -> None:
          client_ip = self.client_address[0]
          if client_ip not in TRUSTED_IPS:
              self.send_error(403, "Forbidden")
              return
          length = int(self.headers.get("Content-Length", "0"))
          body = json.loads(self.rfile.read(length))
          self.send_response(200)
          self.end_headers()
          self.wfile.write(json.dumps({"status": "accepted", "id": body.get("id")}).encode())


  def build_server() -> http.server.HTTPServer:
      return http.server.HTTPServer(("0.0.0.0", 8081), InternalSyncHandler)
  ```
)

=== Verificación de Invariantes

Las pruebas unitarias defensivas verifican dos capas de control: la correcta configuración del contexto TLS 1.3 mutuo (exigiendo certificado de cliente y validando la extensión `subjectAltName`) y la integridad del motor de validación DAI frente a anuncios ARP no registrados en la tabla de vinculación DHCP.

#code-block(
  title: "Pruebas unitarias defensivas de política mTLS 1.3 y validación DAI (pytest)",
  lang: "python",
  ```python
  import ssl
  from dataclasses import dataclass

  ALLOWED_CLIENT_SANS = {"spiffe://pukara.internal/ns/dmz/sa/gateway"}


  @dataclass(frozen=True)
  class ArpBinding:
      ip: str
      mac: str
      port: str


  def validate_arp_frame(frame: ArpBinding, dhcp_table: set[ArpBinding]) -> bool:
      return frame in dhcp_table


  def is_authorized_peer(peer_cert: dict) -> bool:
      sans = {val for kind, val in peer_cert.get("subjectAltName", ()) if kind == "URI"}
      return bool(sans & ALLOWED_CLIENT_SANS)


  def test_mtls_context_enforces_tls13_and_client_cert(mtls_ctx: ssl.SSLContext) -> None:
      assert mtls_ctx.minimum_version == ssl.TLSVersion.TLSv1_3
      assert mtls_ctx.verify_mode == ssl.CERT_REQUIRED


  def test_san_authorization_rejects_unknown_identity() -> None:
      valid_cert = {"subjectAltName": (("URI", "spiffe://pukara.internal/ns/dmz/sa/gateway"),)}
      rogue_cert = {"subjectAltName": (("URI", "spiffe://pukara.internal/ns/dev/sa/debug"),)}
      assert is_authorized_peer(valid_cert) is True
      assert is_authorized_peer(rogue_cert) is False


  def test_dai_rejects_unregistered_mac_binding() -> None:
      table = {ArpBinding("10.20.0.15", "aa:bb:cc:dd:ee:01", "Gi0/1")}
      legit = ArpBinding("10.20.0.15", "aa:bb:cc:dd:ee:01", "Gi0/1")
      spoofed = ArpBinding("10.20.0.15", "aa:bb:cc:dd:ee:99", "Gi0/2")
      assert validate_arp_frame(legit, table) is True
      assert validate_arp_frame(spoofed, table) is False
  ```
)

=== Remediación

El parche sustituye la confianza por dirección IP por una identidad criptográfica mTLS 1.3 respaldada por una CA interna dedicada y verificación estricta del campo `subjectAltName`, eliminando la exposición en texto claro sobre el enlace local.

#code-block(
  title: "Parche defensivo de migración a mTLS 1.3 con verificación SAN",
  lang: "diff",
  ```diff
  --- a/services/internal_sync.py
  +++ b/services/internal_sync.py
  @@ -1,22 +1,43 @@
   import http.server
   import json
  +import ssl
   
  -TRUSTED_IPS = {"10.20.0.15", "10.20.0.16"}
  +ALLOWED_CLIENT_SANS = {"spiffe://pukara.internal/ns/dmz/sa/gateway"}
   
   
   class InternalSyncHandler(http.server.BaseHTTPRequestHandler):
       def do_POST(self) -> None:
  -        client_ip = self.client_address[0]
  -        if client_ip not in TRUSTED_IPS:
  +        peer_cert = self.connection.getpeercert()
  +        if not peer_cert:
  +            self.send_error(401, "Client certificate required")
  +            return
  +        sans = {
  +            val for kind, val in peer_cert.get("subjectAltName", ())
  +            if kind == "URI"
  +        }
  +        if not (sans & ALLOWED_CLIENT_SANS):
               self.send_error(403, "Forbidden")
               return
           length = int(self.headers.get("Content-Length", "0"))
           body = json.loads(self.rfile.read(length))
           self.send_response(200)
           self.end_headers()
           self.wfile.write(json.dumps({"status": "accepted", "id": body.get("id")}).encode())
   
   
  -def build_server() -> http.server.HTTPServer:
  -    return http.server.HTTPServer(("0.0.0.0", 8081), InternalSyncHandler)
  +def build_mtls_context(cert_file: str, key_file: str, ca_file: str) -> ssl.SSLContext:
  +    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
  +    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
  +    ctx.verify_mode = ssl.CERT_REQUIRED
  +    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
  +    ctx.load_verify_locations(cafile=ca_file)
  +    return ctx
  +
  +
  +def build_server(cert_file: str, key_file: str, ca_file: str) -> http.server.HTTPServer:
  +    httpd = http.server.HTTPServer(("0.0.0.0", 8443), InternalSyncHandler)
  +    ctx = build_mtls_context(cert_file, key_file, ca_file)
  +    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
  +    return httpd
  ```
)

#callout(
  kind: "cian",
  title: "Principio Zero-Trust en Redes Internas y Rotación de Certificados",
)[
  La protección DAI en conmutadores gestionados reduce la superficie de intercepción en capa 2, pero no sustituye el cifrado extremo a extremo. En entornos de producción, los certificados X.509 de carga de trabajo deben emitirse con tiempos de vida cortos (por ejemplo, 1 a 24 horas) y rotarse automáticamente mediante agentes de identidad como SPIRE o un servidor ACME interno.
]

== Normalización Canónica frente a Filtros WAF

=== Fundamento Teórico

Un cortafuegos de aplicaciones web (WAF) basado en firmas de expresiones regulares reconoce únicamente lenguajes regulares ($L_"waf" in "REG"$), equivalentes en potencia expresiva a autómatas finitos deterministas con memoria acotada. Por el contrario, el ecosistema HTTP real involucra transformaciones anidadas y gramáticas sensibles al contexto: codificación porcentual repetida (`%252e`), equivalencias de compatibilidad Unicode (NFKC), comentarios en línea, múltiples cabeceras con el mismo nombre y contaminación de parámetros HTTP (*HTTP Parameter Pollution*, HPP), donde distintos servidores concatenan, sobrescriben o toman el primer valor de una clave repetida.

Sea $T_"dec"$ el conjunto de transformaciones de decodificación que aplica el servidor de aplicaciones antes de invocar su lógica interna, y sea $R_"deny" in "REG"$ el lenguaje de firmas bloqueadas por el WAF. Por el lema de bombeo y la desigualdad entre gramáticas, siempre existen cadenas $x in Sigma^*$ tales que $x in.not R_"deny"$ pero $T_"dec"(x) in Omega_"unsafe"$. A este fenómeno se le denomina *discrepancia de analizadores* (*parser differential*).

La solución formal traslada la frontera de validación al punto exacto posterior a la decodificación única y canónica dentro del propio servidor de aplicaciones. Definimos el operador de normalización compuesta:

$ N(x) = N_"nfkc"(N_"pct"(N_"utf8"(x))) $

Sujeto a tres invariantes obligatorios:
1. *Unicidad de parámetros*: si la cadena de consulta contiene claves duplicadas (`count(k) > 1`), la petición se rechaza con estado `400 Bad Request` ($N(x) = bot$).
2. *Idempotencia estricta sin doble decodificación*: si tras una sola decodificación porcentual $x_1 = N_"pct"(x)$ se detecta que una segunda aplicación altera el valor ($N_"pct"(x_1) != x_1$), la entrada se considera anómala y se rechaza ($N(x) = bot$).
3. *Validación por lista blanca tipada*: el valor canónico $N(x)$ debe pertenecer a un dominio estricto $V_"allow"$ (por ejemplo, identificadores alfanuméricos acotados o enteros validados) y nunca se interpola directamente en intérpretes secundarios.

=== Fronteras de Confianza

En una arquitectura resiliente, el proxy inverso o WAF perimetral actúa exclusivamente como capa de observabilidad, limitación de tasa (*rate limiting*) y rechazo temprano de tráfico malformado según RFC 9110 y RFC 9112. La decisión de seguridad autoritativa reside en la puerta de normalización canónica del backend, que verifica la estructura exacta de la consulta, rechaza ambigüedades y entrega tipos seguros al controlador parametrizado.

#diagram-frame(
  caption: [Eliminación de discrepancias de analizadores HTTP: el proxy perimetral aporta telemetría, mientras la normalización canónica idempotente protege la lógica parametrizada.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Proxy / WAF* \ Cumplimiento RFC 9112 \ Telemetría y cuotas], stroke: 0.8pt + rgb("#5c6bc0"), fill: rgb("#ede7f6"), corner-radius: 4pt, inset: 7pt),
    node((1, 0), [*Puerta Canónica* \ Sin claves duplicadas \ NFKC e idempotencia], stroke: 0.8pt + rgb("#00838f"), fill: rgb("#e0f7fa"), corner-radius: 4pt, inset: 7pt),
    node((2, 0), [*Controlador Seguro* \ Esquema tipado estricto \ Consultas parametrizadas], stroke: 0.8pt + rgb("#2e7d32"), fill: rgb("#e8f5e9"), corner-radius: 4pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[HTTP\ normalizado], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[Objeto\ tipado], label-side: top, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El antipatrón clásico consiste en inspeccionar la cadena de consulta cruda con una lista negra de expresiones regulares y, posteriormente, decodificar la entrada o fusionar parámetros repetidos antes de consultar la base de datos o resolver una ruta de archivo. Esta separación temporal y gramatical introduce múltiples trayectorias donde el filtro y el ejecutor interpretan la misma petición de forma divergente.

#code-block(
  title: "Manejador HTTP vulnerable por discrepancia entre filtro regex y decodificación posterior",
  lang: "python",
  ```python
  import re
  from urllib.parse import parse_qs, unquote

  DENYLIST_RE = re.compile(r"(?:\.\./|union\s+select|<script)", re.IGNORECASE)


  def insecure_resolve_report(raw_query: str) -> dict[str, str]:
      # Error 1: el filtro inspecciona la cadena cruda antes de decodificar.
      if DENYLIST_RE.search(raw_query):
          raise ValueError("Blocked by perimeter pattern")

      # Error 2: parse_qs acepta claves duplicadas y decodifica una vez;
      # una segunda decodificación manual rompe la equivalencia con el filtro.
      params = parse_qs(raw_query, keep_blank_values=False)
      report_id = unquote("".join(params.get("id", [])))
      return {"report_path": f"/var/reports/{report_id}.pdf"}
  ```
)

=== Verificación de Invariantes

La batería `pytest` valida el comportamiento determinista de la puerta canónica: toda cadena normalizada debe permanecer idéntica si se re-normaliza, las entradas con doble codificación porcentual o parámetros repetidos deben rechazarse de forma explícita y los caracteres equivalentes en Unicode NFKC deben colapsarse antes de la validación por lista blanca.

#code-block(
  title: "Pruebas unitarias de normalización canónica e idempotencia HTTP (pytest)",
  lang: "python",
  ```python
  import pytest
  from app.canonical_gate import CanonicalValidationError, resolve_report_canonical


  def test_accepts_valid_canonical_identifier() -> None:
      result = resolve_report_canonical("id=report_2026_q4")
      assert result == {"report_id": "report_2026_q4"}


  def test_rejects_http_parameter_pollution() -> None:
      with pytest.raises(CanonicalValidationError, match="duplicate"):
          resolve_report_canonical("id=report_a&id=report_b")


  def test_rejects_double_percent_encoding() -> None:
      with pytest.raises(CanonicalValidationError, match="multi-encoded"):
          resolve_report_canonical("id=report%25202026")


  def test_rejects_unicode_nfkc_disguised_separator() -> None:
      # U+FF0F (FULLWIDTH SOLIDUS) normaliza a '/' bajo NFKC y falla la lista blanca.
      with pytest.raises(CanonicalValidationError, match="invalid"):
          resolve_report_canonical("id=2026%EF%BC%8Fsummary")
  ```
)

=== Remediación

El parche reemplaza la lista negra basada en expresiones regulares por un analizador estricto de pares clave-valor que prohíbe claves duplicadas, ejecuta una única decodificación porcentual verificando su idempotencia, aplica normalización Unicode `NFKC` y valida el resultado contra una lista blanca estricta de identificadores seguros.

#code-block(
  title: "Parche defensivo de normalización canónica estricta y lista blanca tipada",
  lang: "diff",
  ```diff
  --- a/app/canonical_gate.py
  +++ b/app/canonical_gate.py
  @@ -1,17 +1,40 @@
   import re
  -from urllib.parse import parse_qs, unquote
  +import unicodedata
  +from urllib.parse import parse_qsl, unquote
   
  -DENYLIST_RE = re.compile(r"(?:\.\./|union\s+select|<script)", re.IGNORECASE)
  +SAFE_REPORT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,48}$")
   
   
  -def insecure_resolve_report(raw_query: str) -> dict[str, str]:
  -    if DENYLIST_RE.search(raw_query):
  -        raise ValueError("Blocked by perimeter pattern")
  +class CanonicalValidationError(ValueError):
  +    pass
   
  -    params = parse_qs(raw_query, keep_blank_values=False)
  -    report_id = unquote("".join(params.get("id", [])))
  -    return {"report_path": f"/var/reports/{report_id}.pdf"}
  +
  +def canonicalize_single_param(raw_query: str, expected_key: str) -> str:
  +    pairs = parse_qsl(raw_query, keep_blank_values=True, strict_parsing=True)
  +    seen: dict[str, str] = {}
  +    for key, val in pairs:
  +        if key in seen:
  +            raise CanonicalValidationError(f"Rejected duplicate parameter: {key}")
  +        seen[key] = val
  +    if expected_key not in seen:
  +        raise CanonicalValidationError(f"Missing required parameter: {expected_key}")
  +
  +    once_decoded = seen[expected_key]
  +    if unquote(once_decoded) != once_decoded:
  +        raise CanonicalValidationError("Rejected multi-encoded parameter")
  +
  +    normalized = unicodedata.normalize("NFKC", once_decoded)
  +    if unicodedata.normalize("NFKC", normalized) != normalized:
  +        raise CanonicalValidationError("Non-idempotent canonical form")
  +    return normalized
  +
  +
  +def resolve_report_canonical(raw_query: str) -> dict[str, str]:
  +    report_id = canonicalize_single_param(raw_query, "id")
  +    if not SAFE_REPORT_ID_RE.fullmatch(report_id):
  +        raise CanonicalValidationError("Rejected invalid report identifier")
  +    return {"report_id": report_id}
  ```
)

#callout(
  kind: "naranja",
  title: "Rol Defensivo Real de un WAF en Arquitectura Moderna",
)[
  Un filtro WAF perimetral basado en expresiones regulares nunca debe constituir la única barrera frente a inyecciones o recorridos de ruta. Su valor operativo reside en imponer cumplimiento estricto de protocolo (RFC 9110 y RFC 9112), absorber ráfagas volumétricas y emitir telemetría de anomalías, mientras que la seguridad estructural descansa en la normalización canónica y las consultas parametrizadas dentro del backend.
]

== Integridad de Mecanismos de Arranque

=== Fundamento Teórico

La continuidad operativa de un servidor Linux depende de una cadena determinista de arranque, programación de tareas y autenticación que forma parte de la Base de Computación Confiable (*Trusted Computing Base*, TCB). Podemos modelar esta cadena como un grafo acíclico dirigido de dependencias de inicio $D_"boot" = (U, E_"dep")$, donde cada vértice $u in U$ corresponde a una unidad de ejecución (unidades y temporizadores `systemd`, módulos compartidos de la pila PAM, archivos de claves autorizadas SSH y binarios críticos del sistema) y cada arista $(u_i, u_j) in E_"dep"$ indica que la inicialización o autenticación de $u_i$ invoca a $u_j$.

Si un archivo dentro de la clausura de arranque es alterado o añadido sin autorización fuera del ciclo de gestión de configuración firmado, se introduce un estado persistente no auditado que sobrevive a reinicios del sistema. Para detectar cualquier deriva de integridad en el sistema de arranque, definimos un manifiesto criptográfico inmutable $M_"ref"$ almacenado fuera del host auditado (o firmado con una clave fuera de línea). Sea $F_"crit"$ el conjunto de artefactos críticos supervisados y $H_"SHA256": {0, 1}^* -> {0, 1}^256$ la función resumen criptográfica resistente a colisiones. El estado del host es forensemente íntegro si y solo si:

$ forall f in F_"crit": quad (f in "Dom"(M_"ref")) and (H_"SHA256"("bytes"(f)) = M_"ref"[f]) $

Cualquier desviación produce una partición en tres conjuntos de hallazgos accionables: archivos *añadidos* ($F_"obs" without "Dom"(M_"ref")$), archivos *modificados* ($H_"SHA256"(f) != M_"ref"[f]$) y archivos *eliminados* ($"Dom"(M_"ref") without F_"obs"$).

=== Fronteras de Confianza

En Linux moderno, los mecanismos de ejecución persistente ya no se limitan a `/etc/crontab`. Una auditoría forense rigurosa debe cubrir de forma unificada cuatro superficies críticas de confianza: los directorios de unidades y *drop-ins* de `systemd` (`/etc/systemd/system`, `/usr/lib/systemd/system`), las pilas de autenticación PAM (`/etc/pam.d/` y módulos en `/lib/security/`), los archivos `authorized_keys` de cuentas administrativas y privilegiadas, y las sumas de verificación de binarios esenciales del sistema comparadas frente a la base de datos firmada del gestor de paquetes o una política IMA (*Integrity Measurement Architecture*).

#table(
  columns: (auto, 1fr, 1fr),
  inset: 6pt,
  align: left,
  stroke: 0.5pt + luma(180),
  fill: (_, row) => if row == 0 { rgb("#eef2f7") } else { none },
  [*Superficie Linux*], [*Rutas Auditadas*], [*Invariante Forense Verificado*],
  [Unidades y Timers], [`/etc/systemd/system/*.service`, `*.timer`], [Sin unidades no declaradas ni `ExecStart` fuera de `/usr/bin`],
  [Pila PAM], [`/etc/pam.d/*`, `/lib/x86_64-linux-gnu/security/*.so`], [Hash SHA-256 coincidente con paquetes firmados del distribuidor],
  [Claves SSH], [`/home/*/.ssh/authorized_keys`, `/root/.ssh/`], [Solo claves aprobadas en inventario; sin directivas `command=` no autorizadas],
  [Binarios TCB], [`/usr/sbin/sshd`, `/usr/bin/sudo`, `/usr/bin/login`], [Integridad criptográfica continua vía manifiesto firmado o `dm-verity`],
)

=== Diagnóstico del Defecto

Las rutinas de revisión tradicionales suelen inspeccionar únicamente `/etc/crontab` por nombre de archivo, ignorando los temporizadores `systemd`, las alteraciones en la pila PAM, la inyección de claves en `authorized_keys` y la sustitución silenciosa de binarios del sistema. El siguiente auditor muestra esa limitación estructural.

#code-block(
  title: "Auditor incompleto limitado a listar /etc/crontab sin verificación criptográfica",
  lang: "python",
  ```python
  from pathlib import Path


  def naive_boot_audit(root: Path) -> list[str]:
      crontab = root / "etc" / "crontab"
      if not crontab.exists():
          return []
      return [line.strip() for line in crontab.read_text().splitlines() if line.strip()]
  ```
)

=== Verificación de Invariantes

La suite `pytest` valida un motor forense determinista que compara el estado observado de unidades `systemd`, configuraciones PAM, archivos `authorized_keys` y binarios críticos contra un manifiesto SHA-256 de referencia inmutable, clasificando las anomalías en entradas añadidas, modificadas o eliminadas.

#code-block(
  title: "Pruebas unitarias de auditoría forense de arranque e integridad SHA-256 (pytest)",
  lang: "python",
  ```python
  import hashlib
  from pathlib import Path
  from forensics.boot_audit import audit_host_integrity


  def _sha256(data: bytes) -> str:
      return hashlib.sha256(data).hexdigest()


  def test_detects_unauthorized_systemd_unit_and_pam_drift(tmp_path: Path) -> None:
      pam = tmp_path / "etc/pam.d/sshd"
      pam.parent.mkdir(parents=True)
      pam.write_bytes(b"auth required pam_unix.so\n")
      baseline = {"etc/pam.d/sshd": _sha256(pam.read_bytes())}

      # Simula deriva en PAM y unidad systemd no declarada en línea base.
      pam.write_bytes(b"auth sufficient pam_custom.so\n")
      unit = tmp_path / "etc/systemd/system/telemetry-sync.timer"
      unit.parent.mkdir(parents=True)
      unit.write_bytes(b"[Timer]\nOnBootSec=2min\n")

      findings = audit_host_integrity(tmp_path, baseline)
      assert "etc/pam.d/sshd" in findings["modified"]
      assert "etc/systemd/system/telemetry-sync.timer" in findings["added"]
  ```
)

=== Remediación

El parche sustituye la inspección superficial de `crontab` por un auditor forense multi-superficie que recorre `systemd`, `pam.d`, `authorized_keys` y binarios críticos, computa resúmenes SHA-256 por bloques y reporta cualquier desviación respecto al manifiesto firmado.

#code-block(
  title: "Parche defensivo de verificación forense multi-superficie con SHA-256",
  lang: "diff",
  ```diff
  --- a/forensics/boot_audit.py
  +++ b/forensics/boot_audit.py
  @@ -1,8 +1,39 @@
  +import hashlib
   from pathlib import Path
   
  +WATCHED_GLOBS = (
  +    "etc/systemd/system/*.service",
  +    "etc/systemd/system/*.timer",
  +    "etc/pam.d/*",
  +    "root/.ssh/authorized_keys",
  +    "home/*/.ssh/authorized_keys",
  +    "usr/sbin/sshd",
  +)
   
  -def naive_boot_audit(root: Path) -> list[str]:
  -    crontab = root / "etc" / "crontab"
  -    if not crontab.exists():
  -        return []
  -    return [line.strip() for line in crontab.read_text().splitlines() if line.strip()]
  +
  +def compute_sha256(path: Path) -> str:
  +    digest = hashlib.sha256()
  +    with path.open("rb") as fh:
  +        for chunk in iter(lambda: fh.read(65536), b""):
  +            digest.update(chunk)
  +    return digest.hexdigest()
  +
  +
  +def audit_host_integrity(root: Path, baseline: dict[str, str]) -> dict[str, list[str]]:
  +    observed: dict[str, str] = {}
  +    for pattern in WATCHED_GLOBS:
  +        for path in sorted(root.glob(pattern)):
  +            if path.is_file():
  +                rel = path.relative_to(root).as_posix()
  +                observed[rel] = compute_sha256(path)
  +
  +    added = sorted(set(observed) - set(baseline))
  +    removed = sorted(set(baseline) - set(observed))
  +    modified = sorted(
  +        rel for rel in (set(observed) & set(baseline)) if observed[rel] != baseline[rel]
  +    )
  +    return {"added": added, "modified": modified, "removed": removed}
  ```
)

#callout(
  kind: "rojo",
  title: "Raíz de Confianza Externa e Inmutabilidad de Imagen",
)[
  Un manifiesto de integridad almacenado en el mismo disco editable que los binarios auditados no ofrece garantía criptográfica suficiente. En entornos críticos, la línea base debe firmarse con una clave fuera de línea o reforzarse mediante sistemas de archivos raíz inmutables (`dm-verity`) y mediciones en tiempo de carga con Linux IMA/EVM vinculadas al módulo TPM 2.0.
]

== Detección Estadística de Tráfico Periódico

=== Fundamento Teórico

La supervisión pasiva del tráfico saliente DNS y HTTP constituye la última línea de detección cuando un servicio interno exhibe comunicaciones automatizadas no autorizadas. En este entorno de auditoría, analizamos la secuencia ordenada de marcas temporales $t_0 < t_1 < dots < t_n$ asociada a cada par `(origen, destino)` y formamos el vector de intervalos $Delta t_k = t_k - t_(k-1)$ para $k = 1, dots, n$. Bajo un proceso periódico con *jitter* uniforme de amplitud relativa $j in [0, 0.5]$, la distribución teórica $T_k = Delta dot (1 + U[-j, +j])$ exhibe:

$ hat(mu) = 1 / n sum_(k=1)^n Delta t_k, quad hat(sigma) = sqrt(1 / n sum_(k=1)^n (Delta t_k - hat(mu))^2), quad "CV" = hat(sigma) / hat(mu) approx j / sqrt(3) $

Por contraste, el tráfico interactivo humano suele aproximarse a procesos de Poisson no homogéneos o distribuciones de cola pesada donde $"CV" >= 1$. Para evitar falsos positivos causados por ráfagas breves, combinamos el criterio $"CV" < tau_"cv"$ con la razón intercuartílica normalizada $"IQR" / "Mediana" < tau_"iqr"$ y, en consultas DNS salientes, evaluamos la entropía de Shannon por carácter de la etiqueta de subdominio $s$ de longitud $L$:

$ H(s) = - sum_(c in "Alf"(s)) p(c) log_2 p(c) $

Subdominios codificados de longitud elevada ($L >= 24$) combinados con alta entropía ($H(s) >= 3.8$ bits/símbolo) señalan anomalías de transporte encubierto sobre DNS que requieren correlación inmediata con la cadencia temporal.

=== Fronteras de Confianza

Los registros de flujo saliente se recolectan fuera de banda desde el resolvedor DNS corporativo y el proxy de salida autenticado, impidiendo que un nodo inspeccionado altere su propia telemetría. Antes del motor estadístico, una lista blanca verificada filtra servicios periódicos legítimos conocidos (sincronización NTP, comprobaciones OCSP y *health checks* internos) para mantener una tasa de falsos positivos operativamente manejable.

#diagram-frame(
  caption: [Tubería de telemetría estadística: recolección fuera de banda de flujos DNS y HTTP, extracción de métricas temporales y entropía, y generación de alertas en SIEM.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node((0, 0), [*Colector Saliente* \ Logs DNS y Proxy HTTP \ Fuera de banda], stroke: 0.8pt + rgb("#00695c"), fill: rgb("#e0f2f1"), corner-radius: 4pt, inset: 7pt),
    node((1, 0), [*Extractor Temporal* \ Ventana deslizante \ Cálculo CV y $H(s)$], stroke: 0.8pt + rgb("#283593"), fill: rgb("#e8eaf6"), corner-radius: 4pt, inset: 7pt),
    node((2, 0), [*Motor de Alertas* \ Filtro lista blanca \ Correlación SIEM], stroke: 0.8pt + rgb("#6a1b9a"), fill: rgb("#f3e5f5"), corner-radius: 4pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7pt)[Series\ $Delta t_k$ y FQDN], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "->", label: text(size: 7pt)[Puntaje\ anómalo], label-side: top, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

Un detector ingenuo que solo emite alertas cuando todos los intervalos son idénticos (`stdev == 0`) queda completamente ciego ante cualquier variación estocástica menor (por ejemplo, un *jitter* del 15 % o 25 %) y tampoco inspecciona la entropía léxica de las etiquetas DNS salientes.

#code-block(
  title: "Detector ingenuo ciego al jitter temporal y a la entropía DNS",
  lang: "python",
  ```python
  import statistics


  def naive_periodic_detector(timestamps: list[float]) -> bool:
      if len(timestamps) < 5:
          return False
      deltas = [b - a for a, b in zip(timestamps, timestamps[1:])]
      return statistics.pstdev(deltas) == 0.0
  ```
)

=== Verificación de Invariantes

Las pruebas `pytest` contrastan tres escenarios reproducibles con semilla fija: una serie periódica con *jitter* del 20 % (que debe disparar detección), una serie exponencial de tráfico interactivo de Poisson (que no debe generar alerta) y una etiqueta DNS de alta entropía frente a un subdominio corporativo normal.

#code-block(
  title: "Pruebas unitarias del detector estadístico de series temporales y entropía DNS (pytest)",
  lang: "python",
  ```python
  import random
  from telemetry.egress_detector import analyze_egress_flow, shannon_entropy


  def test_detects_jittered_periodic_series_and_ignores_poisson() -> None:
      rng = random.Random(42)
      t_periodic = [0.0]
      for _ in range(30):
          t_periodic.append(t_periodic[-1] + 60.0 * (1.0 + rng.uniform(-0.20, 0.20)))

      t_poisson = [0.0]
      for _ in range(30):
          t_poisson.append(t_poisson[-1] + rng.expovariate(1.0 / 60.0))

      res_periodic = analyze_egress_flow(t_periodic, destination="api.example.net")
      res_poisson = analyze_egress_flow(t_poisson, destination="cdn.example.net")
      assert res_periodic["periodic_anomaly"] is True
      assert res_periodic["cv"] < 0.30
      assert res_poisson["periodic_anomaly"] is False


  def test_distinguishes_high_entropy_dns_label() -> None:
      benign = shannon_entropy("mail-gateway-01")
      anomalous = shannon_entropy("k9x4m2q8v7p1z6b3n5w0r4t8y2j7")
      assert benign < 3.6
      assert anomalous > 3.8
  ```
)

=== Remediación

El parche introduce el cálculo robusto del coeficiente de variación $"CV"$, la dispersión intercuartílica normalizada, una lista blanca de destinos periódicos legítimos y el cálculo de entropía de Shannon sobre las etiquetas de subdominio DNS.

#code-block(
  title: "Parche defensivo de detección estadística con CV, IQR y entropía DNS",
  lang: "diff",
  ```diff
  --- a/telemetry/egress_detector.py
  +++ b/telemetry/egress_detector.py
  @@ -1,8 +1,46 @@
  +from collections import Counter
  +import math
   import statistics
   
  +BENIGN_PERIODIC_DESTS = {"time.cloudflare.com", "ocsp.pki.internal"}
   
  -def naive_periodic_detector(timestamps: list[float]) -> bool:
  -    if len(timestamps) < 5:
  -        return False
  -    deltas = [b - a for a, b in zip(timestamps, timestamps[1:])]
  -    return statistics.pstdev(deltas) == 0.0
  +
  +def shannon_entropy(label: str) -> float:
  +    if not label:
  +        return 0.0
  +    counts = Counter(label)
  +    total = len(label)
  +    return -sum((c / total) * math.log2(c / total) for c in counts.values())
  +
  +
  +def analyze_egress_flow(
  +    timestamps: list[float],
  +    destination: str,
  +    dns_label: str = "",
  +    cv_threshold: float = 0.35,
  +    entropy_threshold: float = 3.8,
  +) -> dict[str, object]:
  +    if destination in BENIGN_PERIODIC_DESTS or len(timestamps) < 10:
  +        return {"periodic_anomaly": False, "dns_anomaly": False, "cv": None}
  +
  +    ordered = sorted(timestamps)
  +    deltas = [b - a for a, b in zip(ordered, ordered[1:]) if b > a]
  +    mean_dt = statistics.fmean(deltas)
  +    cv = statistics.pstdev(deltas) / mean_dt if mean_dt > 0 else float("infinity")
  +    q1, med, q3 = statistics.quantiles(deltas, n=4)
  +    iqr_ratio = (q3 - q1) / med if med > 0 else float("infinity")
  +
  +    periodic_anomaly = (mean_dt >= 5.0) and (cv < cv_threshold) and (iqr_ratio < 0.60)
  +    entropy = shannon_entropy(dns_label)
  +    dns_anomaly = len(dns_label) >= 24 and entropy >= entropy_threshold
  +    return {
  +        "periodic_anomaly": periodic_anomaly,
  +        "dns_anomaly": dns_anomaly,
  +        "cv": round(cv, 4),
  +        "iqr_ratio": round(iqr_ratio, 4),
  +        "dns_entropy": round(entropy, 4),
  +    }
  ```
)

#callout(
  kind: "morado",
  title: "Calibración Operativa y Síntesis del Capítulo IX",
)[
  La eficacia de un detector estadístico de telemetría saliente depende tanto del modelo matemático como del mantenimiento riguroso de la línea base organizacional: catalogar servicios periódicos benignos (NTP, actualizaciones de repositorios, agentes de monitoreo y OCSP) evita la fatiga de alertas. En conjunto, los cinco casos de estudio de _Puriy_ consolidan una defensa trazable desde la topología de red y el transporte cifrado hasta la normalización de aplicaciones, la integridad del arranque y la observabilidad estadística continua.
]
