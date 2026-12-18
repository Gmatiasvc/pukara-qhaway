#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "XVI",
  quechua: "T'inkiy",
  quechua-meaning: "Enlace autenticado entre segmentos de red",
  title: "Protocolos de Red Perimetrales",
  summary: "Integridad criptográfica en la resolución DNS mediante DNSSEC y transporte cifrado DoT/DoH, diseño de túneles modernos con WireGuard y Noise_IK, control de acceso en capa de enlace mediante VLANs autenticadas con IEEE 802.1X y seguridad inalámbrica empresarial bajo WPA3-SAE.",
  accent: rgb("#1e3a8a"),
)

== Defensa Criptográfica en Capas Inferiores

La arquitectura de red tradicional asumía que el perímetro físico proporcionaba una frontera de confianza implícita: toda trama que circulaba por un conmutador interno, todo paquete enrutado entre sedes corporativas y toda respuesta entregada por un resolutor de nombres local se aceptaba sin verificación criptográfica de origen. Ese modelo resulta insostenible ante topologías distribuidas, trabajo remoto, infraestructura híbrida y densidad elevada de dispositivos en segmentos compartidos. Cuando las capas inferiores carecen de autenticación explícita, los controles aplicados en la capa de aplicación heredan una base vulnerable a redirección de tráfico, suplantación de infraestructura y movimiento lateral silencioso.

En la tradición conceptual de esta obra, _T'inkiy_ designa el acto de unir o enlazar dos elementos de forma firme y verificable. Trasladado a la ingeniería de protocolos perimetrales, el principio implica que ningún enlace —sea lógico en la resolución de nombres, superpuesto mediante túneles de capa 3, conmutado en capa 2 o radiado sobre el espectro electromagnético— debe transportar tráfico productivo sin establecer primero identidad criptográfica, integridad de mensajes y aislamiento estricto de dominio. La seguridad de red deja así de depender de la ubicación física del puerto o de la confianza implícita en la subred para sustentarse en invariantes verificables mediante protocolos estandarizados.

Cada capa inferior introduce amenazas y garantías ortogonales. La resolución de nombres requiere autenticar el origen de los registros autoritativos (`DNSSEC`) y proteger la confidencialidad del último salto entre cliente y resolutor (`DoT` y `DoH`). La interconexión entre redes exige túneles minimalistas con vinculación explícita entre clave pública y prefijos enrutables (`WireGuard` sobre `Noise_IK`). En la red cableada local, la segmentación mediante etiquetas `IEEE 802.1Q` solo es defensivamente sólida cuando se elimina la VLAN nativa compartida y cada puerto físico exige autenticación mutua basada en certificados (`IEEE 802.1X` con `EAP-TLS`). Finalmente, el acceso inalámbrico empresarial demanda intercambio resistente a verificación fuera de línea (`WPA3-SAE`), protección obligatoria de tramas de gestión (`IEEE 802.11w`) y aislamiento estricto entre estaciones asociadas.

#figure(
  table(
    columns: (1.1fr, 0.9fr, 1.4fr, 1.5fr),
    inset: 6pt,
    align: (left, left, left, left),
    stroke: 0.5pt + rgb("#cbd5e1"),
    fill: (x, y) => if y == 0 { rgb("#f3f6fb") } else { white },
    [*Protocolo*], [*Capa*], [*Primitiva Principal*], [*Invariante Defensivo*],
    [`DNSSEC` / `DoT` / `DoH`], [Aplicación / Transporte], [Firmas asimétricas `RRSIG` y `TLS 1.3`], [Autenticidad de registros `DNS` y confidencialidad de consultas],
    [`WireGuard` (`Noise_IK`)], [Red (L3)], [`Curve25519`, `ChaCha20-Poly1305`, `BLAKE2s`], [Enrutamiento ligado a clave pública y secreto hacia adelante],
    [`VLAN` + `IEEE 802.1X`], [Enlace (L2)], [`EAP-TLS` mutuo sobre `EAPOL` y `RADIUS`], [Control de admisión por puerto y cuarentena automática],
    [`WPA3-SAE` + `802.11w`], [Enlace inalámbrico], [`Dragonfly` (`H2E`) y `BIP-CMAC` / `GMAC`], [Resistencia a diccionario sin conexión e integridad de gestión],
  ),
  caption: text(size: 8.5pt, style: "italic", fill: rgb("#475569"))[Resumen comparativo de mecanismos criptográficos en protocolos perimetrales y de capa de enlace.],
)

#callout(kind: "azul", title: "Principio de Confianza Verificable desde la Capa de Enlace")[
  La defensa en profundidad falla cuando una capa superior deposita confianza ciega en la capa inmediatamente inferior. Autenticar el acceso en capa 2 (`IEEE 802.1X`, `WPA3-SAE`), cifrar el tránsito entre segmentos (`WireGuard`) y validar criptográficamente la resolución de nombres (`DNSSEC`, `DoT` / `DoH`) constituye una cadena continua donde cada frontera aplica verificación explícita antes de reenviar un solo paquete productivo.
]

== Autenticación Criptográfica en Resolución DNS

=== Fundamento Teórico

El Sistema de Nombres de Dominio (`DNS`) fue diseñado originalmente sobre datagramas `UDP` en el puerto `53` sin mecanismos de autenticación de origen ni protección de confidencialidad. Un resolutor recursivo tradicional valida las respuestas únicamente mediante un identificador de transacción de 16 bits, el puerto origen efímero y la coincidencia de la pregunta (`QNAME` y `QTYPE`). Esa arquitectura expone al plano de nombres a respuestas forjadas en tránsito, envenenamiento de caché y observación pasiva de patrones de navegación o telemetría corporativa.

Las extensiones de seguridad de DNS (`DNSSEC`, definidas en las `RFC 4033`, `RFC 4034` y `RFC 4035`) resuelven el problema de autenticidad e integridad de datos sin alterar la semántica jerárquica del árbol de nombres. En lugar de cifrar las consultas, `DNSSEC` introduce firmas digitales verificables desde un único ancla de confianza en la zona raíz (`Root Trust Anchor`) hasta el conjunto de registros de recursos (`RRset`) de la zona hoja. Cada zona firmada publica sus claves públicas mediante registros `DNSKEY`, habitualmente separando roles entre una clave de firma de zona (`ZSK`), que firma los conjuntos de registros operativos generando registros `RRSIG`, y una clave de firma de clave (`KSK`), que firma el propio `RRset` de `DNSKEY` para facilitar rotaciones sin coordinar cambios en la zona padre.

La delegación criptográfica entre una zona padre y una zona hija se materializa mediante el registro `DS` (_Delegation Signer_), publicado y firmado en la zona padre, el cual contiene el resumen criptográfico (`SHA-256` o `SHA-384`) de la `KSK` de la zona hija. Al resolver un nombre, el resolutor validador reconstruye la cadena descendente: verifica la `DNSKEY` raíz contra su ancla local, comprueba el registro `DS` del dominio de nivel superior (`TLD`), valida la `DNSKEY` del `TLD` contra ese resumen y repite el proceso hasta autenticar la firma `RRSIG` del registro final. Asimismo, para impedir que un intermediario falsifique respuestas de inexistencia (`NXDOMAIN`), `DNSSEC` provee negación autenticada de existencia mediante registros `NSEC` o `NSEC3` (este último utilizando resúmenes iterados con sal para mitigar la enumeración directa de zonas). Cuando la validación completa tiene éxito, el resolutor activa el bit `AD` (_Authenticated Data_) en la respuesta; cuando una firma es inválida o un registro `DS` esperado falta, el resolutor debe descartar el resultado y devolver `SERVFAIL`.

Dado que `DNSSEC` garantiza integridad de origen pero deja visibles los nombres consultados en tránsito, la confidencialidad entre el cliente (_stub resolver_) y el resolutor recursivo —o entre un reenviador local y su servidor ascendente— se aborda mediante transporte cifrado: `DoT` (_DNS over TLS_, `RFC 7858`, operando sobre `TCP` en el puerto `853`) y `DoH` (_DNS over HTTPS_, `RFC 8484`, encapsulando mensajes DNS en solicitudes `HTTP/2` o `HTTP/3` sobre el puerto `443`). En ambos casos, la validación estricta del certificado X.509 del resolutor mediante `SNI` y el conjunto de autoridades certificadoras del sistema resulta indispensable; de lo contrario, el cifrado de transporte sería vulnerable a interceptación activa en el primer salto.

=== Fronteras de Confianza

La frontera crítica en una infraestructura corporativa separa la red interna de clientes del resolutor validador local (`Unbound`) y a este último de la jerarquía autoritativa externa o de los resolutores ascendentes en Internet. El validador local constituye el punto de aplicación de políticas: debe exigir validación `DNSSEC` en modo estricto (rechazando respuestas manipuladas) y emplear canales `TLS` autenticados cuando reenvía consultas hacia resolutores externos.

#diagram-frame(
  caption: [Cadena de confianza en resolución DNS: transporte cifrado `DoT` en el tramo de reenvío y verificación jerárquica `DNSSEC` desde la raíz hasta la zona autoritativa.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#1e3a8a"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), align(center)[*Cliente Interno* \ `Stub Resolver`], fill: rgb("#f3f6fb"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), align(center)[*Resolutor Local* \ `Unbound` (`AD=1`)], fill: rgb("#f2f8fa"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), align(center)[*Zona Raíz / TLD* \ `DNSKEY` y `DS`], fill: rgb("#fcf6f3"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), align(center)[*Ancla Local* \ `root.key` (`KSK`)], fill: rgb("#f3f9f5"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), align(center)[*Zona Autoritativa* \ `RRset` + `RRSIG`], fill: rgb("#fcf6f3"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "<->", label: text(size: 7.8pt)[`DoT 853`], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", label: text(size: 7.8pt)[`DS` /\ `DNSKEY`], label-side: top, label-sep: 4pt),
    edge((1, 1), (1, 0), "->", label: text(size: 7.8pt)[Confianza], label-side: right, label-sep: 4pt),
    edge((2, 0), (2, 1), "->", label: text(size: 7.8pt)[Delegación], label-side: right, label-sep: 4pt),
    edge((1, 0), (2, 1), "<->", label: text(size: 7.8pt)[`RRSIG`], label-side: left, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

En despliegues operativos es frecuente encontrar resolutores `Unbound` configurados inicialmente para pruebas de conectividad y promovidos a producción sin endurecimiento. El archivo `/etc/unbound/unbound.conf` que se presenta a continuación exhibe cuatro defectos estructurales que anulan simultáneamente las garantías de `DNSSEC` y la confidencialidad de transporte.

#code-block(
  lang: "yaml",
  title: "Configuración insegura de resolutor recursivo (/etc/unbound/unbound.conf)",
  ```yaml
  server:
    interface: 0.0.0.0
    access-control: 10.20.0.0/16 allow
    val-permissive-mode: yes
    harden-dnssec-stripped: no
    harden-glue: no
    qname-minimisation: no

  forward-zone:
    name: "."
    forward-tls-upstream: no
    forward-addr: 198.51.100.53@53
    forward-addr: 203.0.113.53@53
  ```,
)

El análisis de causa raíz revela fallos encadenados en el modelo de validación:
- *Modo permisivo activo (`val-permissive-mode: yes`)*: aunque el módulo validador evalúe las firmas `RRSIG`, registra el fallo pero entrega igualmente respuestas `BOGUS` al cliente en lugar de retornar `SERVFAIL`. En la práctica, desactiva la protección de `DNSSEC`.
- *Ausencia de ancla de confianza (`auto-trust-anchor-file`)*: sin una referencia gestionada automáticamente mediante `RFC 5011` hacia `/var/lib/unbound/root.key`, el resolutor carece de raíz criptográfica verificada para anclar la cadena `DS` / `DNSKEY`.
- *Permisión de respuestas despojadas (`harden-dnssec-stripped: no`)*: permite aceptar respuestas sin firmas `RRSIG` incluso cuando existe una delegación firmada conocida, facilitando ataques de degradación silenciosa.
- *Reenvío en texto claro (`forward-tls-upstream: no` en puerto `53`)*: expone cada consulta corporativa a observación y alteración en tránsito y omite la autenticación del certificado `TLS` del resolutor ascendente (`tls-cert-bundle` y verificación de nombre `SNI` mediante `#hostname`). Asimismo, deshabilitar `qname-minimisation` divulga el nombre de dominio completo a servidores intermedios de la jerarquía innecesariamente.

=== Verificación de Invariantes

Para garantizar que ningún cambio de infraestructura degrade silenciosamente la validación `DNSSEC` ni el cifrado ascendente, las políticas del resolutor deben verificarse automáticamente en la canalización de integración continua antes de recargar el demonio `unbound`. La siguiente suite defensiva en `pytest` analiza la configuración declarativa y comprueba las invariantes de autenticidad, minimización y transporte cifrado.

#code-block(
  lang: "python",
  title: "Suite de validación defensiva para Unbound (tests/test_dnssec_policy.py)",
  ```python
  import re
  from pathlib import Path
  import pytest


  def parse_unbound_config(raw_text: str) -> dict[str, list[str]]:
      directives: dict[str, list[str]] = {}
      for line in raw_text.splitlines():
          stripped = line.split("#", 1)[0].strip()
          if not stripped or ":" not in stripped:
              continue
          key, value = stripped.split(":", 1)
          key = key.strip()
          value = value.strip().strip('"')
          directives.setdefault(key, []).append(value)
      return directives


  def extract_forward_addrs(raw_text: str) -> list[str]:
      addrs: list[str] = []
      for line in raw_text.splitlines():
          stripped = line.strip()
          if stripped.startswith("forward-addr:"):
              addrs.append(stripped.split(":", 1)[1].strip())
      return addrs


  @pytest.fixture
  def unbound_raw() -> str:
      return Path("/etc/unbound/unbound.conf").read_text(encoding="utf-8")


  def test_dnssec_strict_validation_enabled(unbound_raw: str) -> None:
      cfg = parse_unbound_config(unbound_raw)
      assert cfg.get("val-permissive-mode") == ["no"]
      assert cfg.get("harden-dnssec-stripped") == ["yes"]
      assert cfg.get("harden-glue") == ["yes"]
      assert cfg.get("qname-minimisation") == ["yes"]
      anchors = cfg.get("auto-trust-anchor-file", [])
      assert len(anchors) == 1 and anchors[0].endswith("root.key")


  def test_dot_upstream_requires_tls_and_sni(unbound_raw: str) -> None:
      cfg = parse_unbound_config(unbound_raw)
      assert cfg.get("forward-tls-upstream") == ["yes"]
      bundles = cfg.get("tls-cert-bundle", [])
      assert len(bundles) == 1 and bundles[0].startswith("/etc/ssl/")
      forwarders = extract_forward_addrs(unbound_raw)
      assert len(forwarders) >= 2
      dot_pattern = re.compile(r"^[0-9a-fA-F:.]+@853#[a-zA-Z0-9.-]+$")
      for entry in forwarders:
          assert dot_pattern.match(entry), f"Reenviador DoT sin SNI o puerto 853: {entry}"
  ```,
)

=== Remediación

El endurecimiento corrige el resolutor en tres ejes simultáneos: vincula la validación estricta al ancla raíz gestionada por `RFC 5011` (inicializada previamente con `unbound-anchor`), deshabilita el modo permisivo junto con las respuestas despojadas de firma, y fuerza que todo tráfico ascendente utilice `DoT` en el puerto `853` con verificación explícita del nombre de certificado mediante el sufijo `#hostname` respaldado por el almacén de certificados de confianza del sistema operativo. Asimismo, restringe la escucha a la interfaz interna de servicios para impedir exposición como resolutor abierto.

#code-block(
  lang: "diff",
  title: "Parche defensivo para validación estricta DNSSEC y DoT (/etc/unbound/unbound.conf)",
  ```diff
  --- a/etc/unbound/unbound.conf
  +++ b/etc/unbound/unbound.conf
  @@ -1,13 +1,18 @@
   server:
  -  interface: 0.0.0.0
  +  interface: 10.20.0.53
     access-control: 10.20.0.0/16 allow
  -  val-permissive-mode: yes
  -  harden-dnssec-stripped: no
  -  harden-glue: no
  -  qname-minimisation: no
  +  access-control: 0.0.0.0/0 refuse
  +  auto-trust-anchor-file: "/var/lib/unbound/root.key"
  +  tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"
  +  val-permissive-mode: no
  +  val-clean-additional: yes
  +  harden-dnssec-stripped: yes
  +  harden-glue: yes
  +  harden-algo-downgrade: yes
  +  qname-minimisation: yes
   
   forward-zone:
     name: "."
  -  forward-tls-upstream: no
  -  forward-addr: 198.51.100.53@53
  -  forward-addr: 203.0.113.53@53
  +  forward-tls-upstream: yes
  +  forward-addr: 198.51.100.53@853#dns-a.pukara.example
  +  forward-addr: 203.0.113.53@853#dns-b.pukara.example
  ```,
)

En entornos donde los clientes finales emplean `DoH` sobre el puerto `443`, el mismo principio exige publicar un resolutor interno autenticado con `DNSSEC` y controlar mediante política de red los puntos finales externos no gestionados, de modo que la confidencialidad del transporte no eluda la visibilidad defensiva ni la validación criptográfica corporativa.

#callout(kind: "cian", title: "Ortogonalidad entre DNSSEC y DoT / DoH")[
  `DNSSEC` y el transporte cifrado (`DoT` / `DoH`) resuelven problemas distintos y complementarios. `DoT` y `DoH` protegen la confidencialidad e integridad únicamente en el salto punto a punto entre cliente y resolutor, pero no demuestran que el resolutor haya recibido datos auténticos del servidor autoritativo. Recíprocamente, `DNSSEC` autentica criptográficamente los registros desde el origen hasta el validador, pero transmite los nombres consultados en claro. Un diseño perimetral robusto combina ambos controles.
]

== Túneles Criptográficos con WireGuard

=== Fundamento Teórico

Las arquitecturas clásicas de redes privadas virtuales como `IPsec` (`IKEv2`) y `OpenVPN` acumulan décadas de negociación criptográfica compleja, docenas de algoritmos heredados y decenas de miles de líneas de código en el plano de control, lo que históricamente amplió su superficie de errores de configuración y fallos de implementación. `WireGuard` adopta una filosofía de diseño radicalmente minimalista: reside como interfaz de red de capa 3 en el núcleo del sistema operativo (menos de 4000 líneas de código en su implementación de referencia), opera sobre `UDP` (convencionalmente en el puerto `51820`), prescinde por completo de la negociación dinámica de algoritmos y fija una única combinación moderna de primitivas criptográficas auditables (`Curve25519`, `ChaCha20-Poly1305`, `BLAKE2s`, `SipHash24` y `HKDF`).

El concepto arquitectónico central de `WireGuard` es el _Cryptokey Routing_ (enrutamiento por clave criptográfica). Cada interfaz local mantiene una tabla que asocia de forma unívoca la clave pública estática `Curve25519` de cada par remoto con una lista explícita de prefijos IP permitidos (`AllowedIPs`). Esta estructura cumple simultáneamente dos funciones inseparables:
- *En transmisión saliente*: funciona como tabla de encaminamiento interna de la interfaz; para un paquete con dirección destino $d$, el núcleo selecciona al par cuyo prefijo en `AllowedIPs` ofrece la coincidencia más específica (_longest prefix match_) y cifra el paquete exclusivamente con la clave de sesión establecida con dicho par.
- *En recepción entrante*: actúa como lista de control de acceso criptográfica (_ingress ACL_); tras descifrar y autenticar un paquete procedente de un par identificado por su clave pública, el núcleo verifica que la dirección IP origen del paquete interior pertenezca exactamente a los `AllowedIPs` configurados para ese par. Cualquier paquete cuyo origen interior no coincida se descarta silenciosamente, impidiendo que un nodo comprometido suplante direcciones de otro segmento conectado al mismo concentrador.

En el plano de disponibilidad y ocultamiento perimetral, `WireGuard` permanece completamente silencioso ante datagramas no autenticados: nunca responde con mensajes de error a paquetes cuyo código de autenticación `MAC1` (calculado sobre la clave pública del receptor) sea inválido, dificultando el descubrimiento pasivo de puertas de enlace. Bajo condiciones de congestión o saturación de solicitudes de negociación, el receptor conmuta a un mecanismo sin estado de galletas criptográficas (`MAC2` basado en un secreto rotativo de corta duración y la dirección origen del remitente), desplazando el costo computacional del intercambio asimétrico sin reservar memoria de sesión por adelantado.

=== Modelo Matemático

El establecimiento de sesión en `WireGuard` instancia el patrón `Noise_IKpsk2` del marco criptográfico _Noise Protocol Framework_, caracterizado por un único viaje de ida y vuelta (_1-RTT_) donde el iniciador conoce previamente la clave pública estática del respondedor y ambos pares pueden incorporar una clave precompartida simétrica opcional $Q in {0, 1}^256$ para preservar la confidencialidad frente a futuros adversarios cuánticos (_post-quantum confidentiality_).

Sea $cal(G)$ el subgrupo de orden primo de la curva elíptica de Montgomery `Curve25519` definida sobre el cuerpo finito $FF_p$ con $p = 2^255 - 19$ mediante la ecuación $y^2 = x^3 + 486662 x^2 + x$, con punto generador $G$. Denotamos por `"dh"(k, P)` la multiplicación escalar `X25519` de un escalar privado $k$ por una coordenada pública $P$. Cada participante posee un par estático y genera un par efímero por sesión:
- Iniciador: clave estática $(s_"init", S_"init" = "dh"(s_"init", G))$ y clave efímera $(e_"init", E_"init" = "dh"(e_"init", G))$.
- Respondedor: clave estática $(s_"resp", S_"resp" = "dh"(s_"resp", G))$ y clave efímera $(e_"resp", E_"resp" = "dh"(e_"resp", G))$.

El protocolo utiliza la función resumen `"BLAKE2s"` de 256 bits y una familia de funciones de derivación basadas en `HMAC-BLAKE2s` denotadas por `"kdf"_1`, `"kdf"_2` y `"kdf"_3`, que producen respectivamente una, dos o tres salidas de 256 bits a partir de una clave de encadenamiento $C$ y un material de entrada $x$:

$ "kdf"_1(C, x) = "HMAC"("HMAC"(C, x), "0x01") $

$ (tau_1, tau_2) = "kdf"_2(C, x) <==> tau_1 = "kdf"_1(C, x), quad tau_2 = "HMAC"("HMAC"(C, x), tau_1 parallel "0x02") $

$ (tau_1, tau_2, tau_3) = "kdf"_3(C, x) <==> (tau_1, tau_2) = "kdf"_2(C, x), quad tau_3 = "HMAC"("HMAC"(C, x), tau_2 parallel "0x03") $

Antes de intercambiar mensajes, ambos extremos inicializan determinísticamente el estado de encadenamiento $C_0$ y el resumen acumulado de transcripción $H_0$ ligados a la cadena de identificación del protocolo y a la clave pública estática del respondedor:

$ C_0 = "BLAKE2s"("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s") $
$ H_0 = "BLAKE2s"(C_0 parallel "WireGuard v1 zx2c4 Jason@zx2c4.com") $
$ H_1 = "BLAKE2s"(H_0 parallel S_"resp") $

*Mensaje 1 (Iniciador a Respondedor).* El iniciador genera su clave efímera $e_"init"$, actualiza la clave de encadenamiento y la transcripción con $E_"init"$, y realiza el primer intercambio Diffie-Hellman efímero-estático $"dh"(e_"init", S_"resp")$ para cifrar su propia identidad estática $S_"init"$ mediante `ChaCha20-Poly1305` (denotado como `"aead"` con nonce nulo $0$ dado que cada clave derivada se utiliza una sola vez):

$ C_1 = "kdf"_1(C_0, E_"init"), quad H_2 = "BLAKE2s"(H_1 parallel E_"init") $
$ (C_2, kappa_1) = "kdf"_2(C_1, "dh"(e_"init", S_"resp")) $
$ c_"stat" = "aead"(kappa_1, 0, S_"init", H_2), quad H_3 = "BLAKE2s"(H_2 parallel c_"stat") $

A continuación mezcla el secreto estático-estático `"dh"(s_"init", S_"resp")` para autenticar la identidad del iniciador y cifrar una marca temporal monotónica `"ts"` en formato `TAI64N` de 12 bytes, garantizando protección contra repetición sin almacenar claves efímeras históricas:

$ (C_3, kappa_2) = "kdf"_2(C_2, "dh"(s_"init", S_"resp")) $
$ c_"ts" = "aead"(kappa_2, 0, "ts", H_3), quad H_4 = "BLAKE2s"(H_3 parallel c_"ts") $

*Mensaje 2 (Respondedor a Iniciador).* Tras verificar que $S_"init"$ corresponde a un par autorizado y que `"ts"` es estrictamente mayor que el último valor observado para ese par, el respondedor genera su clave efímera $e_"resp"$, incorpora $E_"resp"$ al estado y mezcla los productos efímero-efímero $"dh"(e_"resp", E_"init")$ y efímero-estático $"dh"(e_"resp", S_"init")$, seguidos de la clave simétrica precompartida $Q$:

$ C_4 = "kdf"_1(C_3, E_"resp"), quad H_5 = "BLAKE2s"(H_4 parallel E_"resp") $
$ C_5 = "kdf"_1(C_4, "dh"(e_"resp", E_"init")), quad C_6 = "kdf"_1(C_5, "dh"(e_"resp", S_"init")) $
$ (C_7, tau_"psk", kappa_3) = "kdf"_3(C_6, Q), quad H_6 = "BLAKE2s"(H_5 parallel tau_"psk") $
$ c_"empty" = "aead"(kappa_3, 0, epsilon, H_6), quad H_7 = "BLAKE2s"(H_6 parallel c_"empty") $

*Derivación de claves de transporte y rotación automática.* Completado el intercambio, ambos extremos derivan claves simétricas direccionales independientes $(T_"send", T_"recv") = "kdf"_2(C_7, epsilon)$ e inmediatamente borran de memoria volátil los escalares efímeros $(e_"init", e_"resp")$ junto con el estado intermedio $C_k$. La desaparición de los escalares efímeros garantiza *secreto perfecto hacia adelante*: la revelación posterior de $s_"init"$ y $s_"resp"$ no permite recomputar `"dh"(e_"resp", E_"init")` ni descifrar sesiones pasadas. Además, la contribución de $Q$ asegura que incluso un adversario capaz de resolver logaritmos discretos sobre `Curve25519` en el futuro requiera conocer $Q$ para recuperar $C_7$.

Cada paquete de datos se autentica y cifra con `ChaCha20-Poly1305` usando un contador monotónico de 64 bits $n$ como nonce, validado en recepción mediante una ventana deslizante anti-repetición. Para acotar la vida útil de las claves de sesión sin intervención administrativa, el protocolo impone umbrales deterministas de renegociación y rechazo duro:

$ n_"rekey" = 2^60, quad t_"rekey" = 120 "s", quad n_"reject" = 2^64 - 2^4 - 1, quad t_"reject" = 180 "s" $

Al superar $n_"rekey"$ mensajes o $t_"rekey"$ segundos se dispara una nueva negociación `Noise_IKpsk2` en segundo plano; si la sesión alcanza $n_"reject"$ o $t_"reject"$ sin renovarse, la clave se invalida y se elimina de memoria de forma irreversible.

=== Fronteras de Confianza

La frontera de confianza de `WireGuard` reside en la interfaz virtual de capa 3: todo tráfico que ingresa desde Internet sobre `UDP` `51820` se considera no confiable hasta superar la verificación `MAC1`, el descifrado `AEAD` con clave de sesión vigente y la comprobación estricta del origen IP frente a `AllowedIPs`.

#diagram-frame(
  caption: [Establecimiento `Noise_IKpsk2` y aplicación de _Cryptokey Routing_ en la frontera de la interfaz `wg0`.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#1e3a8a"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), align(center)[*Sede Remota* \ $(s_"init", e_"init", Q)$], fill: rgb("#f3f6fb"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), align(center)[*Red No Confiable* \ `UDP 51820`], fill: rgb("#fbf4f6"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), align(center)[*Concentrador `wg0`* \ $(s_"resp", e_"resp", Q)$], fill: rgb("#f2f8fa"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), align(center)[*Tabla `AllowedIPs`* \ `ACL` + Ruta L3], fill: rgb("#f3f9f5"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7.8pt)[Msg 1:\ $E_"init", c_"stat", c_"ts"$], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", label: text(size: 7.8pt)[Msg 2\ + `AEAD`], label-side: top, label-sep: 4pt),
    edge((2, 0), (2, 1), "->", label: text(size: 7.8pt)[Valida\ IP origen], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

Un error recurrente al desplegar concentradores `WireGuard` entre sucursales consiste en reutilizar plantillas diseñadas para clientes individuales de salida completa hacia Internet (`full-tunnel`) dentro de una topología multi-sede. La siguiente configuración de `/etc/wireguard/wg0.conf` ilustra un defecto de arquitectura que compromete tanto el aislamiento de segmentos como la trazabilidad declarativa.

#code-block(
  lang: "ini",
  title: "Configuración insegura de concentrador multi-sede (/etc/wireguard/wg0.conf)",
  ```ini
  [Interface]
  Address = 10.40.0.1/24
  ListenPort = 51820
  PrivateKey = <CLAVE_PRIVADA_CONCENTRADOR>
  SaveConfig = true

  [Peer]
  # Sucursal Norte
  PublicKey = k9m3QvL2xR7pN4wT8bY1cF6hJ0dS5zA9uE2gM4vK7xU=
  AllowedIPs = 0.0.0.0/0

  [Peer]
  # Sucursal Sur
  PublicKey = p4W8nB2mZ6rQ9vL1xT5cK7jH3fD0sY8aG2eU6iM9oP0=
  AllowedIPs = 10.40.2.0/24, 10.40.0.0/16
  ```,
)

El análisis técnico identifica cuatro desviaciones críticas frente al modelo de seguridad de `WireGuard`:
- *Prefijo universal `0.0.0.0/0` en un par de sucursal*: al asignar `0.0.0.0/0` a la Sucursal Norte en un concentrador compartido, se deshabilita efectivamente la lista de control de acceso de ingreso (_ingress ACL_); el núcleo aceptará paquetes interiores con cualquier dirección IP origen procedentes de ese par, incluyendo rangos reservados a la Sucursal Sur o a redes de gestión.
- *Solapamiento de prefijos entre pares*: la declaración de `10.40.0.0/16` en la Sucursal Sur se superpone con el direccionamiento del propio concentrador (`10.40.0.1/24`) y genera ambigüedad de encaminamiento en la tabla _Cryptokey Routing_.
- *Ausencia de `PresharedKey` individual por par*: sin clave simétrica precompartida $Q$ única por enlace, la confidencialidad de los flujos capturados queda ligada únicamente a la dificultad asimétrica de `Curve25519` frente a capacidades futuras de descifrado retrospectivo (_harvest now, decrypt later_).
- *Persistencia mutable (`SaveConfig = true`)*: sobrescribe el archivo de configuración al detener la interfaz con el estado volátil en memoria, dificultando la auditoría determinista mediante control de versiones y ocultando cambios manuales no aprobados.

=== Verificación de Invariantes

La validación defensiva de configuraciones `WireGuard` debe comprobar la integridad estructural de claves, la ausencia de claves reutilizadas, la inmutabilidad declarativa y la disjunción matemática estricta entre los prefijos `AllowedIPs` de todos los pares gestionados por un concentrador.

#code-block(
  lang: "python",
  title: "Validador de invariantes WireGuard (tests/test_wireguard_policy.py)",
  ```python
  import base64
  import ipaddress
  from pathlib import Path
  import pytest


  def parse_wg_config(raw_text: str) -> tuple[dict[str, str], list[dict[str, str]]]:
      interface: dict[str, str] = {}
      peers: list[dict[str, str]] = []
      section = None
      current_peer: dict[str, str] = {}
      for raw_line in raw_text.splitlines():
          line = raw_line.split("#", 1)[0].strip()
          if not line:
              continue
          if line == "[Interface]":
              section = "interface"
              continue
          if line == "[Peer]":
              if current_peer:
                  peers.append(current_peer)
              current_peer = {}
              section = "peer"
              continue
          if "=" in line:
              k, v = [part.strip() for part in line.split("=", 1)]
              if section == "interface":
                  interface[k] = v
              elif section == "peer":
                  current_peer[k] = v
      if current_peer:
          peers.append(current_peer)
      return interface, peers


  def is_valid_wg_key(value: str) -> bool:
      try:
          decoded = base64.b64decode(value, validate=True)
          return len(decoded) == 32
      except Exception:
          return False


  @pytest.fixture
  def wg_parsed() -> tuple[dict[str, str], list[dict[str, str]]]:
      raw = Path("/etc/wireguard/wg0.conf").read_text(encoding="utf-8")
      return parse_wg_config(raw)


  def test_interface_is_declarative(wg_parsed) -> None:
      interface, _ = wg_parsed
      assert interface.get("SaveConfig", "false").lower() == "false"
      assert int(interface.get("ListenPort", "0")) == 51820


  def test_peers_keys_and_disjoint_allowed_ips(wg_parsed) -> None:
      _, peers = wg_parsed
      assert len(peers) >= 2
      seen_pubkeys: set[str] = set()
      seen_psks: set[str] = set()
      allocated_nets: list[ipaddress._BaseNetwork] = []
      for peer in peers:
          pub = peer.get("PublicKey", "")
          psk = peer.get("PresharedKey", "")
          assert is_valid_wg_key(pub) and pub not in seen_pubkeys
          assert is_valid_wg_key(psk) and psk not in seen_psks
          seen_pubkeys.add(pub)
          seen_psks.add(psk)
          prefixes = [p.strip() for p in peer.get("AllowedIPs", "").split(",") if p.strip()]
          assert prefixes
          for prefix in prefixes:
              net = ipaddress.ip_network(prefix, strict=True)
              assert net.prefixlen > 0, f"Prefijo por defecto prohibido en concentrador: {prefix}"
              for prev in allocated_nets:
                  assert not net.overlaps(prev), f"Solapamiento detectado: {net} con {prev}"
              allocated_nets.append(net)
  ```,
)

=== Remediación

El parche correctivo deshabilita `SaveConfig`, restringe los prefijos `AllowedIPs` de cada sucursal exactamente a su enlace punto a punto `/32` más su subred interna dedicada `/24`, e incorpora claves simétricas `PresharedKey` independientes generadas mediante `wg genpsk` para cada relación de confianza.

#code-block(
  lang: "diff",
  title: "Parche defensivo de aislamiento Cryptokey Routing (/etc/wireguard/wg0.conf)",
  ```diff
  --- a/etc/wireguard/wg0.conf
  +++ b/etc/wireguard/wg0.conf
  @@ -2,13 +2,16 @@
   Address = 10.40.0.1/24
   ListenPort = 51820
   PrivateKey = <CLAVE_PRIVADA_CONCENTRADOR>
  -SaveConfig = true
  +SaveConfig = false
  +MTU = 1420
   
   [Peer]
   # Sucursal Norte
   PublicKey = k9m3QvL2xR7pN4wT8bY1cF6hJ0dS5zA9uE2gM4vK7xU=
  -AllowedIPs = 0.0.0.0/0
  +PresharedKey = q7R2tY9uI4oP1aS6dF3gH8jK5lZ0xC2vB7nM4wE1qR8=
  +AllowedIPs = 10.40.0.2/32, 10.41.10.0/24
   
   [Peer]
   # Sucursal Sur
   PublicKey = p4W8nB2mZ6rQ9vL1xT5cK7jH3fD0sY8aG2eU6iM9oP0=
  -AllowedIPs = 10.40.2.0/24, 10.40.0.0/16
  +PresharedKey = z3X6cV9bN2mQ5wE8rT1yU4iO7pA0sD3fG6hJ9kL2zX4=
  +AllowedIPs = 10.40.0.3/32, 10.42.20.0/24
  ```,
)

#callout(kind: "naranja", title: "Aislamiento de Prefijos y Gestión de Claves Efímeras")[
  En `WireGuard`, el principio de mínimo privilegio en capa 3 se materializa directamente en la granularidad de `AllowedIPs`. Mantener conjuntos estrictamente disjuntos entre pares ($A_i inter A_j = emptyset$ para todo $i != j$) convierte la tabla criptográfica del núcleo en una frontera determinista contra suplantación entre sedes, mientras que la rotación automática cada 120 segundos y las claves `PresharedKey` independientes acotan la ventana de exposición de cualquier sesión.
]

== Control de Acceso en Capa de Enlace

=== Fundamento Teórico

En redes cableadas locales, la conmutación Ethernet opera sobre dominios de difusión compartidos donde, en ausencia de controles explícitos, cualquier estación conectada a una toma física puede emitir tramas arbitrarias y observar tráfico de difusión del segmento. La primera línea de contención estructural es la segmentación lógica mediante `VLAN` bajo el estándar `IEEE 802.1Q`, que inserta una cabecera de 4 bytes en la trama Ethernet con el identificador de protocolo de etiqueta (`TPID` `0x8100`) y un identificador de VLAN (`VID`) de 12 bits capaz de separar hasta 4094 dominios de difusión independientes sobre la misma infraestructura física.

Sin embargo, la segmentación `802.1Q` solo preserva el aislamiento entre dominios si se eliminan tres debilidades clásicas de configuración en conmutadores de acceso y distribución:
- *Eliminación de la VLAN nativa compartida (`VLAN 1`)*: por compatibilidad histórica, los enlaces troncales (`trunk`) transmiten sin etiqueta las tramas pertenecientes a la denominada _VLAN nativa_, habitualmente asignada por defecto a la `VLAN 1`, que además aloja puertos sin configurar y protocolos de gestión. Cuando la VLAN nativa coincide con una VLAN de acceso productiva, se crea un puente implícito que facilita fugas de tramas sin etiquetar y violaciones de frontera por doble etiquetado. La práctica defensiva obligatoria consiste en reasignar la VLAN nativa de todos los troncales a un identificador exclusivo sin puertas de acceso ni interfaz enrutada (por ejemplo, `VLAN 999`), etiquetar explícitamente incluso la VLAN nativa (`vlan dot1q tag native`) y restringir el paso únicamente a las VLAN necesarias mediante poda explícita (`allowed vlan`).
- *Deshabilitación de negociación dinámica de troncales*: mecanismos propietarios como `DTP` (_Dynamic Trunking Protocol_) permiten que un puerto de acceso negocie dinámicamente su conversión a enlace troncal al recibir tramas de señalización. Todo puerto orientado a usuarios finales debe fijarse estáticamente en modo acceso (`switchport mode access`) con `nonegotiate` y protección de árbol de expansión (`bpduguard`).
- *Autenticación criptográfica de puerto mediante `IEEE 802.1X`*: la segmentación estática por puerto físico no verifica la identidad del dispositivo conectado. El estándar `IEEE 802.1X` introduce el control de acceso basado en puerto (_Port-Based Network Access Control_) dividiendo cada interfaz física del conmutador (el *Autenticador*) en dos puertos lógicos: un *puerto no controlado* que únicamente permite el intercambio de tramas de autenticación `EAPOL` (`EtherType` `0x888E`) con el equipo final (*Suplicante*), y un *puerto controlado* que permanece completamente cerrado para tráfico IP hasta que el servidor de autenticación (`RADIUS`, idealmente protegido en tránsito mediante `RadSec` sobre `TLS` en el puerto `2083`) emite un veredicto `Access-Accept`.

En despliegues empresariales de alta garantía, el método de autenticación recomendado dentro de `802.1X` es `EAP-TLS` (`RFC 5216`), ya que realiza autenticación mutua mediante certificados X.509 tanto del servidor `RADIUS` como de cada estación de trabajo gestionada, eliminando por completo las credenciales basadas en contraseña. Tras una autenticación exitosa, el servidor `RADIUS` instruye dinámicamente al conmutador la VLAN corporativa correspondiente al rol del dispositivo (mediante los atributos `Tunnel-Type`, `Tunnel-Medium-Type` y `Tunnel-Private-Group-ID`). Ante fallo de autenticación o ausencia de certificado válido, el conmutador debe mantener el puerto bloqueado o reubicar estrictamente la estación en una *VLAN de cuarentena automática* (sin enrutamiento hacia activos internos y con acceso limitado únicamente a servicios de remediación), complementando la capa 2 con `DHCP Snooping` y `Dynamic ARP Inspection` (`DAI`).

=== Fronteras de Confianza

En el plano de acceso cableado, la frontera de confianza se sitúa exactamente en el puerto físico del conmutador de borde: ninguna trama de datos abandona el puerto no controlado hasta completar el intercambio criptográfico `EAP-TLS` y recibir autorización firmada desde el servidor `RADIUS`.

#diagram-frame(
  caption: [Control de acceso en capa 2 mediante `IEEE 802.1X` (`EAP-TLS`), asignación dinámica de `VLAN` y aislamiento automático en cuarentena.],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#1e3a8a"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), align(center)[*Suplicante* \ Certificado X.509], fill: rgb("#f3f6fb"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), align(center)[*Autenticador L2* \ Puerto `802.1X`], fill: rgb("#f2f8fa"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), align(center)[*Servidor `RADIUS`* \ `EAP-TLS` + `PKI`], fill: rgb("#fcf6f3"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), align(center)[*`VLAN` Corporativa* \ Acceso Autorizado], fill: rgb("#f3f9f5"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), align(center)[*`VLAN 900`* \ Cuarentena Aislada], fill: rgb("#fbf4f6"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "<->", label: text(size: 7.8pt)[`EAPOL`\ (`0x888E`)], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", label: text(size: 7.8pt)[`RadSec 2083`], label-side: top, label-sep: 4pt),
    edge((1, 0), (1, 1), "->", label: text(size: 7.8pt)[`Access-Accept`], label-side: left, label-sep: 4pt),
    edge((1, 0), (2, 1), "->", label: text(size: 7.8pt)[`Auth-Fail`], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

La siguiente plantilla de conmutador de acceso (`switch-access.cfg`) representa una configuración heredada vulnerable donde coexisten negociación dinámica de troncales, uso de la `VLAN 1` por defecto y ausencia de autenticación de puerto.

#code-block(
  lang: "conf",
  title: "Configuración insegura de conmutador de acceso (configs/switch-access.cfg)",
  ```conf
  dot1x system-auth-control
  !
  interface GigabitEthernet1/0/12
   description Toma_Sala_Reuniones
   switchport mode dynamic auto
   switchport access vlan 1
   authentication open
   authentication event fail action authorize vlan 10
  !
  interface GigabitEthernet1/0/48
   description Uplink_Distribucion
   switchport trunk encapsulation dot1q
   switchport mode trunk
   switchport trunk native vlan 1
  ```,
)

El diagnóstico de causa raíz evidencia cuatro fallos severos en la frontera de capa 2:
- *Modo de enlace negociable (`switchport mode dynamic auto`)*: permite la negociación dinámica de enlace troncal desde una toma de usuario final en una sala pública, exponiendo múltiples VLANs si el extremo conectado solicita modo troncal.
- *Uso de `VLAN 1` en acceso y en troncal nativo*: mantiene la VLAN predeterminada activa simultáneamente en puertos de usuario y como VLAN nativa del enlace ascendente, eliminando la separación de dominios y dejando sin podar el listado de VLANs permitidas en el troncal.
- *Autenticación abierta (`authentication open`)*: autoriza el paso de tráfico antes de concluir el intercambio `802.1X`, anulando el bloqueo preventivo del puerto controlado.
- *Fallo abierto hacia VLAN productiva (`authorize vlan 10`)*: ante un error de autenticación, en lugar de aislar el dispositivo en una VLAN de cuarentena, lo deposita directamente en la `VLAN 10` de producción, además de carecer de `dot1x pae authenticator`, `authentication port-control auto` y `spanning-tree bpduguard enable`.

=== Verificación de Invariantes

La auditoría continua de configuraciones de conmutadores de acceso valida que ningún puerto de borde permanezca en modo dinámico, que la `VLAN 1` quede erradicada de puertos activos y troncales nativos, y que `IEEE 802.1X` opere en modo cerrado con cuarentena estricta.

#code-block(
  lang: "python",
  title: "Validador defensivo de conmutadores L2 (tests/test_layer2_dot1x.py)",
  ```python
  from pathlib import Path
  import pytest


  def parse_switch_blocks(raw_text: str) -> tuple[list[str], dict[str, list[str]]]:
      global_cmds: list[str] = []
      interfaces: dict[str, list[str]] = {}
      current_iface = None
      for raw_line in raw_text.splitlines():
          line = raw_line.strip()
          if not line or line == "!":
              current_iface = None
              continue
          if line.startswith("interface "):
              current_iface = line.split(" ", 1)[1].strip()
              interfaces[current_iface] = []
          elif current_iface is not None:
              interfaces[current_iface].append(line)
          else:
              global_cmds.append(line)
      return global_cmds, interfaces


  @pytest.fixture
  def switch_cfg() -> tuple[list[str], dict[str, list[str]]]:
      raw = Path("configs/switch-access.cfg").read_text(encoding="utf-8")
      return parse_switch_blocks(raw)


  def test_global_dot1x_and_native_tagging(switch_cfg) -> None:
      global_cmds, _ = switch_cfg
      assert "dot1x system-auth-control" in global_cmds
      assert "vlan dot1q tag native" in global_cmds


  def test_access_and_trunk_invariants(switch_cfg) -> None:
      _, interfaces = switch_cfg
      access_cmds = interfaces["GigabitEthernet1/0/12"]
      assert "switchport mode access" in access_cmds
      assert "switchport nonegotiate" in access_cmds
      assert "switchport access vlan 1" not in access_cmds
      assert "authentication open" not in access_cmds
      assert "dot1x pae authenticator" in access_cmds
      assert "authentication port-control auto" in access_cmds
      assert "authentication event fail action authorize vlan 900" in access_cmds
      assert "spanning-tree bpduguard enable" in access_cmds

      trunk_cmds = interfaces["GigabitEthernet1/0/48"]
      assert "switchport mode trunk" in trunk_cmds
      assert "switchport trunk native vlan 1" not in trunk_cmds
      assert "switchport trunk native vlan 999" in trunk_cmds
      allowed = [c for c in trunk_cmds if c.startswith("switchport trunk allowed vlan ")]
      assert len(allowed) == 1 and "1," not in allowed[0] and not allowed[0].endswith(" 1")
  ```,
)

=== Remediación

El parche endurece el conmutador habilitando el etiquetado obligatorio de la VLAN nativa (`vlan dot1q tag native`), fijando el puerto de usuario en modo acceso con `nonegotiate`, exigiendo autenticación cerrada `802.1X` con modo `multi-auth` y redirigiendo cualquier fallo de verificación exclusivamente a la `VLAN 900` de cuarentena. En el enlace troncal ascendente, la VLAN nativa se traslada a la `VLAN 999` sin uso y se podan explícitamente las VLAN permitidas.

#code-block(
  lang: "diff",
  title: "Parche defensivo de capa de enlace (configs/switch-access.cfg)",
  ```diff
  --- a/configs/switch-access.cfg
  +++ b/configs/switch-access.cfg
  @@ -1,15 +1,22 @@
   dot1x system-auth-control
  +vlan dot1q tag native
   !
   interface GigabitEthernet1/0/12
    description Toma_Sala_Reuniones
  - switchport mode dynamic auto
  - switchport access vlan 1
  - authentication open
  - authentication event fail action authorize vlan 10
  + switchport mode access
  + switchport access vlan 900
  + switchport nonegotiate
  + dot1x pae authenticator
  + authentication host-mode multi-auth
  + authentication port-control auto
  + authentication event fail action authorize vlan 900
  + authentication order dot1x
  + spanning-tree portfast
  + spanning-tree bpduguard enable
   !
   interface GigabitEthernet1/0/48
    description Uplink_Distribucion
    switchport trunk encapsulation dot1q
    switchport mode trunk
  - switchport trunk native vlan 1
  + switchport nonegotiate
  + switchport trunk native vlan 999
  + switchport trunk allowed vlan 10,20,900
  ```,
)

#callout(kind: "rojo", title: "Eliminación de VLAN 1 y Modo Cerrado en IEEE 802.1X")[
  Mantener `authentication open` o una `VLAN 1` compartida entre puertos de acceso y troncales convierte la segmentación `802.1Q` en una separación meramente nominal. La transición a modo cerrado (`authentication port-control auto` sin `open`) debe ir acompañada de inventariado previo de dispositivos legítimos y despliegue de certificados de equipo gestionados por la `PKI` corporativa para soportar `EAP-TLS` sin interrumpir la operación.
]

== Seguridad Inalámbrica Empresarial

=== Fundamento Teórico

El medio radioeléctrico `IEEE 802.11` carece por naturaleza de fronteras físicas estrictas: cualquier receptor dentro del área de cobertura puede observar tramas emitidas sobre el canal y emitir tramas de gestión o asociación hacia los puntos de acceso (`AP`). Durante más de una década, `WPA2-PSK` presentó dos limitaciones arquitectónicas críticas. En primer lugar, su protocolo de negociación de cuatro vías (_4-Way Handshake_) derivaba las claves temporales de sesión (`PTK`) de manera determinista a partir de una clave maestra precompartida estática (`PMK`), de modo que la captura pasiva del intercambio inicial permitía verificar millones de frases de paso candidatas fuera de línea sin volver a interactuar con el punto de acceso. En segundo lugar, las tramas de gestión (como desautenticación y desasociación) circulaban sin integridad criptográfica, facilitando la interrupción deliberada de sesiones inalámbricas legítimas.

El estándar `WPA3` corrige ambas deficiencias estructurales mediante tres mecanismos complementarios:
- *Intercambio `WPA3-SAE` (`Dragonfly`, `RFC 7664`)*: sustituye la derivación estática de `WPA2-PSK` por un intercambio autenticado por contraseña de conocimiento cero (_PAKE_) sobre grupos de curvas elípticas (como `NIST P-256`, grupo `19`, o `P-384`, grupo `20`). En dos fases simétricas (`Commit` y `Confirm`), la estación (`STA`) y el `AP` proyectan la credencial en un elemento de curva (`PWE`) y combinan escalares efímeros frescos para derivar la `PMK` de sesión. Dado que cada intento de adivinación requiere completar una transacción interactiva contra el `AP`, desaparece la posibilidad de verificación de diccionario sin conexión y se obtiene secreto perfecto hacia adelante sobre las sesiones capturadas. Para eliminar filtraciones por canal lateral de tiempo presentes en el método heredado de búsqueda iterativa (_hunting-and-pecking_), las implementaciones modernas exigen derivación directa _Hash-to-Element_ (`H2E`, configurada mediante `sae_pwe=2`). En redes corporativas con infraestructura `PKI`, `WPA3-Enterprise` combina `IEEE 802.1X` (`EAP-TLS`) con suites criptográficas de 192 bits (`GCMP-256` y `HMAC-SHA-384`).
- *Protección obligatoria de tramas de gestión (`IEEE 802.11w` / `PMF`)*: exige autenticación criptográfica de las tramas de gestión unidifusión mediante `CCMP` o `GCMP` una vez establecida la `PTK`, y protege las tramas de gestión de difusión y multidifusión mediante una clave temporal de integridad de grupo (`IGTK`) bajo `BIP-CMAC-128` o `BIP-GMAC-256`. Cuando `PMF` es obligatorio (`ieee80211w=2`), la estación y el `AP` descartan automáticamente cualquier trama de desautenticación o desasociación no autenticada.
- *Aislamiento de clientes inalámbricos (`ap_isolate`)*: en segmentos de acceso de usuarios o invitados, deshabilitar la conmutación directa entre estaciones asociadas al mismo conjunto de servicios básicos (`BSS`) impide el tráfico lateral en capa 2 dentro de la celda inalámbrica, obligando a que toda comunicación entre equipos atraviese políticas de filtrado en el cortafuegos perimetral o quede completamente bloqueada.

=== Fronteras de Confianza

En el acceso inalámbrico empresarial, el punto de acceso actúa como guardián criptográfico sobre un medio compartido hostil: ninguna trama de datos o gestión se acepta sin completar `Dragonfly` con `H2E` (o `EAP-TLS`), validar `PMF` y aplicar aislamiento estricto entre estaciones antes de conmutar tráfico hacia la `VLAN` ascendente.

#diagram-frame(
  caption: [Frontera inalámbrica endurecida: intercambio `WPA3-SAE` (`H2E`), protección obligatoria `802.11w` (`PMF`) y aislamiento de estaciones (`ap_isolate`).],
)[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#1e3a8a"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), align(center)[*Estación A* \ `STA` (`H2E`)], fill: rgb("#f3f6fb"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), align(center)[*Punto de Acceso* \ `WPA3` + `PMF`], fill: rgb("#f2f8fa"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), align(center)[*Red Interna* \ `VLAN` Filtrada], fill: rgb("#f3f9f5"), corner-radius: 3pt, inset: 7pt),
    node((0, 1), align(center)[*Estación B* \ `STA` Aislada], fill: rgb("#fbf4f6"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "<->", label: text(size: 7.8pt)[`SAE` +\ `802.11w`], label-side: top, label-sep: 4pt),
    edge((1, 0), (2, 0), "<->", label: text(size: 7.8pt)[Tráfico\ Autorizado], label-side: top, label-sep: 4pt),
    edge((0, 1), (1, 0), "--", label: text(size: 7.8pt)[`ap_isolate=1`], label-side: left, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El archivo `/etc/hostapd/hostapd.conf` siguiente refleja una configuración inalámbrica obsoleta que mantiene compatibilidad heredada a costa de anular las protecciones modernas de confidencialidad, integridad de gestión y segmentación entre clientes.

#code-block(
  lang: "ini",
  title: "Configuración inalámbrica insegura (/etc/hostapd/hostapd.conf)",
  ```ini
  interface=wlan0
  ssid=Pukara-Corp
  hw_mode=a
  channel=36
  wpa=2
  wpa_key_mgmt=WPA-PSK
  wpa_pairwise=TKIP CCMP
  rsn_pairwise=CCMP
  ieee80211w=0
  ap_isolate=0
  wpa_passphrase=<FRASE_DE_PASO_TEMPORAL>
  ```,
)

El análisis de causa raíz destaca cinco defectos críticos:
- *Gestión de claves heredada (`wpa_key_mgmt=WPA-PSK`)*: prescinde de `SAE`, exponiendo las capturas de negociación a verificación de diccionario fuera de línea y careciendo de secreto hacia adelante.
- *Inclusión de cifrado `TKIP` en `wpa_pairwise`*: conserva primitivas obsoletas basadas en `RC4`, innecesarias en hardware moderno y prohibidas por el estándar `802.11n` / `ac` / `ax` en configuraciones seguras.
- *Tramas de gestión desprotegidas (`ieee80211w=0`)*: desactiva completamente `PMF`, dejando a las estaciones expuestas a desconexiones forjadas en capa 2.
- *Ausencia de `H2E` (`sae_pwe=2`)*: incluso si se activara `SAE` sin fijar `sae_pwe=2`, el punto de acceso permitiría el método heredado sensible a temporización.
- *Conmutación lateral abierta (`ap_isolate=0`)*: permite comunicación directa de capa 2 entre todas las estaciones conectadas al mismo `AP`, eludiendo controles de cortafuegos perimetrales.

=== Verificación de Invariantes

La siguiente suite defensiva en `pytest` audita `/etc/hostapd/hostapd.conf` asegurando cumplimiento estricto de `WPA3-SAE` con `H2E`, cifras autenticadas exclusivamente modernas, `PMF` obligatorio y aislamiento activo entre estaciones.

#code-block(
  lang: "python",
  title: "Suite de verificación inalámbrica WPA3 (tests/test_wpa3_policy.py)",
  ```python
  from pathlib import Path
  import pytest


  def parse_hostapd(raw_text: str) -> dict[str, str]:
      cfg: dict[str, str] = {}
      for raw_line in raw_text.splitlines():
          line = raw_line.split("#", 1)[0].strip()
          if not line or "=" not in line:
              continue
          key, value = line.split("=", 1)
          cfg[key.strip()] = value.strip()
      return cfg


  @pytest.fixture
  def hostapd_cfg() -> dict[str, str]:
      raw = Path("/etc/hostapd/hostapd.conf").read_text(encoding="utf-8")
      return parse_hostapd(raw)


  def test_wpa3_sae_and_modern_ciphers(hostapd_cfg: dict[str, str]) -> None:
      assert hostapd_cfg.get("wpa") == "2"
      key_mgmt = set(hostapd_cfg.get("wpa_key_mgmt", "").split())
      assert "SAE" in key_mgmt
      assert "WPA-PSK" not in key_mgmt
      assert "TKIP" not in hostapd_cfg.get("wpa_pairwise", "")
      assert "TKIP" not in hostapd_cfg.get("rsn_pairwise", "")
      rsn = set(hostapd_cfg.get("rsn_pairwise", "").split())
      assert rsn.issubset({"CCMP", "GCMP-256"}) and len(rsn) >= 1


  def test_pmf_h2e_and_client_isolation(hostapd_cfg: dict[str, str]) -> None:
      assert hostapd_cfg.get("ieee80211w") == "2"
      assert hostapd_cfg.get("sae_require_mfp") == "1"
      assert hostapd_cfg.get("sae_pwe") == "2"
      assert hostapd_cfg.get("ap_isolate") == "1"
      groups = set(hostapd_cfg.get("sae_groups", "").split())
      assert groups.issubset({"19", "20", "21"}) and "19" in groups
  ```,
)

=== Remediación

El parche correctivo migra la red a `WPA3-SAE` exclusivo con derivación `H2E`, restringe los grupos criptográficos a curvas elípticas fuertes (`19` y `20`), elimina `TKIP`, fuerza `ieee80211w=2` con `BIP-CMAC-128` y activa `ap_isolate=1` para suprimir el tránsito directo entre clientes del mismo punto de acceso.

#code-block(
  lang: "diff",
  title: "Parche defensivo para WPA3-SAE y PMF obligatorio (/etc/hostapd/hostapd.conf)",
  ```diff
  --- a/etc/hostapd/hostapd.conf
  +++ b/etc/hostapd/hostapd.conf
  @@ -3,9 +3,13 @@
   hw_mode=a
   channel=36
   wpa=2
  -wpa_key_mgmt=WPA-PSK
  -wpa_pairwise=TKIP CCMP
  +wpa_key_mgmt=SAE
  +wpa_pairwise=CCMP
   rsn_pairwise=CCMP
  -ieee80211w=0
  -ap_isolate=0
  -wpa_passphrase=<FRASE_DE_PASO_TEMPORAL>
  +ieee80211w=2
  +group_mgmt_cipher=AES-128-CMAC
  +sae_require_mfp=1
  +sae_pwe=2
  +sae_groups=19 20
  +ap_isolate=1
  +sae_password=<FRASE_DE_PASO_ALTA_ENTROPIA>
  ```,
)

#callout(kind: "verde", title: "Gobernanza de Transición en Redes Inalámbricas")[
  Evite operar redes críticas en modo de transición mixto `WPA2` / `WPA3` de manera indefinida: cuando conviven ambos modos en el mismo `SSID`, las estaciones compatibles pueden quedar expuestas a degradación hacia `WPA2` si no se aplica verificación estricta de `PMF`. La estrategia recomendada consiste en segregar dispositivos heredados sin soporte `WPA3` en un `SSID` y una `VLAN` restringidos, manteniendo el `SSID` corporativo en modo puro `WPA3-SAE` o `WPA3-Enterprise` con `ieee80211w=2`.
]

En conjunto, la integración de validación `DNSSEC` sobre transporte cifrado `DoT` / `DoH`, túneles de capa 3 gobernados por _Cryptokey Routing_ en `WireGuard`, control de admisión de puertos cableados bajo `IEEE 802.1X` con `EAP-TLS` y acceso inalámbrico protegido mediante `WPA3-SAE` con `PMF` obligatorio cierra las brechas estructurales de las capas inferiores. Bajo el principio de _T'inkiy_, cada enlace perimetral e interno deja de ser un canal de confianza implícita para convertirse en una frontera criptográficamente verificable, auditable mediante pruebas automatizadas y resiliente ante cambios operativos.
