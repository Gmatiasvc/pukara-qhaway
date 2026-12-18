#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "IV",
  quechua: "Chimpuy",
  quechua-meaning: "Señalización, sello y certificación de confianza",
  title: "Infraestructura de Clave Pública",
  summary: "Verificación rigurosa de cadenas de certificados X.509, mecanismos de revocación en línea mediante OCSP Stapling, negociación criptográfica moderna en TLS 1.3 con confidencialidad directa efímera y diseño de autoridades certificadoras internas para autenticación mutua.",
  accent: rgb("#155e75"),
)

== Arquitectura de Confianza en Transporte

En la tradición andina, _chimpuy_ designa el acto de señalar, sellar y certificar un bien o un límite para que cualquier observador pueda reconocer su procedencia sin ambigüedad. En los sistemas distribuidos contemporáneos, la *Infraestructura de Clave Pública* (`PKI`, por sus siglas en inglés) y el protocolo *Transport Layer Security* (`TLS 1.3`, RFC 8446) cumplen exactamente esa función: vincular una clave criptográfica pública con una identidad verificable y establecer sobre redes no confiables un canal que garantice autenticidad, integridad y confidencialidad. Sin una validación estricta del sello criptográfico que respalda cada extremo, el cifrado de transporte se degrada en una ilusión de seguridad, pues un intermediario de red podría negociar sesiones cifradas independientes hacia ambos extremos sin ser detectado.

El modelo clásico de confianza en la web y en arquitecturas empresariales se apoya en certificados digitales en formato `X.509v3` (RFC 5280), codificados en `ASN.1` mediante reglas `DER`. Cada certificado actúa como una aserción firmada por una *Autoridad Certificadora* (`CA`): vincula un nombre de dominio, dirección IP o identificador de carga de trabajo con una clave pública durante un intervalo temporal acotado. No obstante, la validez de esa aserción depende de cuatro pilares inseparables: la comprobación integral de la cadena de firmas hasta un ancla de confianza, la verificación oportuna del estado de revocación, la negociación de primitivas criptográficas modernas con confidencialidad directa efímera y la gobernanza disciplinada de las autoridades emisoras internas.

#callout(kind: "cian", title: "Principio de separación entre canal e identidad")[
  El cifrado simétrico de un túnel TLS protege los datos en tránsito frente a observadores pasivos, pero solo la validación completa del certificado X.509 demuestra con quién se ha establecido dicho túnel. Desactivar la comprobación de nombre de host, omitir restricciones de autoridad emisora o aceptar protocolos heredados invalida la garantía criptográfica de extremo a extremo.
]

La transición desde despliegues heredados hacia una arquitectura moderna de transporte seguro exige sustituir decisiones tolerantes a fallos silenciosos por invariantes verificables en tiempo de compilación, configuración y ejecución. La tabla siguiente sintetiza las diferencias estructurales entre prácticas obsoletas que todavía persisten en producción y el perfil defensivo exigido en sistemas críticos.

#table(
  columns: (1.2fr, 1.5fr, 1.6fr),
  inset: 7pt,
  stroke: 0.6pt + rgb("#cbd5e1"),
  fill: (col, row) => if row == 0 { rgb("#f2f8fa") } else if calc.odd(row) { white } else { rgb("#f8fafc") },
  [*Dimensión*], [*Perfil Heredado*], [*Perfil Defensivo Moderno*],
  [Validación X.509],
  [Coincidencia por `CN`, omisión de `BasicConstraints` y validación parcial de cadenas.],
  [Verificación RFC 5280 completa: `SAN` estricto, `CA:TRUE`, `pathlen` y `EKU` acordes al rol.],
  [Revocación],
  [Listas `CRL` monolíticas o consultas `OCSP` en vivo con política _fail-open_.],
  [`OCSP Stapling` verificado en servidor, política _fail-closed_ y certificados de vida corta.],
  [Negociación TLS],
  [Soporte para `TLS 1.0` / `TLS 1.1`, intercambio `RSA` estático y cifradores `CBC`.],
  [`TLS 1.3` exclusivo con `ECDHE` efímero, cifrado autenticado `AEAD` y cabecera `HSTS`.],
  [Confianza interna],
  [CA raíz en línea firmando nodos directamente con vigencias multianuales.],
  [CA raíz desconectada, CA intermedia automatizada con `ACME` y `mTLS` rotado continuamente.],
)

== Validación de Cadenas X.509

=== Fundamento Teórico

Un certificado `X.509v3` no se valida de forma aislada, sino como el eslabón terminal de un grafo dirigido acíclico que culmina en un ancla de confianza preinstalada (*Trust Anchor*). El algoritmo normativo de validación de rutas definido en la sección 6.1 de RFC 5280 establece que todo cliente verificador debe construir una secuencia ordenada de certificados desde la entidad final (_leaf certificate_) hasta una CA raíz confiable, comprobando simultáneamente la integridad de cada firma digital, la vigencia temporal (`notBefore` y `notAfter`), la coherencia de los nombres distinguibles (`Issuer` / `Subject`) y el cumplimiento estricto de las extensiones críticas marcadas en `ASN.1`.

Cuatro extensiones concentran la mayor densidad de defectos en implementaciones defectuosas:
- *Restricciones básicas* (`BasicConstraints`, OID `2.5.29.19`): determina mediante el campo booleano `cA` si el titular está autorizado a firmar otros certificados. Todo certificado intermedio debe declarar `CA:TRUE` y esta extensión debe marcarse como crítica; en un certificado de entidad final debe ser `CA:FALSE` o estar ausente. Adicionalmente, `pathLenConstraint` (`pathlen`) acota el número máximo de certificados de CA no autoemitidos que pueden seguir en la ruta.
- *Uso de clave* (`KeyUsage`, OID `2.5.29.15`): restringe el propósito criptográfico a nivel de primitiva. Las autoridades emisoras requieren el bit `keyCertSign`, mientras que los certificados de servidor TLS emplean `digitalSignature` (y en curvas tradicionales, `keyAgreement` si corresponde).
- *Uso extendido de clave* (`ExtendedKeyUsage`, OID `2.5.29.37`): especifica el contexto de protocolo autorizado, como `id-kp-serverAuth` (`1.3.6.1.5.5.7.3.1`) para servidores TLS o `id-kp-clientAuth` (`1.3.6.1.5.5.7.3.2`) para clientes en autenticación mutua.
- *Nombre alternativo del sujeto* (`SubjectAlternativeName` o `SAN`, OID `2.5.29.17`): constituye la única fuente autoritativa de identidades `DNSName` o `IPAddress` conforme a RFC 6125 y RFC 9525. El campo histórico `CommonName` (`CN`) quedó formalmente deprecado por ambigüedad sintáctica y ausencia de tipado entre dominios, direcciones IP y etiquetas textuales.

=== Fronteras de Confianza

En la validación de cadenas existen tres fronteras bien delimitadas: el almacén local de anclas de confianza controlado por el operador del cliente, las autoridades intermedias que operan bajo delegación restringida y el certificado hoja presentado por el servidor remoto a través de una red hostil. La confianza no es transitiva sin restricciones: el hecho de que una CA raíz confíe en una CA intermedia no autoriza a un certificado hoja firmado por dicha intermedia a emitir subcertificados para terceros dominios. Si el verificador omite comprobar `BasicConstraints` o `pathlen`, cualquier propietario de un certificado de servidor válido podría firmar certificados arbitrarios y quebrar la frontera de autoridad.

#diagram-frame(caption: "Validación jerárquica de cadena X.509v3 desde el certificado hoja hasta el ancla de confianza.")[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#155e75"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), [*CA Raíz* \ `Ancla local` \ `CA:TRUE`], name: <root>, fill: rgb("#f3f6fb"), stroke: 0.9pt + rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), [*CA Intermedia* \ `CA:TRUE, pathlen:0` \ `keyCertSign`], name: <inter>, fill: rgb("#f2f8fa"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), [*Certificado Hoja* \ `CA:FALSE` \ `SAN + serverAuth`], name: <leaf>, fill: rgb("#f2f8fa"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), [*Motor Verificador RFC 5280* \ Firma, vigencia, `BasicConstraints`, `EKU` y `SAN`], name: <ver>, fill: rgb("#f3f9f5"), stroke: 0.9pt + rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    edge(<root>, <inter>, "->", label: text(size: 7pt)[firma], label-side: top, label-sep: 4pt),
    edge(<inter>, <leaf>, "->", label: text(size: 7pt)[emite], label-side: top, label-sep: 4pt),
    edge(<root>, <ver>, "--"),
    edge(<inter>, <ver>, "->"),
    edge(<leaf>, <ver>, "->"),
  )
]

=== Diagnóstico del Defecto

Una clase frecuente de vulnerabilidad en servicios escritos en Python aparece cuando se combinan contextos `ssl` permisivos con verificadores personalizados sobre `cryptography.x509` que solo comprueban la firma criptográfica del emisor y el atributo `CommonName`. El siguiente módulo reproduce un defecto real de diseño en clientes de integración entre servicios: desactiva `check_hostname`, omite la validación de `BasicConstraints` y `pathlen` en los certificados intermedios, ignora `ExtendedKeyUsage` y recurre al `CN` para autorizar el destino.

#code-block(lang: "python", title: "x509_validator.py — Validación incompleta de cadena X.509", ```python
import ssl
from cryptography import x509
from cryptography.x509.oid import NameOID


def build_insecure_tls_context(ca_bundle_path: str) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca_bundle_path)
    # Defecto 1: desactiva la verificación de identidad del host
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def validate_chain_flawed(
    chain: list[x509.Certificate], expected_host: str
) -> bool:
    if len(chain) < 2:
        return False
    leaf = chain[0]
    # Defecto 2: omite comprobar BasicConstraints (CA:TRUE y pathlen)
    # y KeyUsage (keyCertSign) en cada certificado emisor
    for idx in range(len(chain) - 1):
        child, issuer = chain[idx], chain[idx + 1]
        if child.issuer != issuer.subject:
            return False
    # Defecto 3: acepta coincidencia por CommonName sin validar SAN ni EKU
    cn_attrs = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not cn_attrs:
        return False
    return cn_attrs[0].value == expected_host
```)

El análisis de causa raíz revela cuatro fallos acumulativos. Primero, desactivar `ctx.check_hostname` en `ssl.SSLContext` provoca que cualquier certificado emitido por una CA confiable sea aceptado aunque pertenezca a un dominio completamente distinto. Segundo, verificar únicamente la igualdad de campos `Issuer` y `Subject` sin verificar firmas criptográficas ni `BasicConstraints(ca=True)` permite que un certificado hoja (`CA:FALSE`) actúe como emisor de eslabones descendientes. Tercero, omitir `path_length` viola los límites de delegación impuestos por la CA raíz. Cuarto, validar el `CN` e ignorar `ExtendedKeyUsage` habilita el uso indebido de certificados emitidos para correo electrónico o autenticación de cliente como identidades de servidor TLS.

#callout(kind: "rojo", title: "Riesgo de certificados hoja usados como emisores")[
  Históricamente, varias implementaciones de bibliotecas TLS omitieron evaluar la extensión `BasicConstraints` en eslabones intermedios de la cadena. Ese defecto permitió que un certificado hoja válido para un dominio ordinario firmara certificados para cualquier otro dominio de Internet, logrando suplantar servicios bancarios o de infraestructura sin comprometer ninguna CA raíz.
]

=== Verificación de Invariantes

Para prevenir regresiones en la validación de certificados, las pruebas unitarias defensivas deben construir cadenas `X.509v3` sintéticas en memoria mediante `cryptography` y verificar explícitamente cada condición de rechazo definida por RFC 5280. De este modo, el conjunto de pruebas valida tanto el camino feliz como la negativa estricta ante extensiones malformadas, violaciones de `pathlen`, ausencia de `SAN` o propósitos incompatibles en `ExtendedKeyUsage`.

#code-block(lang: "python", title: "test_x509_chain_validation.py — Pruebas defensivas de cadena X.509", ```python
import datetime as dt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from x509_validator import validate_chain_strict


def _issue_cert(
    subject_cn: str, issuer_cert: x509.Certificate | None,
    issuer_key: ec.EllipticCurvePrivateKey, *, is_ca: bool = False,
    path_length: int | None = None, san_dns: list[str] | None = None,
    eku_oids: list[x509.ObjectIdentifier] | None = None, key_cert_sign: bool = False,
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    priv = ec.generate_private_key(ec.SECP256R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    iss = issuer_cert.subject if issuer_cert else subj
    now = dt.datetime.now(dt.timezone.utc)
    ku = x509.KeyUsage(
        digital_signature=True, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=key_cert_sign,
        crl_sign=is_ca, encipher_only=False, decipher_only=False,
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subj).issuer_name(iss).public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=path_length), critical=True)
        .add_extension(ku, critical=True)
    )
    if san_dns:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(h) for h in san_dns]), critical=False
        )
    if eku_oids:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku_oids), critical=False)
    return builder.sign(private_key=issuer_key, algorithm=hashes.SHA256()), priv


def test_rejects_intermediate_without_ca_flag():
    root_key = ec.generate_private_key(ec.SECP256R1())
    root, _ = _issue_cert("Root-CA", None, root_key, is_ca=True, key_cert_sign=True)
    fake_ca, fake_key = _issue_cert(
        "Leaf-As-CA", root, root_key, is_ca=False, key_cert_sign=False
    )
    leaf, _ = _issue_cert(
        "api.ejemplo.org",
        fake_ca,
        fake_key,
        san_dns=["api.ejemplo.org"],
        eku_oids=[ExtendedKeyUsageOID.SERVER_AUTH],
    )
    assert validate_chain_strict([leaf, fake_ca, root], "api.ejemplo.org") is False


def test_rejects_cn_only_without_san_or_server_auth():
    root_key = ec.generate_private_key(ec.SECP256R1())
    root, _ = _issue_cert("Root-CA", None, root_key, is_ca=True, key_cert_sign=True)
    inter, inter_key = _issue_cert(
        "Inter-CA", root, root_key, is_ca=True, path_length=0, key_cert_sign=True
    )
    leaf_no_san, _ = _issue_cert(
        "api.ejemplo.org",
        inter,
        inter_key,
        san_dns=None,
        eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH],
    )
    assert validate_chain_strict([leaf_no_san, inter, root], "api.ejemplo.org") is False
```)

=== Remediación

La corrección arquitectónica restablece la verificación estricta de nombres en `ssl.SSLContext` mediante `check_hostname = True`, fija `TLSVersion.TLSv1_3` como versión mínima cuando la interoperabilidad lo permite y exige comprobación criptográfica de firmas, `BasicConstraints`, `pathLenConstraint`, `KeyUsage`, `ExtendedKeyUsage` y coincidencia exclusiva sobre entradas `DNSName` del `SAN`.

#code-block(lang: "diff", title: "x509_validator.py — Parche defensivo conforme a RFC 5280", ```diff
--- a/x509_validator.py
+++ b/x509_validator.py
@@ -1,29 +1,66 @@
+import datetime as dt
 import ssl
 from cryptography import x509
-from cryptography.x509.oid import NameOID
+from cryptography.exceptions import InvalidSignature
+from cryptography.x509.oid import ExtendedKeyUsageOID
 
 
-def build_insecure_tls_context(ca_bundle_path: str) -> ssl.SSLContext:
+def build_secure_tls_context(ca_bundle_path: str) -> ssl.SSLContext:
     ctx = ssl.create_default_context(cafile=ca_bundle_path)
-    # Defecto 1: desactiva la verificación de identidad del host
-    ctx.check_hostname = False
+    ctx.check_hostname = True
     ctx.verify_mode = ssl.CERT_REQUIRED
+    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
+    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
     return ctx
 
 
-def validate_chain_flawed(
+def validate_chain_strict(
     chain: list[x509.Certificate], expected_host: str
 ) -> bool:
     if len(chain) < 2:
         return False
+    now = dt.datetime.now(dt.timezone.utc)
     leaf = chain[0]
-    # Defecto 2: omite comprobar BasicConstraints (CA:TRUE y pathlen)
-    # y KeyUsage (keyCertSign) en cada certificado emisor
+    try:
+        leaf_bc = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
+        if leaf_bc.ca:
+            return False
+    except x509.ExtensionNotFound:
+        pass
     for idx in range(len(chain) - 1):
         child, issuer = chain[idx], chain[idx + 1]
-        if child.issuer != issuer.subject:
+        if not (child.not_valid_before_utc <= now <= child.not_valid_after_utc):
+            return False
+        if child.issuer != issuer.subject:
+            return False
+        try:
+            bc = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
+            ku = issuer.extensions.get_extension_for_class(x509.KeyUsage).value
+            if not bc.ca or not ku.key_cert_sign:
+                return False
+            if bc.path_length is not None and idx > bc.path_length:
+                return False
+            child.verify_directly_issued_by(issuer)
+        except (x509.ExtensionNotFound, InvalidSignature, ValueError):
             return False
-    # Defecto 3: acepta coincidencia por CommonName sin validar SAN ni EKU
-    cn_attrs = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
-    if not cn_attrs:
+    try:
+        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
+        if ExtendedKeyUsageOID.SERVER_AUTH not in eku:
+            return False
+        san = leaf.extensions.get_extension_for_class(
+            x509.SubjectAlternativeName
+        ).value
+        dns_names = san.get_values_for_type(x509.DNSName)
+    except x509.ExtensionNotFound:
         return False
-    return cn_attrs[0].value == expected_host
+    return expected_host.lower() in {name.lower() for name in dns_names}
```)

== Revocación de Certificados en Línea

=== Fundamento Teórico

La validez de una firma X.509 garantiza únicamente que la CA emitió el certificado en el pasado y que su fecha de expiración aún no ha vencido. Cuando la clave privada de un servidor resulta expuesta por un error operativo, una fuga de memoria o el compromiso de un contenedor, la autoridad emisora necesita invalidar el certificado antes de su fecha `notAfter`. Sin un mecanismo efectivo de revocación, la ventana de exposición persiste durante todo el periodo de validez restante del certificado comprometido.

El primer mecanismo estandarizado fue la *Lista de Revocación de Certificados* (`CRL`, RFC 5280): un archivo firmado periódicamente por la CA que enumera los números de serie revocados. Sin embargo, las `CRL` escalan deficientemente en infraestructuras modernas. Cuando ocurren incidentes masivos de rotación, una sola `CRL` alcanza varios megabytes, penaliza la latencia del primer establecimiento de sesión y exhibe retrasos de propagación entre la revocación efectiva y la publicación del siguiente corte.

Para mitigar el volumen de transferencia se introdujo el *Protocolo de Estado de Certificados en Línea* (`OCSP`, RFC 6960), que permite consultar el estado puntual de un número de serie (`good`, `revoked` o `unknown`). No obstante, las consultas `OCSP` iniciadas directamente por el cliente introducen dos fallos estructurales: primero, revelan a un tercero (el operador del respondedor `OCSP`) el historial de navegación o conectividad de cada cliente; segundo, ante caídas de red o tiempos de espera agotados, la mayoría de clientes históricos aplican un comportamiento _fail-open_ (_soft-fail_), aceptando el certificado sin comprobar su estado y convirtiendo el mecanismo en una barrera puramente nominal.

La respuesta arquitectónica moderna combina *OCSP Stapling* (extensión `status_request` de RFC 6066, integrada de forma nativa en `TLS 1.3`) con *certificados efímeros de vida corta*. Con `OCSP Stapling`, el propio servidor TLS consulta periódicamente al respondedor `OCSP` de su CA, almacena en caché la respuesta firmada y la adjunta directamente dentro del mensaje `Certificate` durante el saludo inicial. El cliente verifica la firma criptográfica del respondedor y la frescura de las marcas temporales `thisUpdate` y `nextUpdate` sin realizar conexiones externas ni comprometer su privacidad. Cuando además el certificado incluye la extensión `OCSP Must-Staple` (`1.3.6.1.5.5.7.1.24`, RFC 7633) o se adopta una política _fail-closed_ en clientes de servicios críticos, la ausencia de una respuesta grapada vigente obliga a abortar la conexión. En paralelo, reducir la vigencia de certificados a ventanas cortas (entre 24 horas y 7 días mediante automatización) acota la ventana máxima de riesgo sin depender de disponibilidad continua de respondedores externos.

=== Fronteras de Confianza

En un esquema de `OCSP Stapling`, el servidor web actúa únicamente como transportador no confiable de una prueba criptográfica firmada por la CA o por un respondedor delegado con extensión `id-kp-OCSPSigning`. El servidor no puede falsificar el estado `good` porque carece de la clave privada del respondedor; sin embargo, sí podría intentar omitir la prueba o reenviar una respuesta expirada si el cliente no exige `nextUpdate` vigente ni aplica política _fail-closed_.

#diagram-frame(caption: "Flujo de obtención, verificación y grapado OCSP Stapling en un servidor perimetral Nginx.")[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#155e75"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), [*Cliente TLS* \ Verifica firma OCSP \ y política _fail-closed_], name: <cli>, fill: rgb("#f3f6fb"), stroke: 0.9pt + rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), [*Servidor Nginx* \ Caché local OCSP \ `ssl_stapling_verify`], name: <ngx>, fill: rgb("#f2f8fa"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), [*Respondedor OCSP* \ Firma `good` / `revoked` \ `thisUpdate`..`nextUpdate`], name: <ocsp>, fill: rgb("#fcf6f3"), stroke: 0.9pt + rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    edge(<ngx>, <ocsp>, "<->", label: text(size: 7pt)[consulta\ periódica], label-side: top, label-sep: 4pt),
    edge(<cli>, <ngx>, "<->", label: text(size: 7pt)[saludo TLS +\ prueba grapada], label-side: top, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

Un error recurrente en servidores perimetrales Nginx consiste en activar parcialmente `ssl_stapling` sin configurar `ssl_stapling_verify`, sin especificar la cadena de confianza en `ssl_trusted_certificate` y sin definir un `resolver` DNS interno confiable. Bajo esa configuración incompleta, Nginx ignora silenciosamente la imposibilidad de obtener o validar la respuesta `OCSP` y continúa sirviendo conexiones sin estado grapado, degradando el sistema a una postura _fail-open_.

#code-block(lang: "nginx", title: "nginx-tls-revocation.conf — Configuración defectuosa de revocación", ```nginx
server {
    listen 443 ssl http2;
    server_name api.ejemplo.org;

    ssl_certificate     /etc/ssl/certs/api.ejemplo.org.fullchain.pem;
    ssl_certificate_key /etc/ssl/private/api.ejemplo.org.key;

    # Defecto 1: stapling habilitado sin verificación criptográfica de la respuesta
    ssl_stapling on;
    ssl_stapling_verify off;

    # Defecto 2: faltan ssl_trusted_certificate y resolver DNS interno
    # Defecto 3: en backend mTLS se omite CRL/OCSP y se acepta sin validar revocación
    proxy_ssl_verify off;

    location / {
        proxy_pass https://backend_upstream;
    }
}
```)

#callout(kind: "naranja", title: "Asimetría operacional entre fail-open y fail-closed")[
  En arquitecturas distribuidas, adoptar una política _fail-closed_ sin mecanismos de renovación anticipada ni caché redundante puede convertir una caída del respondedor `OCSP` en una interrupción total del servicio. La mitigación correcta no consiste en relajar la verificación hacia _fail-open_, sino en pre-obtener respuestas `OCSP` con suficiente margen antes de `nextUpdate`, monitorizar su frescura y combinar el grapado con certificados efímeros de vida corta.
]

=== Verificación de Invariantes

Las pruebas defensivas deben cubrir dos capas complementarias: la validación criptográfica y temporal de la respuesta `OCSP` grapada bajo política _fail-closed_, y la inspección automatizada de la configuración de Nginx para garantizar que ningún cambio de despliegue desactive `ssl_stapling_verify` ni elimine la cadena confiable en `ssl_trusted_certificate`.

#code-block(lang: "python", title: "test_ocsp_stapling_policy.py — Pruebas de OCSP Stapling fail-closed", ```python
import datetime as dt
import re
from dataclasses import dataclass
import pytest


@dataclass(frozen=True)
class StapledOCSPStatus:
    cert_status: str
    signature_valid: bool
    this_update: dt.datetime
    next_update: dt.datetime | None


def enforce_fail_closed_ocsp(
    staple: StapledOCSPStatus | None,
    now: dt.datetime,
    max_age: dt.timedelta = dt.timedelta(days=4),
) -> bool:
    if staple is None or not staple.signature_valid:
        return False
    if staple.cert_status != "good":
        return False
    if staple.next_update is None:
        return False
    if not (staple.this_update <= now < staple.next_update):
        return False
    if (now - staple.this_update) > max_age:
        return False
    return True


def validate_nginx_revocation_config(conf_text: str) -> list[str]:
    required_patterns = [
        r"ssl_stapling\s+on;",
        r"ssl_stapling_verify\s+on;",
        r"ssl_trusted_certificate\s+\S+;",
        r"resolver\s+\S+",
        r"proxy_ssl_verify\s+on;",
    ]
    return [p for p in required_patterns if not re.search(p, conf_text)]


def test_fail_closed_rejects_missing_or_expired_staple():
    now = dt.datetime(2026, 5, 10, 12, 0, tzinfo=dt.timezone.utc)
    expired = StapledOCSPStatus(
        cert_status="good",
        signature_valid=True,
        this_update=now - dt.timedelta(days=5),
        next_update=now - dt.timedelta(hours=1),
    )
    revoked = StapledOCSPStatus(
        cert_status="revoked",
        signature_valid=True,
        this_update=now - dt.timedelta(hours=2),
        next_update=now + dt.timedelta(days=2),
    )
    assert enforce_fail_closed_ocsp(None, now) is False
    assert enforce_fail_closed_ocsp(expired, now) is False
    assert enforce_fail_closed_ocsp(revoked, now) is False


def test_nginx_hardened_revocation_directives_present():
    hardened_conf = """
    ssl_stapling on;
    ssl_stapling_verify on;
    ssl_trusted_certificate /etc/ssl/certs/ca-chain.pem;
    resolver 10.0.0.53 valid=300s;
    proxy_ssl_verify on;
    """
    assert validate_nginx_revocation_config(hardened_conf) == []
```)

=== Remediación

El parche endurece el servidor perimetral Nginx activando la verificación criptográfica del grapado `OCSP`, fijando una cadena raíz e intermedia dedicada mediante `ssl_trusted_certificate`, apuntando a un `resolver` DNS interno con tiempo de espera acotado y aplicando validación estricta con lista de revocación en las conexiones hacia los servicios internos de respaldo. Adicionalmente, la operación en producción debe complementar este perfil con renovación automatizada de certificados de vigencia corta (por ejemplo, 48 horas) y precarga supervisada de respuestas en `ssl_stapling_file`.

#code-block(lang: "diff", title: "nginx-tls-revocation.conf — Endurecimiento de OCSP Stapling y fail-closed", ```diff
--- a/nginx-tls-revocation.conf
+++ b/nginx-tls-revocation.conf
@@ -6,12 +6,18 @@
     ssl_certificate     /etc/ssl/certs/api.ejemplo.org.fullchain.pem;
     ssl_certificate_key /etc/ssl/private/api.ejemplo.org.key;
 
-    # Defecto 1: stapling habilitado sin verificación criptográfica de la respuesta
     ssl_stapling on;
-    ssl_stapling_verify off;
+    ssl_stapling_verify on;
+    ssl_trusted_certificate /etc/ssl/certs/ca-chain.pem;
+    ssl_stapling_file /var/cache/nginx/api.ejemplo.org.ocsp.der;
 
-    # Defecto 2: faltan ssl_trusted_certificate y resolver DNS interno
-    # Defecto 3: en backend mTLS se omite CRL/OCSP y se acepta sin validar revocación
-    proxy_ssl_verify off;
+    resolver 10.0.0.53 10.0.0.54 valid=300s ipv6=off;
+    resolver_timeout 5s;
+
+    proxy_ssl_verify on;
+    proxy_ssl_verify_depth 2;
+    proxy_ssl_trusted_certificate /etc/ssl/certs/internal-ca-chain.pem;
+    proxy_ssl_crl /etc/ssl/crl/internal-ca.crl.pem;
 
     location / {
         proxy_pass https://backend_upstream;
```)

== Negociación Segura en Capa de Transporte

=== Fundamento Teórico

Incluso con una cadena `X.509v3` impecable y revocación verificada, la confidencialidad e integridad del tráfico dependen de los parámetros criptográficos acordados durante el saludo TLS. Las versiones `TLS 1.0` y `TLS 1.1` fueron formalmente deprecadas por el IETF mediante RFC 8996 debido a su dependencia de funciones resumen obsoletas (`MD5` / `SHA-1`), cifrado en modo `CBC` susceptible a oráculos de relleno y construcciones MAC-then-Encrypt que exponen diferencias observables en el procesamiento de errores. Igualmente grave resulta conservar conjuntos de cifrado basados en intercambio de claves `RSA` estático (`TLS_RSA_*`), `RC4` o `3DES`: en el intercambio `RSA` estático, el cliente cifra el secreto maestro preliminar con la clave pública del certificado del servidor, por lo que cualquier exposición futura de la clave privada del servidor permite descifrar retroactivamente todo el tráfico histórico almacenado.

El estándar `TLS 1.3` (RFC 8446) rediseñó la negociación eliminando por completo las primitivas frágiles: suprime la compresión TLS, descarta la renegociación, prohíbe el intercambio `RSA` estático, restringe el cifrado de registros exclusivamente a algoritmos autenticados *AEAD* (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` y `TLS_AES_128_GCM_SHA256`), cifra los certificados durante el saludo y exige intercambio de claves efímero (`ECDHE` o `DHE`) en un solo viaje de ida y vuelta (*1-RTT*).

=== Modelo Matemático

La garantía de *confidencialidad directa efímera* (*Perfect Forward Secrecy*, `PFS`) en `TLS 1.3` se fundamenta en el protocolo *Elliptic Curve Diffie-Hellman Ephemeral* (`ECDHE`). Considérese un cuerpo finito primo $bb(F)_p$ con característica $p > 3$ y una curva elíptica no singular $E(bb(F)_p)$ definida en forma corta de Weierstrass por los puntos $(x, y) in bb(F)_p times bb(F)_p$ que satisfacen:

$ E(bb(F)_p) = { (x, y) in bb(F)_p^2 : y^2 equiv x^3 + a x + b ("mod" p) } union { infinity } $

donde el discriminante satisface $4 a^3 + 27 b^2 equiv.not 0 ("mod" p)$ y $infinity$ denota el punto en el infinito que actúa como elemento neutro del grupo abeliano aditivo $(E(bb(F)_p), +)$. De manera análoga, la curva de Montgomery `X25519` opera sobre $p = 2^(255) - 19$ optimizando la aritmética en tiempo constante. Sea $G in E(bb(F)_p)$ un punto generador de orden primo grande $n$, de modo que el subgrupo cíclico $chevron.l G chevron.r$ contiene exactamente $n$ elementos y $n G = infinity$.

Para cada nueva sesión TLS, el cliente $A$ y el servidor $B$ generan de manera independiente escalares privados efímeros muestreados uniformemente al azar:

$ d_A, d_B in { 1, 2, dots, n - 1 } $

Cada parte calcula su clave pública efímera mediante multiplicación escalar sobre el grupo elíptico y la transmite en las extensiones `key_share` de `ClientHello` y `ServerHello`, respectivamente:

$ Q_A = d_A G, quad Q_B = d_B G $

Al recibir la clave pública efímera del interlocutor y verificar que pertenece al subgrupo válido ($Q_A, Q_B in.not { infinity }$), ambos extremos derivan el mismo punto secreto compartido $S in chevron.l G chevron.r$ gracias a la asociatividad y conmutatividad de la multiplicación escalar:

$ S = d_A Q_B = d_A (d_B G) = (d_A d_B) G = d_B (d_A G) = d_B Q_A $

Un observador pasivo que captura $(G, Q_A, Q_B)$ enfrenta el *Problema Computacional de Diffie-Hellman sobre Curvas Elípticas* (`ECCDH`), cuya resolución más conocida se reduce al *Problema del Logaritmo Discreto en Curvas Elípticas* (`ECDLP`), con complejidad exponencial $O(sqrt(n))$ mediante algoritmos genéricos como Pollard-rho. En `TLS 1.3`, la coordenada horizontal $x_S$ del punto $S$ no se utiliza directamente como clave de cifrado, sino que alimenta la función de derivación `HKDF` (RFC 5869) vinculada al resumen criptográfico del transcrito completo del saludo $H("transcript")$:

$ K_"hs" = "HKDF-Extract"("salt", x_S), quad K_"tls" = "HKDF-Expand-Label"(K_"hs", "traffic", H("transcript"), L) $

La clave privada de larga duración del certificado del servidor ($K_"priv"$) interviene únicamente para firmar el mensaje `CertificateVerify` que autentica $Q_B$ y el transcrito; nunca participa en la formación de $x_S$. Una vez finalizada la sesión, ambos extremos borran de memoria $d_A$, $d_B$ y $K_"hs"$. En consecuencia, incluso si un adversario obtiene $K_"priv"$ meses después, la ausencia de $d_A$ y $d_B$ impide reconstruir $S$ y descifrar sesiones pasadas.

#callout(kind: "azul", title: "Confidencialidad directa efímera frente a captura retrospectiva")[
  La separación estricta entre la clave de autenticación ($K_"priv"$, persistente durante la vida del certificado) y los escalares de negociación ($d_A, d_B$, destruidos al cerrar cada sesión) transforma un eventual compromiso de clave del servidor en un evento acotado hacia adelante: las sesiones ya concluidas permanecen criptográficamente opacas bajo el supuesto de dificultad de `ECDLP`.
]

=== Fronteras de Confianza

La negociación TLS se enfrenta a dos fronteras críticas en redes no confiables. La primera es la degradación de versión (_downgrade_): un intermediario activo podría alterar `ClientHello` para forzar `TLS 1.2` o versiones inferiores. `TLS 1.3` mitiga este vector incrustando centinelas fijos en los últimos 8 octetos de `ServerHello.random` cuando un servidor capaz de `TLS 1.3` negocia `TLS 1.2` o inferior, permitiendo al cliente detectar la manipulación y abortar. La segunda frontera ocurre antes de iniciar TLS, cuando un usuario solicita inicialmente el servicio por `HTTP` en texto claro en el puerto 80. La cabecera `Strict-Transport-Security` (`HSTS`, RFC 6797) instruye al agente de usuario a exigir exclusivamente `HTTPS` durante un horizonte prolongado (`max-age=63072000; includeSubDomains; preload`) y a rechazar conexiones ante cualquier error de certificado sin ofrecer omisión manual.

#diagram-frame(caption: "Establecimiento de canal TLS 1.3 con derivación ECDHE y refuerzo HSTS en capa de transporte.")[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#155e75"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), [*Cliente TLS 1.3* \ Genera $d_A$, $Q_A = d_A G$ \ Verifica centinela], name: <c>, fill: rgb("#f3f6fb"), stroke: 0.9pt + rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), [*Negociación ECDHE* \ $S = d_A d_B G$ \ Derivación `HKDF` + `AEAD`], name: <e>, fill: rgb("#f2f8fa"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), [*Servidor HTTPS* \ Genera $d_B$, $Q_B = d_B G$ \ Emite cabecera `HSTS`], name: <s>, fill: rgb("#f3f9f5"), stroke: 0.9pt + rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    edge(<c>, <e>, "<->", label: text(size: 7pt)[`ClientHello`\ ($Q_A$)], label-side: top, label-sep: 4pt),
    edge(<e>, <s>, "<->", label: text(size: 7pt)[`ServerHello`\ ($Q_B$) + `HSTS`], label-side: top, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El siguiente fragmento de configuración Nginx ilustra un perfil heredado frecuentemente hallado en auditorías de infraestructura: habilita protocolos deprecados `TLSv1` y `TLSv1.1`, incluye conjuntos de cifrado con intercambio `RSA` estático y modo `CBC` con `SHA1`, omite restringir las curvas elípticas y carece de redirección endurecida y cabecera `Strict-Transport-Security`.

#code-block(lang: "nginx", title: "nginx-tls-transport.conf — Negociación TLS débil y sin HSTS", ```nginx
server {
    listen 443 ssl;
    server_name portal.ejemplo.org;

    ssl_certificate     /etc/ssl/certs/portal.ejemplo.org.fullchain.pem;
    ssl_certificate_key /etc/ssl/private/portal.ejemplo.org.key;

    # Defecto 1: mantiene TLS 1.0 y TLS 1.1 deprecados por RFC 8996
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;

    # Defecto 2: permite intercambio RSA estático sin PFS, CBC y SHA1
    ssl_ciphers "AES128-SHA:AES256-SHA:ECDHE-RSA-AES128-CBC-SHA:HIGH:!aNULL";
    ssl_prefer_server_ciphers on;

    # Defecto 3: ausentes ssl_ecdh_curve y cabecera Strict-Transport-Security
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
```)

=== Verificación de Invariantes

Las pruebas unitarias defensivas verifican dos propiedades complementarias: la corrección matemática del intercambio efímero `ECDHE` sobre `X25519` (simetría del secreto compartido e independencia entre sesiones) y el cumplimiento estricto de los invariantes de configuración TLS y `HSTS` sobre la plantilla de Nginx.

#code-block(lang: "python", title: "test_tls_negotiation.py — Verificación de ECDHE, TLS 1.3 y HSTS", ```python
import re
import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def audit_nginx_tls_policy(conf_text: str) -> list[str]:
    violations: list[str] = []
    if re.search(r"TLSv1(\.0|\.1)?\b", conf_text):
        violations.append("Protocolo obsoleto TLS 1.0/1.1 habilitado")
    if not re.search(r"ssl_protocols\s+TLSv1\.3;", conf_text):
        violations.append("TLS 1.3 exclusivo no configurado")
    if re.search(r"\b(CBC|RC4|3DES|SHA1|AES128-SHA|AES256-SHA)\b", conf_text):
        violations.append("Cifrador debil o sin AEAD/PFS detectado")
    if not re.search(r"ssl_ecdh_curve\s+X25519", conf_text):
        violations.append("Curva efimera X25519 no declarada")
    hsts = re.search(
        r'Strict-Transport-Security\s+"max-age=(\d+);\s*includeSubDomains',
        conf_text,
    )
    if not hsts or int(hsts.group(1)) < 31536000:
        violations.append("Cabecera HSTS ausente o con max-age insuficiente")
    return violations


def test_ecdhe_x25519_ephemeral_symmetry_and_uniqueness():
    da_1, db_1 = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    da_2, db_2 = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    s1_client = da_1.exchange(db_1.public_key())
    s1_server = db_1.exchange(da_1.public_key())
    s2_client = da_2.exchange(db_2.public_key())
    assert s1_client == s1_server
    assert s1_client != s2_client


def test_hardened_nginx_tls_passes_all_invariants():
    hardened = """
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519:secp384r1;
    ssl_session_tickets off;
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    """
    assert audit_nginx_tls_policy(hardened) == []
```)

=== Remediación

El parche restringe el servidor Nginx exclusivamente a `TLSv1.3`, fija curvas efímeras modernas (`X25519:secp384r1`), declara explícitamente suites `AEAD` mediante `ssl_conf_command Ciphersuites`, desactiva `ssl_session_tickets` para evitar la persistencia inadvertida de claves de reanudación sin rotación controlada y añade la cabecera `Strict-Transport-Security` con el modificador `always` para aplicarla también en respuestas de error.

#code-block(lang: "diff", title: "nginx-tls-transport.conf — Migración a TLS 1.3 exclusivo y HSTS", ```diff
--- a/nginx-tls-transport.conf
+++ b/nginx-tls-transport.conf
@@ -1,19 +1,21 @@
 server {
-    listen 443 ssl;
+    listen 443 ssl http2;
     server_name portal.ejemplo.org;
 
     ssl_certificate     /etc/ssl/certs/portal.ejemplo.org.fullchain.pem;
     ssl_certificate_key /etc/ssl/private/portal.ejemplo.org.key;
 
-    # Defecto 1: mantiene TLS 1.0 y TLS 1.1 deprecados por RFC 8996
-    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
+    ssl_protocols TLSv1.3;
+    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256;
+    ssl_ecdh_curve X25519:secp384r1;
+    ssl_prefer_server_ciphers off;
+    ssl_session_tickets off;
 
-    # Defecto 2: permite intercambio RSA estático sin PFS, CBC y SHA1
-    ssl_ciphers "AES128-SHA:AES256-SHA:ECDHE-RSA-AES128-CBC-SHA:HIGH:!aNULL";
-    ssl_prefer_server_ciphers on;
+    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
 
-    # Defecto 3: ausentes ssl_ecdh_curve y cabecera Strict-Transport-Security
     location / {
         proxy_pass http://127.0.0.1:8080;
     }
 }
```)

== Autoridades Certificadoras Internas

=== Fundamento Teórico

En entornos corporativos y mallas de microservicios, la comunicación este-oeste entre servicios internos no debe depender de secretos compartidos estáticos ni confiar implícitamente en el perímetro de red. La arquitectura de confianza cero exige *autenticación mutua TLS* (`mTLS`), donde tanto el servidor como el cliente presentan certificados `X.509v3` emitidos por una *Autoridad Certificadora Interna* privada. Sin embargo, operar una PKI propia sin disciplina jerárquica multiplica el radio de impacto ante cualquier incidente.

El diseño de referencia adopta una jerarquía de al menos dos niveles:
- *CA Raíz desconectada* (*Offline Root CA*): su clave privada se genera y custodia fuera de línea en un módulo de seguridad hardware (`HSM`) o bóveda aislada de la red. Solo se enciende durante ceremonias auditadas para firmar certificados de CA intermedias y listas de revocación de nivel superior, minimizando su superficie de exposición.
- *CA Intermedia automatizada*: firmada por la CA raíz con `BasicConstraints(CA:TRUE, pathlen:0)` para impedir subdelegaciones y acotada mediante la extensión `NameConstraints` (`2.5.29.30`, `permittedSubtrees`) a los espacios de nombres internos (por ejemplo, `.svc.interno` o identidades `URI` bajo `spiffe://prod.interno/`). Expone una interfaz *ACME* (RFC 8555) interna que valida desafíos automatizados y emite certificados de carga de trabajo de corta duración (entre 12 y 24 horas).
- *Certificados de carga de trabajo `mTLS`*: portan `ExtendedKeyUsage` con `id-kp-serverAuth` e `id-kp-clientAuth`, e identifican inequívocamente al microservicio en el `SAN` (`DNSName` o `UniformResourceIdentifier`), permitiendo políticas de autorización basadas en identidad criptográfica en lugar de direcciones IP efímeras.

=== Fronteras de Confianza

La separación entre la CA raíz fuera de línea y la CA intermedia en línea garantiza que el compromiso de un servidor emisor automatizado nunca obligue a redistribuir el ancla de confianza en toda la flota: basta revocar la CA intermedia comprometida desde la CA raíz y desplegar una nueva intermedia. Asimismo, la extensión `NameConstraints` impide que una CA interna comprometida emita certificados válidos para dominios externos a la organización.

#diagram-frame(caption: "Jerarquía de PKI interna con CA raíz desconectada, emisión ACME automatizada y microservicios mTLS.")[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.8pt + rgb("#155e75"),
    edge-stroke: 0.8pt + rgb("#334155"),
    node((0, 0), [*CA Raíz Desconectada* \ Aislada en `HSM` \ Solo firma intermedias], name: <rca>, fill: rgb("#f3f6fb"), stroke: 0.9pt + rgb("#1e3a8a"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), [*CA Intermedia ACME* \ `pathlen:0` + `NameConstraints` \ Vigencia corta (24 h)], name: <ica>, fill: rgb("#f6f4fb"), stroke: 0.9pt + rgb("#4c1d95"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), [*Microservicios mTLS* \ `CERT_REQUIRED` \ Verifica `EKU` + `SAN`], name: <svc>, fill: rgb("#f3f9f5"), stroke: 0.9pt + rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    edge(<rca>, <ica>, "->", label: text(size: 7pt)[ceremonia\ fuera de línea], label-side: top, label-sep: 4pt),
    edge(<ica>, <svc>, "<->", label: text(size: 7pt)[renovación\ `ACME`], label-side: top, label-sep: 4pt),
  )
]

#callout(kind: "morado", title: "Rotación continua sin interrupción mediante ACME interno")[
  El uso de un cliente `ACME` ligero o agente _sidecar_ en cada microservicio permite renovar automáticamente los certificados `mTLS` al alcanzar el 50 % de su vida útil y recargar el contexto TLS en caliente sin reiniciar procesos. Esto elimina los vencimientos imprevistos asociados a certificados manuales y mantiene la ventana de exposición de cualquier clave filtrada por debajo de un día.
]

=== Diagnóstico del Defecto

El siguiente fragmento en Python ejemplifica un antipartrón común en despliegues internos: utiliza `ssl.CERT_OPTIONAL` en el servidor (permitiendo conexiones sin certificado cliente), omite comprobar el `ExtendedKeyUsage` de cliente y no valida si el identificador `SAN` del par pertenece a la lista de microservicios autorizados, además de aceptar certificados emitidos con vigencias excesivas directamente desde la CA raíz.

#code-block(lang: "python", title: "internal_mtls.py — Servidor mTLS y política de emisión defectuosos", ```python
import datetime as dt
import ssl
from cryptography import x509

MAX_WORKLOAD_TTL = dt.timedelta(days=1825)  # Defecto 1: vigencia de 5 años


def create_mtls_server_context(
    cert_path: str, key_path: str, root_ca_path: str
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    ctx.load_verify_locations(cafile=root_ca_path)
    # Defecto 2: CERT_OPTIONAL permite clientes sin certificado
    ctx.verify_mode = ssl.CERT_OPTIONAL
    return ctx


def authorize_peer_flawed(
    peer_cert: x509.Certificate | None, allowed_uris: set[str]
) -> bool:
    # Defecto 3: acepta ausencia de certificado o cualquier cert firmado por la CA
    if peer_cert is None:
        return True
    ttl = peer_cert.not_valid_after_utc - peer_cert.not_valid_before_utc
    return ttl <= MAX_WORKLOAD_TTL
```)

=== Verificación de Invariantes

La suite `pytest` verifica de manera determinista que el servidor `mTLS` exija autenticación mutua obligatoria (`CERT_REQUIRED`), que rechace certificados cuya vigencia supere las 24 horas, que verifique la presencia de `ExtendedKeyUsageOID.CLIENT_AUTH` y que valide exactamente la identidad `URI` del servicio en `SubjectAlternativeName`.

#code-block(lang: "python", title: "test_internal_pki_mtls.py — Pruebas de política interna y mTLS", ```python
import datetime as dt
import ssl
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from internal_mtls import authorize_peer_strict, MAX_WORKLOAD_TTL


def _make_workload_cert(
    uri: str, ttl_hours: int, include_client_auth: bool = True
) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pagos-svc")])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=2))
        .not_valid_after(now + dt.timedelta(hours=ttl_hours))
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]),
            critical=False,
        )
    )
    ekus = [ExtendedKeyUsageOID.SERVER_AUTH]
    if include_client_auth:
        ekus.append(ExtendedKeyUsageOID.CLIENT_AUTH)
    builder = builder.add_extension(x509.ExtendedKeyUsage(ekus), critical=False)
    return builder.sign(key, hashes.SHA256())


def test_mtls_rejects_missing_cert_long_ttl_and_unauthorized_san():
    allowed = {"spiffe://prod.interno/ns/pagos/sa/orden"}
    long_lived = _make_workload_cert("spiffe://prod.interno/ns/pagos/sa/orden", 72)
    no_eku = _make_workload_cert(
        "spiffe://prod.interno/ns/pagos/sa/orden", 12, include_client_auth=False
    )
    wrong_svc = _make_workload_cert("spiffe://prod.interno/ns/otro/sa/lector", 12)
    valid_svc = _make_workload_cert("spiffe://prod.interno/ns/pagos/sa/orden", 12)

    assert MAX_WORKLOAD_TTL <= dt.timedelta(hours=24)
    assert authorize_peer_strict(None, allowed) is False
    assert authorize_peer_strict(long_lived, allowed) is False
    assert authorize_peer_strict(no_eku, allowed) is False
    assert authorize_peer_strict(wrong_svc, allowed) is False
    assert authorize_peer_strict(valid_svc, allowed) is True
```)

=== Remediación

El parche acota `MAX_WORKLOAD_TTL` a 24 horas para certificados emitidos por la CA intermedia `ACME`, impone `ssl.CERT_REQUIRED`, `ssl.VERIFY_X509_STRICT` y `TLSVersion.TLSv1_3` en el contexto del servidor `mTLS`, y valida explícitamente la extensión `ExtendedKeyUsageOID.CLIENT_AUTH` junto con la coincidencia exacta del identificador `URI` en `SubjectAlternativeName`.

#code-block(lang: "diff", title: "internal_mtls.py — Endurecimiento de mTLS e identidad de microservicios", ```diff
--- a/internal_mtls.py
+++ b/internal_mtls.py
@@ -1,25 +1,42 @@
 import datetime as dt
 import ssl
 from cryptography import x509
+from cryptography.x509.oid import ExtendedKeyUsageOID
 
-MAX_WORKLOAD_TTL = dt.timedelta(days=1825)  # Defecto 1: vigencia de 5 años
+MAX_WORKLOAD_TTL = dt.timedelta(hours=24)
 
 
 def create_mtls_server_context(
-    cert_path: str, key_path: str, root_ca_path: str
+    cert_path: str, key_path: str, internal_ca_bundle: str
 ) -> ssl.SSLContext:
     ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
+    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
     ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
-    ctx.load_verify_locations(cafile=root_ca_path)
-    # Defecto 2: CERT_OPTIONAL permite clientes sin certificado
-    ctx.verify_mode = ssl.CERT_OPTIONAL
+    ctx.load_verify_locations(cafile=internal_ca_bundle)
+    ctx.verify_mode = ssl.CERT_REQUIRED
+    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
     return ctx
 
 
-def authorize_peer_flawed(
+def authorize_peer_strict(
     peer_cert: x509.Certificate | None, allowed_uris: set[str]
 ) -> bool:
-    # Defecto 3: acepta ausencia de certificado o cualquier cert firmado por la CA
     if peer_cert is None:
-        return True
+        return False
+    now = dt.datetime.now(dt.timezone.utc)
+    if not (peer_cert.not_valid_before_utc <= now <= peer_cert.not_valid_after_utc):
+        return False
     ttl = peer_cert.not_valid_after_utc - peer_cert.not_valid_before_utc
-    return ttl <= MAX_WORKLOAD_TTL
+    if ttl > MAX_WORKLOAD_TTL:
+        return False
+    try:
+        eku = peer_cert.extensions.get_extension_for_class(
+            x509.ExtendedKeyUsage
+        ).value
+        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
+            return False
+        san = peer_cert.extensions.get_extension_for_class(
+            x509.SubjectAlternativeName
+        ).value
+        peer_uris = set(san.get_values_for_type(x509.UniformResourceIdentifier))
+    except x509.ExtensionNotFound:
+        return False
+    return bool(peer_uris & allowed_uris)
```)

#callout(kind: "verde", title: "Auditoría y trazabilidad del registro de emisión interna")[
  Toda CA intermedia automatizada debe registrar de forma inmutable cada certificado emitido (número de serie, huella `SHA-256`, sujeto `SAN`, identificador de solicitante y ventana `notBefore` / `notAfter`) en una bitácora de solo adición similar a *Certificate Transparency* interno. Esta trazabilidad permite detectar emisiones anómalas y auditar el cumplimiento continuo del ciclo de vida `mTLS`.
]
