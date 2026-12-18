#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "X",
  quechua: "Apaychay",
  quechua-meaning: "Ejecución segura en dispositivos portátiles",
  title: "Seguridad en Plataformas Móviles",
  summary: "Principios de defensa en profundidad en aplicaciones móviles conforme a OWASP MASVS: almacenamiento respaldado por hardware en Keystore y Keychain, verificación criptográfica de enlaces profundos, fijación de certificados en transporte y endurecimiento de pasarelas API para clientes portátiles.",
  accent: rgb("#9a3412"),
)

== Modelo de Confianza en Clientes Móviles

=== Fundamento Teórico

El diseño seguro de aplicaciones móviles parte de una asimetría estructural que distingue a los ecosistemas portátiles de la computación en servidores: el código compilado, los artefactos de configuración y las credenciales en tránsito residen físicamente en un dispositivo que la organización no administra de manera exclusiva. En ingeniería de seguridad, esta premisa se formaliza mediante el *principio del cliente no confiable*: cualquier lógica de autorización, control de cuotas, validación de integridad de negocio o custodia de secretos maestros que dependa únicamente de la ejecución local en el teléfono carece de garantías suficientes frente a un entorno de ejecución alterado o inspeccionado.

Sin embargo, reconocer que el cliente no puede ser la autoridad final del sistema no implica abandonar la protección en el dispositivo. Por el contrario, los dispositivos portátiles transportan datos personales altamente sensibles, tokens de sesión de larga duración y capacidades criptográficas vinculadas al usuario final. La seguridad móvil moderna adopta un modelo de *defensa en profundidad* en dos planos complementarios: el primero fortalece las garantías locales aprovechando las primitivas de aislamiento y hardware dedicado del sistema operativo; el segundo diseña las pasarelas API y los protocolos de identidad del servidor bajo el supuesto de que toda entrada procedente del cliente debe ser verificada criptográficamente y sometida a políticas estrictas en el servidor.

=== Fronteras de Confianza

Un análisis arquitectónico riguroso en Android e iOS requiere trazar con precisión las fronteras de confianza entre el núcleo del sistema operativo, el espacio aislado (*sandbox*) de la aplicación, el coprocesador criptográfico de hardware y la infraestructura de servicios remotos.

En Android, cada aplicación se ejecuta bajo un identificador de usuario Linux único (`UID`) dentro de un dominio obligatorio de *SELinux* que restringe el acceso a directorios privados (`/data/data/<paquete>`), canales de comunicación entre procesos (`Binder`) y recursos del sistema. En iOS, el entorno de ejecución combina el aislamiento obligatorio del contenedor de aplicación (*App Sandbox*), firmas de código verificadas desde el arranque seguro (*Secure Boot*) y la arquitectura *Data Protection*, que vincula el descifrado de archivos y elementos del llavero a llaves derivadas del código de desbloqueo del usuario y del hardware interno.

No obstante, estas fronteras protegen primariamente el aislamiento *entre* aplicaciones en un dispositivo íntegro. Cuando el análisis se desplaza a las interacciones de la aplicación con su ecosistema —copias de seguridad en la nube, enlaces invocados por navegadores o aplicaciones de terceros, redes inalámbricas no confiables y sesiones persistentes contra la pasarela API— surgen superficies de exposición que el sistema operativo no resuelve de forma automática. El estándar *OWASP Mobile Application Security Verification Standard* (*OWASP MASVS* v2) organiza estas responsabilidades en controles verificables que articulan el trabajo del desarrollador móvil y del arquitecto de servicios.

#figure(
  table(
    columns: (0.95fr, 1.55fr, 1.75fr, 1.15fr),
    inset: 6pt,
    align: (left, left, left, left),
    stroke: 0.5pt + rgb("#cbd5e1"),
    fill: (_, y) => if y == 0 { rgb("#fcf6f3") } else if calc.odd(y) { rgb("#ffffff") } else { rgb("#f8fafc") },
    [*Categoría MASVS*], [*Invariante Arquitectónica*], [*Mecanismo Android / iOS*], [*Frontera Principal*],
    [`MASVS-STORAGE`], [Ningún secreto en texto claro ni en respaldos sin cifrado bajo control de hardware.], [#raw("Encrypted" + sym.zws + "Shared" + sym.zws + "Preferences") / Keychain `Data Protection`], [Contenedor local y respaldos],
    [`MASVS-CRYPTO`], [Llaves no exportables generadas en hardware y algoritmos autenticados modernos.], [`AndroidKeyStore` (`StrongBox` / `TEE`) y `Secure Enclave`], [Coprocesador de seguridad],
    [`MASVS-AUTH`], [Autorización delegada en servidor con clientes públicos protegidos por `PKCE` y rotación.], [OAuth 2.0 `PKCE` (`S256`), sesiones con familia revocable], [Cliente y pasarela de identidad],
    [`MASVS-NETWORK`], [Confidencialidad e integridad de transporte con anclaje declarativo de identidad `SPKI`.], [`network_security_config.xml` y *App Transport Security*], [Canal TLS hacia la pasarela],
    [`MASVS-PLATFORM`], [Enlaces profundos y puntos de entrada IPC verificados criptográficamente y filtrados.], [*Android App Links* (`assetlinks.json`) y *Universal Links*], [Frontera entre aplicaciones],
    [`MASVS-CODE`], [Validación estricta de entradas, dependencias auditadas y eliminación de diagnósticos sensibles.], [Validadores de esquema URI y compilaciones endurecidas], [Lógica de presentación],
    [`MASVS-RESILIENCE`], [Señales de integridad verificadas en servidor como defensa complementaria graduada.], [*Play Integrity API* y *Apple App Attest*], [Evaluación de riesgo en servidor],
    [`MASVS-PRIVACY`], [Minimización de datos, telemetría depurada y revocación limpia al cerrar sesión.], [Borrado seguro de llaves y control granular de permisos], [Ciclo de vida del dato],
  ),
  caption: [Matriz de invariantes defensivas conforme a OWASP MASVS v2 y su asignación a fronteras de confianza móviles.],
)

#callout(kind: "naranja", title: "Principio Rector de Arquitectura Móvil")[
  El estándar *OWASP MASVS* establece una separación nítida entre *controles de plataforma* y *autoridad de negocio*. El cifrado local, los enlaces profundos verificados y la fijación de certificados reducen la exposición del usuario y dificultan la interceptación en tránsito, pero nunca sustituyen la autenticación robusta, la autorización por objeto ni la detección de anomalías en la pasarela API del servidor.
]

== Resguardo Criptográfico Respaldado por Hardware

=== Fundamento Teórico

El almacenamiento persistente de tokens de sesión, llaves simétricas de base de datos o identificadores criptográficos de dispositivo constituye una de las responsabilidades críticas definidas en `MASVS-STORAGE` y `MASVS-CRYPTO`. En los sistemas operativos móviles contemporáneos, el sistema de archivos suele emplear cifrado a nivel de archivo (*File-Based Encryption* en Android y *Data Protection* en iOS); sin embargo, una vez desbloqueado el dispositivo, el sistema de archivos presenta los datos en claro al proceso titular del contenedor y, en configuraciones descuidadas, puede incluirlos en volcados de copia de seguridad o sincronizaciones en la nube.

Para establecer una garantía criptográfica más estricta, la arquitectura defensiva separa el *almacenamiento del texto cifrado* de la *custodia de la llave maestra*. En Android, el proveedor `AndroidKeyStore` delega la generación y el uso de llaves maestras a un *Entorno de Ejecución Confiable* (`TEE`) o, en dispositivos compatibles, a un elemento seguro dedicado denominado `StrongBox`. En iOS, el llavero protegido por datos (*Data Protection Keychain*) cifra cada registro mediante llaves gestionadas por el subsistema `Secure Enclave` y restringidas por atributos de accesibilidad que determinan cuándo puede materializarse la clave de descifrado y si el registro puede migrar a copias de seguridad.

Bajo este modelo, el material crudo de la llave maestra nunca entra en el espacio de memoria del proceso de la aplicación. La aplicación únicamente invoca operaciones de cifrado o descifrado autenticado (`AES-256-GCM` o envoltura de llaves) mediante un alias lógico, mientras que el coprocesador de hardware aplica las políticas de uso asociadas a la llave (requerimiento de pantalla desbloqueada, invalidación ante cambios biométricos o restricción al dispositivo físico original).

#diagram-frame(caption: [Separación de responsabilidades entre la aplicación móvil, la capa de persistencia cifrada y el módulo criptográfico de hardware.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#9a3412"),
    node-fill: rgb("#fcf6f3"),
    node-corner-radius: 3pt,
    node((0, 0), [*Aplicación Móvil*\ Lógica de sesión\ (sin llave maestra)], name: <app>, width: 38mm),
    node((1, 0), [*Capa de Custodia*\ #text(size: 7.4pt)[`EncryptedSharedPreferences`]\ o `Keychain Services`], name: <layer>, inset: 6pt),
    node((2, 0), [*Módulo de Hardware*\ `StrongBox` / `TEE`\ o `Secure Enclave`], name: <hw>, width: 38mm, stroke: 0.9pt + rgb("#1e3a8a"), fill: rgb("#f3f6fb")),
    node((1, 1), [*Persistencia Privada*\ Archivo cifrado `AES-GCM`\ excluido de respaldos], name: <disk>, width: 42mm, stroke: 0.7pt + rgb("#475569"), fill: rgb("#f8fafc")),
    edge(<app>, <layer>, "->", label: text(size: 7pt)[Guardar\ token], label-side: top, label-sep: 4pt),
    edge(<layer>, <hw>, "<->", label: text(size: 7pt)[Envolver\ DEK], label-side: top, label-sep: 4pt),
    edge(<layer>, <disk>, "->", label: text(size: 7pt)[Texto cifrado\ + IV + tag], label-side: right, label-sep: 4pt),
  )
]

=== Fronteras de Confianza

En el diseño de persistencia segura confluyen dos fronteras que deben mantenerse sincronizadas: la *frontera de accesibilidad en tiempo de ejecución* y la *frontera de portabilidad en respaldos*. En Android, el atributo `android:allowBackup` en `AndroidManifest.xml` y las reglas declarativas de `android:dataExtractionRules` (API 31+) determinan qué archivos abandonan el contenedor privado durante copias de seguridad en la nube o transferencias de dispositivo a dispositivo. Si los archivos de preferencias cifradas o las llaves derivadas se incluyen inadvertidamente en una copia de seguridad mientras la llave maestra reside en `AndroidKeyStore`, la restauración en otro equipo falla de forma silenciosa o, en el escenario inverso donde los datos no estaban cifrados, provoca la exposición directa del secreto en texto claro fuera del dispositivo.

En iOS, el equivalente arquitectónico reside en el atributo `kSecAttrAccessible` del Keychain. Emplear constantes permisivas como `kSecAttrAccessibleAlways` (obsoleta) o variantes que permiten migración a respaldos amplía indebidamente la ventana de exposición del material criptográfico. Para credenciales de sesión y tokens de refresco, la elección defensiva estándar es `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, que restringe el descifrado exclusivamente a sesiones con el dispositivo desbloqueado y bloquea la inclusión del elemento en copias de seguridad cifradas o transferencias a otro terminal.

=== Diagnóstico del Defecto

El antipatrón más frecuente en auditorías de `MASVS-STORAGE` consiste en delegar la persistencia de tokens de acceso, tokens de refresco o secretos de sesión a almacenes diseñados únicamente para preferencias de interfaz de usuario: `SharedPreferences` estándar en Android y `UserDefaults` en iOS. Ambos mecanismos serializan sus pares clave-valor en archivos XML o listas de propiedades (`plist`) en texto claro dentro del contenedor de la aplicación. Cuando además el manifiesto de Android omite deshabilitar `android:allowBackup` o carece de reglas explícitas de exclusión, estos archivos pueden copiarse fuera del dispositivo sin requerir el desbloqueo criptográfico del hardware.

#code-block(
  lang: "kotlin",
  title: "TokenStore.kt — Antipatrón de persistencia en texto claro",
  ```kotlin
  package pe.pukara.mobile.storage

  import android.content.Context

  class TokenStore(context: Context) {
      // DEFECTO: SharedPreferences almacena pares clave-valor en XML sin cifrar
      // dentro de /data/data/pe.pukara.mobile/shared_prefs/auth_prefs.xml.
      private val prefs = context.getSharedPreferences(
          "auth_prefs",
          Context.MODE_PRIVATE
      )

      fun saveSession(accessToken: String, refreshToken: String) {
          prefs.edit()
              .putString("access_token", accessToken)
              .putString("refresh_token", refreshToken)
              .apply()
      }

      fun loadRefreshToken(): String? = prefs.getString("refresh_token", null)
  }
  ```,
)

El mismo defecto estructural aparece en clientes iOS cuando el desarrollador persiste credenciales de sesión mediante `UserDefaults.standard.set(refreshToken, forKey: "refresh_token")` o registra elementos en el Keychain sin especificar `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. En ambos escenarios, la aplicación renuncia a la separación criptográfica entre datos y llave maestra, exponiendo el material de autenticación ante copias de seguridad locales no cifradas, respaldos en la nube o análisis forense de un dispositivo desbloqueado.

#callout(kind: "rojo", title: "Exposición Indirecta mediante Copias de Seguridad y Diagnósticos")[
  Almacenar secretos en `SharedPreferences` o `UserDefaults` no solo vulnera el principio de cifrado respaldado por hardware; también propaga el secreto de forma silenciosa hacia copias de seguridad automatizadas (*Android Auto Backup*, respaldos de iTunes / Finder o iCloud), volcados de diagnóstico y archivos temporales del sistema. Además, desactivar `android:allowBackup` por sí solo resulta insuficiente en Android 12 y posteriores si no se definen políticas explícitas en `data_extraction_rules.xml` para transferencias de dispositivo a dispositivo.
]

=== Verificación de Invariantes

Antes de desplegar una versión móvil a producción, la canalización de integración continua debe verificar automáticamente tres invariantes verificables de almacenamiento: (1) el manifiesto declara `android:allowBackup="false"` y excluye archivos de credenciales en `data_extraction_rules.xml`; (2) el código fuente no invoca `getSharedPreferences` ni `UserDefaults` para claves sensibles; y (3) el proveedor de Keychain en iOS fija de forma explícita `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.

#code-block(
  lang: "python",
  title: "test_storage_invariants.py — Validación estática de contratos de custodia",
  ```python
  import xml.etree.ElementTree as ET
  from dataclasses import dataclass

  ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


  @dataclass(frozen=True)
  class KeychainItemPolicy:
      service: str
      accessibility: str
      synchronizable: bool


  def validate_android_manifest(manifest_xml: str) -> list[str]:
      errors: list[str] = []
      root = ET.fromstring(manifest_xml)
      app = root.find("application")
      if app is None:
          return ["Falta el elemento <application> en AndroidManifest.xml"]

      allow_backup = app.attrib.get(f"{ANDROID_NS}allowBackup")
      if allow_backup != "false":
          errors.append("android:allowBackup debe establecerse explícitamente en false")

      extraction_rules = app.attrib.get(f"{ANDROID_NS}dataExtractionRules")
      if not extraction_rules:
          errors.append("Debe declararse android:dataExtractionRules para API 31+")
      return errors


  def validate_ios_keychain_policy(policy: KeychainItemPolicy) -> list[str]:
      errors: list[str] = []
      required = "kSecAttrAccessibleWhenUnlockedThisDeviceOnly"
      if policy.accessibility != required:
          errors.append(f"Accesibilidad insegura: se requiere {required}")
      if policy.synchronizable:
          errors.append("Los tokens de sesión no deben sincronizarse mediante iCloud Keychain")
      return errors


  def test_rejects_insecure_backup_and_keychain_policies():
      bad_manifest = """
      <manifest xmlns:android="http://schemas.android.com/apk/res/android">
        <application android:allowBackup="true" />
      </manifest>
      """
      manifest_errors = validate_android_manifest(bad_manifest)
      assert len(manifest_errors) == 2

      bad_ios = KeychainItemPolicy(
          service="pe.pukara.auth",
          accessibility="kSecAttrAccessibleAfterFirstUnlock",
          synchronizable=True,
      )
      assert len(validate_ios_keychain_policy(bad_ios)) == 2


  def test_accepts_hardened_storage_contracts():
      good_manifest = """
      <manifest xmlns:android="http://schemas.android.com/apk/res/android">
        <application
          android:allowBackup="false"
          android:dataExtractionRules="@xml/data_extraction_rules" />
      </manifest>
      """
      assert validate_android_manifest(good_manifest) == []

      good_ios = KeychainItemPolicy(
          service="pe.pukara.auth",
          accessibility="kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
          synchronizable=False,
      )
      assert validate_ios_keychain_policy(good_ios) == []
  ```,
)

=== Remediación

La remediación arquitectónica en Android consiste en construir una llave maestra `AES256_GCM` gestionada dentro de `AndroidKeyStore`, solicitando respaldo en `StrongBox` cuando el hardware del equipo lo soporte y degradando controladamente a `TEE` en dispositivos sin chip dedicado, para envolver las claves de cifrado de `EncryptedSharedPreferences`. En paralelo, se configura `android:allowBackup="false"` junto con `data_extraction_rules.xml` excluyendo el archivo cifrado de transferencias locales y respaldos en la nube. En iOS, se reemplaza cualquier referencia a `UserDefaults` por consultas `SecItemAdd` / `SecItemCopyMatching` vinculadas a `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` y `kSecAttrSynchronizable = kCFBooleanFalse`.

#code-block(
  lang: "diff",
  title: "Parche defensivo — Migración a Android Keystore y Keychain endurecido",
  ```diff
  --- a/android/app/src/main/java/pe/pukara/mobile/storage/TokenStore.kt
  +++ b/android/app/src/main/java/pe/pukara/mobile/storage/TokenStore.kt
  @@ -1,19 +1,47 @@
   package pe.pukara.mobile.storage
   
   import android.content.Context
  +import android.content.pm.PackageManager
  +import androidx.security.crypto.EncryptedSharedPreferences
  +import androidx.security.crypto.MasterKey
   
   class TokenStore(context: Context) {
  -    private val prefs = context.getSharedPreferences(
  -        "auth_prefs",
  -        Context.MODE_PRIVATE
  +    private val appContext = context.applicationContext
  +    private val hasStrongBox = appContext.packageManager
  +        .hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
  +
  +    private val masterKey = MasterKey.Builder(appContext)
  +        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
  +        .setRequestStrongBoxBacked(hasStrongBox)
  +        .build()
  +
  +    private val prefs = EncryptedSharedPreferences.create(
  +        appContext,
  +        "auth_secure_prefs",
  +        masterKey,
  +        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
  +        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
       )
   
       fun saveSession(accessToken: String, refreshToken: String) {
           prefs.edit()
               .putString("access_token", accessToken)
               .putString("refresh_token", refreshToken)
               .apply()
       }
   
       fun loadRefreshToken(): String? = prefs.getString("refresh_token", null)
  +
  +    fun clearSession() {
  +        prefs.edit().clear().apply()
  +    }
   }
  --- a/ios/PukaraMobile/Storage/SessionKeychain.swift
  +++ b/ios/PukaraMobile/Storage/SessionKeychain.swift
  @@ -1,8 +1,22 @@
   import Foundation
  +import Security
   
   final class SessionKeychain {
  +    private let service = "pe.pukara.mobile.session"
  +
       func saveRefreshToken(_ token: String) {
  -        UserDefaults.standard.set(token, forKey: "refresh_token")
  +        let data = Data(token.utf8)
  +        let baseQuery: [String: Any] = [
  +            kSecClass as String: kSecClassGenericPassword,
  +            kSecAttrService as String: service,
  +            kSecAttrAccount as String: "refresh_token",
  +            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
  +        ]
  +        SecItemDelete(baseQuery as CFDictionary)
  +        var insertQuery = baseQuery
  +        insertQuery[kSecValueData as String] = data
  +        insertQuery[kSecAttrAccessible as String] =
  +            kSecAttrAccessibleWhenUnlockedThisDeviceOnly
  +        let status = SecItemAdd(insertQuery as CFDictionary, nil)
  +        precondition(status == errSecSuccess, "Fallo al escribir secreto en Keychain")
       }
   }
  ```,
)

== Confinamiento de Enlaces Profundos

=== Fundamento Teórico

Los enlaces profundos (*deep links*) permiten que un navegador web, un correo electrónico o una aplicación de terceros invoquen directamente una pantalla específica dentro de una aplicación móvil. Históricamente, las plataformas móviles resolvieron esta integración mediante *esquemas URI personalizados* (como `pukara://oauth/callback` o `myapp://transfer`). El defecto fundamental de los esquemas personalizados reside en la ausencia de una autoridad global de nombres: cualquier aplicación instalada en el mismo dispositivo puede registrar exactamente el mismo esquema en su manifiesto sin demostrar propiedad sobre la marca ni sobre el servicio remoto. En consecuencia, un esquema personalizado no ofrece garantías criptográficas de destino y expone parámetros sensibles transportados en la URI —como códigos de autorización o identificadores de operación— a secuestro por colisión de registro.

Para eliminar esta ambigüedad en `MASVS-PLATFORM`, tanto Android como iOS introdujeron enlaces basados en *HTTP / HTTPS verificados criptográficamente*: *Android App Links* y *iOS Universal Links*. En ambos modelos, el enlace profundo adopta una URL HTTPS estándar bajo un dominio propiedad de la organización (por ejemplo, `https://app.pukara.edu.pe/v1/operaciones`). Durante la instalación o actualización de la aplicación, el sistema operativo consulta de forma autónoma un documento de asociación servido exclusivamente sobre HTTPS en la ruta bien conocida del dominio: `/.well-known/assetlinks.json` en Android y `/.well-known/apple-app-site-association` en iOS. El vínculo queda verificado únicamente cuando el dominio declara de manera explícita el identificador del paquete junto con la huella criptográfica `SHA-256` del certificado de firma (o el identificador de equipo de Apple), estableciendo una prueba bidireccional de titularidad entre la infraestructura web y el binario móvil.

=== Fronteras de Confianza

Confinar correctamente los enlaces profundos exige distinguir dos fronteras independientes:

- *Frontera de enrutamiento del sistema operativo*: determina qué aplicación tiene derecho a recibir una URL HTTPS determinada. Se garantiza mediante la verificación criptográfica del dominio (`android:autoVerify="true"` en Android y el *entitlement* `applinks:<dominio>` en iOS) y la supresión de esquemas personalizados para flujos autenticados.
- *Frontera de validación semántica dentro de la aplicación*: incluso cuando la URL pertenece a un dominio verificado, el invocador externo (por ejemplo, un enlace publicado en un sitio de terceros o enviado por mensajería) controla el segmento de ruta y los parámetros de consulta. Por ello, toda URI entrante debe tratarse como entrada no confiable: la aplicación debe restringir rutas mediante una lista blanca explícita, rechazar secuencias de normalización o travesía de ruta (`..`, barras invertidas, codificaciones dobles), prohibir parámetros de redirección hacia orígenes externos y exigir confirmación explícita del usuario antes de ejecutar acciones con efectos secundarios.

#diagram-frame(caption: [Verificación criptográfica de dominio y filtrado semántico de enlaces profundos en Android App Links y Universal Links.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#9a3412"),
    node-fill: rgb("#fcf6f3"),
    node-corner-radius: 3pt,
    node((0, 0), [*Dominio HTTPS*\ `/.well-known/`\ `assetlinks.json` / `AASA`], name: <web>, width: 40mm, stroke: 0.8pt + rgb("#155e75"), fill: rgb("#f2f8fa")),
    node((1, 0), [*Verificador del SO*\ Coteja paquete y\ huella `SHA-256`], name: <os>, width: 38mm),
    node((2, 0), [*Enrutador Interno*\ Lista blanca de rutas\ y validación URI], name: <router>, width: 40mm, stroke: 0.8pt + rgb("#14532d"), fill: rgb("#f3f9f5")),
    node((1, 1), [*Invocador Externo*\ Navegador o app\ con enlace HTTPS], name: <caller>, width: 38mm, stroke: 0.7pt + rgb("#475569"), fill: rgb("#f8fafc")),
    edge(<os>, <web>, "<->", label: text(size: 7pt)[TLS sin\ redirección], label-side: top, label-sep: 4pt),
    edge(<caller>, <os>, "->", label: text(size: 7pt)[Intent /\ NSUserActivity], label-side: right, label-sep: 4pt),
    edge(<os>, <router>, "->", label: text(size: 7pt)[Despacho\ verificado], label-side: top, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El defecto clásico en el manejo de enlaces profundos combina dos errores complementarios: declarar un `<intent-filter>` sin verificación criptográfica de dominio (`android:autoVerify="true"`) asociado a un esquema personalizado, y procesar los parámetros de consulta de la URI entrante sin una lista blanca de rutas ni validación de origen. Cuando una actividad marcada como `android:exported="true"` recibe parámetros como `redirect` o `target_url` y los reenvía directamente a un `WebView` o a un flujo interno de navegación, cualquier aplicación o sitio web externo puede inducir navegaciones no autorizadas o interceptar retornos de autenticación.

#code-block(
  lang: "xml",
  title: "AndroidManifest.xml — Antipatrón de esquema personalizado sin verificación",
  ```xml
  <activity
      android:name=".ui.DeepLinkActivity"
      android:exported="true">
      <!-- DEFECTO: esquema personalizado sin propiedad criptográfica del nombre -->
      <intent-filter>
          <action android:name="android.intent.action.VIEW" />
          <category android:name="android.intent.category.DEFAULT" />
          <category android:name="android.intent.category.BROWSABLE" />
          <data android:scheme="pukara" android:host="open" />
      </intent-filter>
      <!-- DEFECTO: filtro HTTPS sin android:autoVerify="true" ni prefijo acotado -->
      <intent-filter>
          <action android:name="android.intent.action.VIEW" />
          <category android:name="android.intent.category.DEFAULT" />
          <category android:name="android.intent.category.BROWSABLE" />
          <data android:scheme="https" android:host="app.pukara.edu.pe" />
      </intent-filter>
  </activity>
  ```,
)

#callout(kind: "cian", title: "Requisitos Criptográficos de Asociación de Dominio")[
  Para que Android e iOS validen los archivos `/.well-known/assetlinks.json` y `/.well-known/apple-app-site-association`, ambos recursos deben servirse estrictamente sobre `HTTPS` con un certificado válido, responder con código HTTP `200 OK` *sin redirecciones* (`301` / `302`), declarar la cabecera `Content-Type: application/json` y publicar únicamente las huellas `SHA-256` del certificado de firma de producción (o del servicio de firma gestionada de la tienda). Cualquier redirección en el dominio raíz invalida silenciosamente la verificación y degrada el enlace a un selector de aplicaciones ambiguo.
]

=== Verificación de Invariantes

La integridad de los enlaces profundos debe verificarse mediante pruebas de contrato automatizadas sobre tres artefactos: los documentos de asociación publicados en el dominio, el manifiesto de la aplicación y la función pura de validación de rutas URI. La siguiente suite en `pytest` verifica la validez estructural de `assetlinks.json`, el formato de `apple-app-site-association` y las reglas de confinamiento del enrutador de entrada.

#code-block(
  lang: "python",
  title: "test_deeplink_contracts.py — Verificación de enlaces verificados y enrutamiento",
  ```python
  import re
  from urllib.parse import urlparse, parse_qs

  SHA256_COLON_RE = re.compile(r"^([0-9A-F]{2}:){31}[0-9A-F]{2}$")
  SAFE_ORDER_ID_RE = re.compile(r"^[A-Z0-9]{8,24}$")
  ALLOWED_HOST = "app.pukara.edu.pe"
  ALLOWED_PREFIXES = ("/v1/recibos/", "/v1/perfil")


  def validate_assetlinks(doc: list[dict], expected_pkg: str) -> list[str]:
      errors: list[str] = []
      if not doc:
          return ["assetlinks.json no puede estar vacío"]
      for entry in doc:
          if "delegate_permission/common.handle_all_urls" not in entry.get("relation", []):
              errors.append("Falta relación delegate_permission/common.handle_all_urls")
          target = entry.get("target", {})
          if target.get("namespace") != "android_app":
              errors.append("namespace debe ser android_app")
          if target.get("package_name") != expected_pkg:
              errors.append("package_name no coincide con el paquete de producción")
          fps = target.get("sha256_cert_fingerprints", [])
          if not fps or not all(SHA256_COLON_RE.match(fp) for fp in fps):
              errors.append("Huella SHA-256 ausente o mal formada")
      return errors


  def validate_aasa(doc: dict, expected_app_id: str) -> list[str]:
      details = doc.get("applinks", {}).get("details", [])
      if not details:
          return ["apple-app-site-association sin entradas applinks.details"]
      errors: list[str] = []
      for item in details:
          if expected_app_id not in item.get("appIDs", []):
              errors.append("appIDs no incluye el identificador del equipo y paquete")
          components = item.get("components", [])
          if any(c.get("/") == "*" for c in components):
              errors.append("No se permite comodín global '*' en rutas Universal Links")
      return errors


  def route_verified_uri(raw_uri: str) -> str | None:
      parsed = urlparse(raw_uri)
      if parsed.scheme != "https" or parsed.hostname != ALLOWED_HOST:
          return None
      if ".." in parsed.path or "\\" in parsed.path or "%2e" in raw_uri.lower():
          return None
      if not any(parsed.path.startswith(p) for p in ALLOWED_PREFIXES):
          return None
      query = parse_qs(parsed.query, strict_parsing=False)
      if "redirect" in query or "next" in query:
          return None
      if parsed.path.startswith("/v1/recibos/"):
          receipt_id = parsed.path.removeprefix("/v1/recibos/")
          if not SAFE_ORDER_ID_RE.match(receipt_id):
              return None
      return parsed.path


  def test_domain_association_documents_are_strict():
      valid_assetlinks = [{
          "relation": ["delegate_permission/common.handle_all_urls"],
          "target": {
              "namespace": "android_app",
              "package_name": "pe.pukara.mobile",
              "sha256_cert_fingerprints": [
                  "A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90:"
                  "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00"
              ],
          },
      }]
      assert validate_assetlinks(valid_assetlinks, "pe.pukara.mobile") == []

      bad_aasa = {"applinks": {"details": [{"appIDs": ["TEAM123.pe.pukara.mobile"], "components": [{"/": "*"}]}]}}
      assert validate_aasa(bad_aasa, "TEAM123.pe.pukara.mobile") != []


  def test_router_blocks_untrusted_schemes_and_traversal():
      assert route_verified_uri("pukara://open?redirect=https://externo.invalid") is None
      assert route_verified_uri("https://app.pukara.edu.pe/v1/recibos/../admin") is None
      assert route_verified_uri("https://app.pukara.edu.pe/v1/perfil?next=https://otro.tld") is None
      assert route_verified_uri("https://app.pukara.edu.pe/v1/recibos/REC20260412") == "/v1/recibos/REC20260412"
  ```,
)

=== Remediación

La remediación suprime el esquema personalizado del manifiesto, activa `android:autoVerify="true"` sobre rutas HTTPS estrictamente delimitadas mediante `android:pathPrefix`, y centraliza el análisis de la URI entrante en un enrutador determinista que rechaza cualquier host, prefijo o parámetro fuera de la lista blanca.

#code-block(
  lang: "diff",
  title: "Parche defensivo — Verificación App Links y enrutador con lista blanca",
  ```diff
  --- a/android/app/src/main/AndroidManifest.xml
  +++ b/android/app/src/main/AndroidManifest.xml
  @@ -1,19 +1,14 @@
   <activity
       android:name=".ui.DeepLinkActivity"
       android:exported="true">
  -    <intent-filter>
  -        <action android:name="android.intent.action.VIEW" />
  -        <category android:name="android.intent.category.DEFAULT" />
  -        <category android:name="android.intent.category.BROWSABLE" />
  -        <data android:scheme="pukara" android:host="open" />
  -    </intent-filter>
  -    <intent-filter>
  +    <intent-filter android:autoVerify="true">
           <action android:name="android.intent.action.VIEW" />
           <category android:name="android.intent.category.DEFAULT" />
           <category android:name="android.intent.category.BROWSABLE" />
  -        <data android:scheme="https" android:host="app.pukara.edu.pe" />
  +        <data
  +            android:scheme="https"
  +            android:host="app.pukara.edu.pe"
  +            android:pathPrefix="/v1/recibos/" />
       </intent-filter>
   </activity>
  --- a/android/app/src/main/java/pe/pukara/mobile/routing/DeepLinkRouter.kt
  +++ b/android/app/src/main/java/pe/pukara/mobile/routing/DeepLinkRouter.kt
  @@ -1,9 +1,22 @@
   package pe.pukara.mobile.routing
   
   import android.net.Uri
   
   object DeepLinkRouter {
  +    private const val TRUSTED_HOST = "app.pukara.edu.pe"
  +    private val RECEIPT_ID_REGEX = Regex("^[A-Z0-9]{8,24}$")
  +
       fun resolveDestination(uri: Uri): Route {
  -        val next = uri.getQueryParameter("redirect")
  -        if (next != null) return Route.ExternalWeb(next)
  -        return Route.GenericPath(uri.path.orEmpty())
  +        if (uri.scheme != "https" || uri.host != TRUSTED_HOST) {
  +            return Route.Rejected
  +        }
  +        val segments = uri.pathSegments
  +        if (segments.size == 3 && segments[0] == "v1" && segments[1] == "recibos") {
  +            val receiptId = segments[2]
  +            if (RECEIPT_ID_REGEX.matches(receiptId)) {
  +                return Route.ReceiptDetail(receiptId)
  +            }
  +        }
  +        return Route.Rejected
       }
   }
  ```,
)

== Fijación de Certificados en Transporte Móvil

=== Fundamento Teórico

El protocolo *TLS 1.3* protege la confidencialidad e integridad del canal entre la aplicación móvil y la pasarela API, apoyándose en la infraestructura de clave pública (*PKI*) basada en certificados `X.509`. En el modelo PKI estándar, el sistema operativo móvil confía por defecto en más de un centenar de autoridades certificadoras (*CA*) raíz distribuidas globalmente. Si cualquiera de esas autoridades emitiera un certificado erróneo para el dominio de la organización, o si el usuario fuera persuadido para instalar una CA adicional en el almacén de certificados de usuario, una validación TLS genérica aceptaría el canal intermediado sin alertar a la aplicación.

Conforme a `MASVS-NETWORK`, la defensa en profundidad para aplicaciones de alto valor —como banca digital, identidad electrónica o salud— incorpora *fijación declarativa de certificados* (*certificate pinning*). La práctica de ingeniería recomendada no fija el certificado hoja completo (que cambia en cada renovación periódica), sino el resumen criptográfico `SHA-256` en formato Base64 de la estructura `SPKI` (*Subject Public Key Info*), es decir, la llave pública y los parámetros del algoritmo del certificado servidor o de su autoridad intermedia dedicada. Al fijar el digest `SPKI`, el servidor puede renovar el certificado manteniendo la misma llave o rotar progresivamente hacia una llave de respaldo previamente desplegada en el cliente.

=== Fronteras de Confianza

La fijación de certificados introduce un compromiso operativo crítico entre *seguridad de transporte* y *disponibilidad del servicio*. Si una aplicación móvil fija exclusivamente una llave activa y la organización se ve obligada a revocar dicha llave ante un incidente de infraestructura, todas las versiones instaladas en campo quedarán incomunicadas hasta que los usuarios actualicen el binario desde las tiendas oficiales. Por esta razón, el diseño defensivo impone dos invariantes inseparables en la configuración de red:

- *Llave de respaldo obligatoria* (*backup pin*): todo conjunto `pin-set` debe incluir al menos un digest `SPKI` activo y al menos un digest `SPKI` correspondiente a un par de llaves de respaldo generado fuera de línea y custodiado en un *HSM*, listo para activarse inmediatamente en caso de rotación de emergencia.
- *Ventana explícita de expiración*: el atributo `expiration` delimita la vigencia del anclaje en versiones antiguas de la aplicación; superada esa fecha, la plataforma revierte controladamente a la validación TLS estándar del almacén de sistema, evitando bloqueos permanentes de dispositivos rezagados mientras mantiene el requisito estricto de `TLS` sin tráfico en texto claro.

#diagram-frame(caption: [Validación TLS declarativa con anclaje de digests SPKI primario, respaldo y ventana de expiración.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#9a3412"),
    node-fill: rgb("#fcf6f3"),
    node-corner-radius: 3pt,
    node((0, 0), [*Cliente Móvil*\ Pila TLS + política\ `network_security_config`], name: <cli>, width: 42mm),
    node((1, 0), [*Verificador SPKI*\ Cadena `X.509` + hash\ `SHA-256(SPKI)`], name: <ver>, width: 40mm, stroke: 0.9pt + rgb("#1e3a8a"), fill: rgb("#f3f6fb")),
    node((2, 0), [*Pasarela API*\ Certificado TLS 1.3\ `api.pukara.edu.pe`], name: <srv>, width: 38mm, stroke: 0.8pt + rgb("#155e75"), fill: rgb("#f2f8fa")),
    node((1, 1), [*Conjunto de Pines*\ Primario + Respaldo\ + fecha `expiration`], name: <pins>, width: 40mm, stroke: 0.7pt + rgb("#14532d"), fill: rgb("#f3f9f5")),
    edge(<cli>, <ver>, "->", label: text(size: 7pt)[Negociación\ TLS], label-side: top, label-sep: 4pt),
    edge(<ver>, <srv>, "<->", label: text(size: 7pt)[Cadena\ X.509], label-side: top, label-sep: 4pt),
    edge(<ver>, <pins>, "<->", label: text(size: 7pt)[Cotejo\ de digest], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

Las configuraciones defectuosas de red en aplicaciones móviles suelen manifestarse de dos modos opuestos: por exceso de permisividad —habilitar tráfico HTTP en texto claro (`cleartextTrafficPermitted="true"`) o aceptar certificados instalados por el usuario (`<certificates src="user" />`) en compilaciones de producción— o por rigidez frágil, al fijar un único pin sin respaldo ni fecha de expiración.

#code-block(
  lang: "xml",
  title: "network_security_config.xml — Antipatrón permisivo y sin respaldo",
  ```xml
  <?xml version="1.0" encoding="utf-8"?>
  <network-security-config>
      <!-- DEFECTO 1: permite tráfico sin cifrar y confía en CAs de usuario en release -->
      <base-config cleartextTrafficPermitted="true">
          <trust-anchors>
              <certificates src="system" />
              <certificates src="user" />
          </trust-anchors>
      </base-config>
      <!-- DEFECTO 2: un solo pin sin llave de respaldo ni política de expiración -->
      <domain-config>
          <domain includeSubdomains="false">api.pukara.edu.pe</domain>
          <pin-set>
              <pin digest="SHA-256">47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=</pin>
          </pin-set>
      </domain-config>
  </network-security-config>
  ```,
)

#callout(kind: "azul", title: "Ingeniería de Rotación Segura de Pines SPKI")[
  En Android (`network_security_config.xml`) e iOS (`NSPinnedDomains` dentro de `Info.plist` bajo *App Transport Security*), el anclaje debe apuntar siempre a digests `SHA-256` de la estructura `SPKI` y nunca a huellas de certificados hoja efímeros. La inclusión de una llave de respaldo custodiada fuera de línea y de una fecha `expiration` alineada con el ciclo de actualización de la tienda garantiza continuidad operativa cuando sea necesario sustituir la infraestructura TLS.
]

=== Verificación de Invariantes

La validación automatizada del manifiesto de seguridad de red impide que configuraciones de depuración lleguen a producción y verifica los requisitos mínimos de redundancia criptográfica.

#code-block(
  lang: "python",
  title: "test_network_pinning.py — Auditoría declarativa de network_security_config.xml",
  ```python
  import base64
  from datetime import date
  import xml.etree.ElementTree as ET


  def audit_network_security_config(xml_text: str, today: date) -> list[str]:
      errors: list[str] = []
      root = ET.fromstring(xml_text)

      base = root.find("base-config")
      if base is None or base.attrib.get("cleartextTrafficPermitted") != "false":
          errors.append("base-config debe fijar cleartextTrafficPermitted='false'")
      if any(c.attrib.get("src") == "user" for c in root.findall(".//base-config//certificates")):
          errors.append("No se permite confiar en certificados 'user' en producción")

      pin_set = root.find(".//domain-config/pin-set")
      if pin_set is None:
          return errors + ["Falta <pin-set> para el dominio de la pasarela"]

      exp_raw = pin_set.attrib.get("expiration")
      if not exp_raw:
          errors.append("El elemento <pin-set> debe declarar atributo expiration")
      elif date.fromisoformat(exp_raw) <= today:
          errors.append("La fecha expiration del <pin-set> ya venció")

      pins = {p.text.strip() for p in pin_set.findall("pin") if p.attrib.get("digest") == "SHA-256" and p.text}
      if len(pins) < 2:
          errors.append("Se requieren al menos dos pines SHA-256 distintos (primario y respaldo)")
      for digest in pins:
          if len(base64.b64decode(digest)) != 32:
              errors.append("Digest SPKI SHA-256 con longitud inválida")
      return errors


  def test_pinning_policy_enforces_backup_and_no_cleartext():
      hardened = """
      <network-security-config>
        <base-config cleartextTrafficPermitted="false">
          <trust-anchors><certificates src="system" /></trust-anchors>
        </base-config>
        <domain-config cleartextTrafficPermitted="false">
          <domain includeSubdomains="false">api.pukara.edu.pe</domain>
          <pin-set expiration="2027-06-30">
            <pin digest="SHA-256">47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=</pin>
            <pin digest="SHA-256">8f9h2K3mL4pQ6rS7tU8vW9xY0zA1bC2dE3fG4hI5jK0=</pin>
          </pin-set>
        </domain-config>
      </network-security-config>
      """
      assert audit_network_security_config(hardened, date(2026, 12, 17)) == []
  ```,
)

=== Remediación

El parche bloquea todo tráfico en texto claro, restringe los anclajes de confianza al almacén del sistema en compilaciones de producción y configura un conjunto `pin-set` dual con fecha de expiración controlada.

#code-block(
  lang: "diff",
  title: "Parche defensivo — Anclaje SPKI dual y bloqueo de texto claro",
  ```diff
  --- a/android/app/src/main/res/xml/network_security_config.xml
  +++ b/android/app/src/main/res/xml/network_security_config.xml
  @@ -1,16 +1,16 @@
   <?xml version="1.0" encoding="utf-8"?>
   <network-security-config>
  -    <base-config cleartextTrafficPermitted="true">
  +    <base-config cleartextTrafficPermitted="false">
           <trust-anchors>
               <certificates src="system" />
  -            <certificates src="user" />
           </trust-anchors>
       </base-config>
  -    <domain-config>
  +    <domain-config cleartextTrafficPermitted="false">
           <domain includeSubdomains="false">api.pukara.edu.pe</domain>
  -        <pin-set>
  +        <pin-set expiration="2027-06-30">
               <pin digest="SHA-256">47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=</pin>
  +            <pin digest="SHA-256">8f9h2K3mL4pQ6rS7tU8vW9xY0zA1bC2dE3fG4hI5jK0=</pin>
           </pin-set>
       </domain-config>
   </network-security-config>
  ```,
)

== Endurecimiento de Pasarelas Móviles

=== Fundamento Teórico

Conforme a *RFC 8252* (*OAuth 2.0 for Native Apps*) y `MASVS-AUTH`, toda aplicación móvil instalada en dispositivos de usuarios finales es un *cliente público*: no puede custodiar de forma confidencial un `client_secret` estático incrustado en el binario. Para proteger el intercambio del código de autorización frente a interceptaciones locales, la pasarela de identidad debe exigir obligatoriamente *PKCE* (*Proof Key for Code Exchange*, RFC 7636) con transformación `S256`: el cliente genera un secreto efímero `code_verifier`, envía su resumen `BASE64URL(SHA256(code_verifier))` durante la autorización y demuestra su posesión al canjear el código en el punto final de tokens.

Una vez emitida la sesión, el uso de *tokens de acceso de vida corta* combinados con *rotación de tokens de refresco con detección de reutilización* acota el impacto de una filtración accidental. Cada renovación invalida el `refresh_token` anterior dentro de una *familia de sesión* y emite un sucesor único. Si la pasarela recibe nuevamente un `refresh_token` previamente consumido, interpreta el evento como posible compromiso concurrente y revoca inmediatamente toda la familia de tokens asociada, obligando a una reautenticación limpia.

=== Fronteras de Confianza

Como capa complementaria definida en `MASVS-RESILIENCE`, las plataformas modernas ofrecen servicios de *atestación de integridad*: *Google Play Integrity API* en Android y *Apple App Attest* en iOS. El principio arquitectónico crítico exige que la verificación del artefacto de atestación ocurra *exclusivamente en el servidor* y vinculada a un `nonce` criptográfico de un solo uso emitido previamente por la pasarela. El servidor comprueba la firma de la plataforma, el identificador exacto del paquete, la frescura temporal del veredicto y la correspondencia del `nonce`, rechazando cualquier cabecera autodeclarada por el cliente.

#diagram-frame(caption: [Arquitectura defensiva de pasarela móvil con PKCE S256, rotación de familias de tokens y atestación verificada en servidor.])[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#9a3412"),
    node-fill: rgb("#fcf6f3"),
    node-corner-radius: 3pt,
    node((0, 0), [*Cliente Móvil*\ `PKCE` (`code_verifier`)\ + Token de atestación], name: <mob>, width: 40mm),
    node((1, 0), [*Pasarela API*\ Valida `S256`, familia\ de tokens y `nonce`], name: <gw>, width: 42mm, stroke: 0.9pt + rgb("#1e3a8a"), fill: rgb("#f3f6fb")),
    node((2, 0), [*Servicio de Integridad*\ Play Integrity y\ Apple App Attest], name: <att>, width: 38mm, stroke: 0.8pt + rgb("#14532d"), fill: rgb("#f3f9f5")),
    node((1, 1), [*Almacén de Sesiones*\ Familias de `refresh`\ con revocación atómica], name: <store>, width: 42mm, stroke: 0.7pt + rgb("#475569"), fill: rgb("#f8fafc")),
    edge(<mob>, <gw>, "<->", label: text(size: 7pt)[TLS + `PKCE`], label-side: top, label-sep: 4pt),
    edge(<gw>, <att>, "<->", label: text(size: 7pt)[Verificar\ firma], label-side: top, label-sep: 4pt),
    edge(<gw>, <store>, "<->", label: text(size: 7pt)[Rotar /\ revocar], label-side: right, label-sep: 4pt),
  )
]

=== Diagnóstico del Defecto

El siguiente fragmento ilustra tres defectos críticos frecuentes en pasarelas móviles: omite validar `code_verifier` frente al `code_challenge` registrado, permite reutilizar indefinidamente el mismo `refresh_token` sin rotación ni revocación de familia, y confía en una cabecera HTTP autodeclarada (`X-App-Integrity`) que cualquier cliente puede fijar arbitrariamente.

#code-block(
  lang: "python",
  title: "mobile_gateway.py — Antipatrón de pasarela sin PKCE ni verificación de atestación",
  ```python
  class InsecureMobileGateway:
      def __init__(self, auth_codes: dict, refresh_sessions: dict):
          self.auth_codes = auth_codes
          self.refresh_sessions = refresh_sessions

      def exchange_code(self, code: str, headers: dict) -> dict:
          # DEFECTO 1: confía en cabecera autodeclarada sin verificar atestación en servidor
          if headers.get("X-App-Integrity") != "ok":
              raise PermissionError("Integridad no declarada")
          # DEFECTO 2: no valida PKCE (code_verifier contra code_challenge S256)
          record = self.auth_codes.pop(code)
          return {"access_token": f"atk-{record['sub']}", "refresh_token": record["refresh"]}

      def rotate_refresh(self, refresh_token: str) -> dict:
          # DEFECTO 3: reutiliza el mismo refresh_token sin rotación ni detección de reuso
          session = self.refresh_sessions[refresh_token]
          return {"access_token": f"atk-{session['sub']}", "refresh_token": refresh_token}
  ```,
)

#callout(kind: "verde", title: "Atestación de Integridad como Señal Graduada de Riesgo")[
  Los veredictos de *Play Integrity API* y *Apple App Attest* deben evaluarse como señales complementarias de riesgo dentro de una política graduada —por ejemplo, solicitando verificación adicional en operaciones financieras— y nunca como sustituto de la autenticación fuerte ni del control de acceso por recurso. Esta aproximación reduce el impacto de falsos positivos en dispositivos legítimos con conectividad intermitente mientras mantiene la autoridad decisoria en el servidor.
]

=== Verificación de Invariantes

La suite de contratos de la pasarela verifica el cumplimiento simultáneo de las tres invariantes: vinculación criptográfica `PKCE` (`S256`), revocación atómica de la familia de sesión ante la reutilización de un `refresh_token` ya rotado, y validación en servidor de `nonce`, paquete y frescura del veredicto de atestación.

#code-block(
  lang: "python",
  title: "test_mobile_gateway.py — Pruebas defensivas de PKCE, rotación y atestación",
  ```python
  import base64
  import hashlib
  import hmac
  import secrets
  from dataclasses import dataclass, field


  def pkce_s256(verifier: str) -> str:
      digest = hashlib.sha256(verifier.encode("ascii")).digest()
      return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


  @dataclass
  class SessionFamily:
      subject: str
      active_token: str
      used_tokens: set[str] = field(default_factory=set)
      revoked: bool = False


  def verify_attestation(verdict: dict, expected_nonce: str, expected_pkg: str, now_ts: int) -> bool:
      if not verdict.get("signature_valid", False):
          return False
      if verdict.get("package_name") != expected_pkg:
          return False
      if not hmac.compare_digest(verdict.get("nonce", ""), expected_nonce):
          return False
      age_seconds = now_ts - int(verdict.get("timestamp", 0))
      return 0 <= age_seconds <= 120 and verdict.get("device_integrity") == "MEETS_DEVICE_INTEGRITY"


  def rotate_family_token(family: SessionFamily, presented_token: str) -> str:
      if family.revoked or presented_token in family.used_tokens:
          family.revoked = True
          raise PermissionError("Reutilización detectada: familia de sesión revocada")
      if not hmac.compare_digest(family.active_token, presented_token):
          raise PermissionError("Token de refresco inválido")
      family.used_tokens.add(presented_token)
      family.active_token = secrets.token_urlsafe(32)
      return family.active_token


  def test_pkce_and_attestation_invariants():
      verifier = "v_9f8e7d6c5b4a32109876543210fedcba9876543210"
      challenge = pkce_s256(verifier)
      assert hmac.compare_digest(pkce_s256(verifier), challenge)
      assert not hmac.compare_digest(pkce_s256("verifier-incorrecto"), challenge)

      good_verdict = {
          "signature_valid": True,
          "package_name": "pe.pukara.mobile",
          "nonce": "nonce-unico-01",
          "timestamp": 1_700_000_050,
          "device_integrity": "MEETS_DEVICE_INTEGRITY",
      }
      assert verify_attestation(good_verdict, "nonce-unico-01", "pe.pukara.mobile", 1_700_000_100)
      assert not verify_attestation(good_verdict, "otro-nonce", "pe.pukara.mobile", 1_700_000_100)


  def test_refresh_token_reuse_revokes_entire_family():
      family = SessionFamily(subject="usr-42", active_token="rt-inicial")
      rotated = rotate_family_token(family, "rt-inicial")
      assert rotated != "rt-inicial"
      try:
          rotate_family_token(family, "rt-inicial")
          assert False, "Debió revocar la familia por reutilización"
      except PermissionError:
          assert family.revoked is True
  ```,
)

=== Remediación

El parche definitivo reemplaza la verificación por cabecera con la validación criptográfica del veredicto de atestación vinculado a un `nonce` de un solo uso, exige la prueba `PKCE` (`S256`) comparada en tiempo constante mediante `hmac.compare_digest` e implementa la rotación estricta de tokens de refresco con revocación inmediata de la familia ante cualquier intento de reutilización.

#code-block(
  lang: "diff",
  title: "Parche defensivo — PKCE S256, rotación con revocación y atestación en servidor",
  ```diff
  --- a/backend/gateway/mobile_gateway.py
  +++ b/backend/gateway/mobile_gateway.py
  @@ -1,17 +1,41 @@
  +import base64
  +import hashlib
  +import hmac
  +import secrets
  +
  -class InsecureMobileGateway:
  +class SecureMobileGateway:
  -    def __init__(self, auth_codes: dict, refresh_sessions: dict):
  +    def __init__(self, auth_codes: dict, families: dict, attestation_verifier):
           self.auth_codes = auth_codes
  -        self.refresh_sessions = refresh_sessions
  +        self.families = families
  +        self.attestation_verifier = attestation_verifier
   
  -    def exchange_code(self, code: str, headers: dict) -> dict:
  -        if headers.get("X-App-Integrity") != "ok":
  -            raise PermissionError("Integridad no declarada")
  -        record = self.auth_codes.pop(code)
  -        return {"access_token": f"atk-{record['sub']}", "refresh_token": record["refresh"]}
  +    def exchange_code(self, code: str, code_verifier: str, attestation_token: str, nonce: str) -> dict:
  +        if not self.attestation_verifier.verify(attestation_token, expected_nonce=nonce):
  +            raise PermissionError("Veredicto de atestación inválido o expirado")
  +        record = self.auth_codes.pop(code)
  +        computed = base64.urlsafe_b64encode(
  +            hashlib.sha256(code_verifier.encode("ascii")).digest()
  +        ).rstrip(b"=").decode("ascii")
  +        if not hmac.compare_digest(computed, record["code_challenge"]):
  +            raise PermissionError("Fallo de verificación PKCE S256")
  +        refresh_token = secrets.token_urlsafe(32)
  +        self.families[record["family_id"]] = {
  +            "sub": record["sub"],
  +            "active": refresh_token,
  +            "used": set(),
  +            "revoked": False,
  +        }
  +        return {"access_token": f"atk-{record['sub']}", "refresh_token": refresh_token}
   
  -    def rotate_refresh(self, refresh_token: str) -> dict:
  -        session = self.refresh_sessions[refresh_token]
  -        return {"access_token": f"atk-{session['sub']}", "refresh_token": refresh_token}
  +    def rotate_refresh(self, family_id: str, refresh_token: str) -> dict:
  +        family = self.families[family_id]
  +        if family["revoked"] or refresh_token in family["used"]:
  +            family["revoked"] = True
  +            raise PermissionError("Reutilización detectada: sesión revocada")
  +        if not hmac.compare_digest(family["active"], refresh_token):
  +            raise PermissionError("Token de refresco desconocido")
  +        family["used"].add(refresh_token)
  +        new_refresh = secrets.token_urlsafe(32)
  +        family["active"] = new_refresh
  +        return {"access_token": f"atk-{family['sub']}", "refresh_token": new_refresh}
  ```,
)
