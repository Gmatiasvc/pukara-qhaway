# Temario Maestro Consolidado de **Pukara Qhaway** (`SYLLABUS.md`)

**Autor:** Gerardo M. Venegas  
**Edición:** 3 Libros Impresos A4 · 19 Capítulos · 92 Módulos Técnicos

Este documento consolida la estructura definitiva de **Pukara Qhaway** (*Vigilancia y Auditoría de la Fortaleza*). Reúne la arquitectura de ciberseguridad ofensiva, análisis de causas raíz, modelos matemáticos formales y remediación defensiva distribuida en **3 libros equilibrados (~125–140 páginas A4 cada uno)**.

---

## Organización Definitiva en 3 Libros

| Libro | Archivo Maestro | PDF Compilado | Capítulos | Quechua en Portada | Págs. A4 |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **Pukara Qhaway I** | `book/libro-01.typ` | `book/pukara-qhaway-I.pdf` | I – VI | `MASK'AY · RIKCH'AY · PAKAY · CHIMPUY · KICHAY · CH'UYA` | 139 |
| **Pukara Qhaway II** | `book/libro-02.typ` | `book/pukara-qhaway-II.pdf` | VII – XII | `YAYKUY · CHASKI · LLANTHU · APAYCHAY · WAQAYCHAY · K'USKIKUY` | 124 |
| **Pukara Qhaway III** | `book/libro-03.typ` | `book/pukara-qhaway-III.pdf` | XIII – XIX | `UKHUPI · PUKARA · PURIY · T'INKIY · PHUYU · QHAWARIY · AMACHAY` | 138 |

---

## Catálogo de los 19 Capítulos

### Pukara Qhaway I — *Ciberseguridad Ofensiva I*
1. **Capítulo I — Superficie de Exposición** (*Mask'ay*, `book/chapters/cap-01-maskay.typ`): Teoría de la superficie de exposición, aislamiento de servicios de transporte, confinamiento de anfitriones virtuales, empaquetado seguro en cliente, proyección mínima en contratos API, gobernanza DNS/Git y verificación continua.
2. **Capítulo II — Autenticación Criptográfica** (*Rikch'ay*, `book/chapters/cap-02-rikchay.typ`): Teoría de la información aplicada, almacenamiento seguro de credenciales, derivación resistente a memoria (`Argon2id`) y tiempo constante, validación estricta JWT, gestión JWKS, entropía de sesiones y cifrado autenticado AEAD.
3. **Capítulo III — Integridad Criptográfica** (*Pakay*, `book/chapters/cap-03-pakay.typ`): Principios de custodia criptográfica, extensión de longitud Merkle-Damgård frente a HMAC, unicidad de nonces en `AES-GCM` y `ECDSA`, cifrado por sobres mediante KMS y rotación continua de credenciales.
4. **Capítulo IV — Infraestructura de Clave Pública** (*Chimpuy*, `book/chapters/cap-04-chimpuy.typ`): Arquitectura de confianza en transporte, validación de cadenas X.509, revocación en línea (`OCSP Stapling` / `CRL`), negociación segura TLS 1.3 (`ECDHE` / `HSTS`) y autoridades certificadoras internas.
5. **Capítulo V — Control de Acceso** (*Kichay*, `book/chapters/cap-05-kichay.typ`): Modelos formales de autorización, autorización a nivel de objeto (BOLA/UUIDv4), autorización funcional y DTOs, consistencia transaccional ante concurrencia, OAuth 2.0 + PKCE, flujos de negocio, SAML/LDAP y Kerberos.
6. **Capítulo VI — Inyección en Motores de Datos** (*Ch'uya*, `book/chapters/cap-06-chuya.typ`): Fronteras sintácticas en consultas, consultas parametrizadas SQL, aislamiento de errores, invariancia observacional, mitigación de canales temporales, tipado estricto en bases documentales, acotación de complejidad en GraphQL y seguridad en WebSockets/gRPC.

### Pukara Qhaway II — *Ciberseguridad Ofensiva II*
7. **Capítulo VII — Fronteras de Ejecución en Servidor** (*Yaykuy*, `book/chapters/cap-07-yaykuy.typ`): Ejecución aislada de subprocesos, canonicalización de rutas en disco, validación de archivos cargados, filtrado de solicitudes salientes (SSRF), confinamiento en motores de plantillas, deserialización declarativa y consistencia de enmarcado HTTP.
8. **Capítulo VIII — Sistemas Distribuidos Asíncronos** (*Chaski*, `book/chapters/cap-08-chaski.typ`): Aislamiento en brókers de mensajería (Kafka/RabbitMQ), integridad temporal e idempotencia en webhooks, complejidad exponencial en expresiones regulares (ReDoS/RE2) y agotamiento por descompresión y colisiones (`SipHash`).
9. **Capítulo IX — Aislamiento en el Navegador** (*Llanthu*, `book/chapters/cap-09-llanthu.typ`): Arquitectura de aislamiento SOP, codificación contextual en renderizado, confinamiento del DOM mediante CSP estricta, integridad de peticiones entre sitios (CSRF/`SameSite`), gobierno CORS e integridad de prototipos en ECMAScript.
10. **Capítulo X — Seguridad en Plataformas Móviles** (*Apaychay*, `book/chapters/cap-10-apaychay.typ`): Modelo de confianza OWASP MASVS, resguardo criptográfico en hardware (`Keystore`/`Keychain`), confinamiento de enlaces profundos, fijación de certificados `SPKI` y endurecimiento de pasarelas móviles.
11. **Capítulo XI — Ingeniería de Privacidad** (*Waqaychay*, `book/chapters/cap-11-waqaychay.typ`): Protección de datos, cifrado selectivo a nivel de campo con índices ciegos HMAC, anonimización formal ($k$-anonimato y privacidad diferencial $\epsilon$-DP), saneamiento en tuberías analíticas e integridad en conjuntos de entrenamiento.
12. **Capítulo XII — Descubrimiento de Vulnerabilidades** (*K'uskikuy*, `book/chapters/cap-12-kuskikuy.typ`): Verificación automatizada, análisis estático de flujo de datos con Semgrep, fuzzing guiado por cobertura, integridad de la pila en memoria, endurecimiento de binarios ELF y seguridad en sistemas con agentes LLM.

### Pukara Qhaway III — *Ciberseguridad Ofensiva III*
13. **Capítulo XIII — Integridad del Montículo Dinámico** (*Ukhupi*, `book/chapters/cap-13-ukhupi.typ`): Arquitectura del montículo (`glibc`/`tcache`/`safe-linking`), ciclo de vida en asignadores dinámicos (UAF), prevención de liberaciones duplicadas, desbordamientos enteros en dimensionamiento (`ckd_mul`) e inspección estática de binarios compilados.
14. **Capítulo XIV — Seguridad en el Núcleo Linux** (*Pukara*, `book/chapters/cap-14-pukara.typ`): Modelo de privilegios POSIX y enlazado dinámico, gobierno de elevación (`sudoers`/`cron`), particionamiento con *Linux Capabilities*, aislamiento del daemon de contenedores y endurecimiento de servicios de datos.
15. **Capítulo XV — Segmentación y Tránsito en Red** (*Puriy*, `book/chapters/cap-15-puriy.typ`): Microsegmentación y control de bastiones, confidencialidad en tránsito interno (mTLS/DAI), normalización canónica frente a filtros WAF, integridad de mecanismos de arranque Linux y detección estadística de tráfico periódico con *jitter*.
16. **Capítulo XVI — Protocolos de Red Perimetrales** (*T'inkiy*, `book/chapters/cap-16-tinkiy.typ`): Autenticación criptográfica en resolución DNS (`DNSSEC`/`DoT`/`DoH`), túneles criptográficos con WireGuard (`Noise_IK`), control de acceso en capa de enlace (`VLAN`/`IEEE 802.1X`) y seguridad inalámbrica empresarial (`WPA3-SAE`).
17. **Capítulo XVII — Infraestructura Nativa de Nube** (*Phuyu*, `book/chapters/cap-17-phuyu.typ`): Control de identidad IAM y metadatos `IMDSv2`, endurecimiento del plano Kubernetes (`RBAC`/`PodSecurity`), seguridad en tuberías CI/CD con OIDC e integridad de la cadena de suministro.
18. **Capítulo XVIII — Forense Digital e Instrumentación** (*Qhawariy*, `book/chapters/cap-18-qhawariy.typ`): Principios de evidencia digital, adquisición forense en memoria volátil (`procfs`), reconstrucción cronológica `MACB`, observabilidad en el kernel mediante `eBPF` y clasificación de artefactos con reglas `YARA`.
19. **Capítulo XIX — Arquitectura Defensiva Integral** (*Amachay*, `book/chapters/cap-19-amachay.typ`): Defensa en profundidad y STRIDE, arquitectura endurecida en FastAPI, endurecimiento de contenedores CIS, ingeniería de telemetría/detección y estudio de caso integrador (*Capstone Pukara*).
