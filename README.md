# Pukara Qhaway

*Vigilancia y Auditoría de la Fortaleza* — Plataforma integral de aprendizaje de ciberseguridad ofensiva y defensiva compuesta por tres libros técnicos compilados en Typst, 92 laboratorios locales aislados en Docker y un panel web de control.

**Autor:** Gerardo M. Venegas  
**Alcance:** 3 Libros (PDF A4) · 19 Capítulos · 92 Laboratorios Docker · Panel Web de Orquestación

---

## Arquitectura del Repositorio

```text
pukara-qhaway/
├── book/                  # Fuentes Typst, capítulos y PDFs compilados (I, II y III)
│   ├── chapters/          # 19 capítulos (cap-01-maskay.typ .. cap-19-amachay.typ)
│   ├── styles/            # Plantillas editoriales Typst
│   ├── libro-01.typ       # Fuente maestra — Pukara Qhaway I
│   ├── libro-02.typ       # Fuente maestra — Pukara Qhaway II
│   ├── libro-03.typ       # Fuente maestra — Pukara Qhaway III
│   └── pukara-qhaway-*.pdf
├── labs/                  # 92 laboratorios aislados (lab-01 .. lab-92)
├── portal/                # Panel web de control, despliegue Docker y verificación de flags
│   ├── engine.py          # Descubrimiento de catálogo, flags dinámicas y orquestación
│   ├── server.py          # Servidor HTTP del panel (puerto 8090)
│   ├── static/            # Interfaz web y fuentes autoalojadas
│   └── tests/             # Pruebas unitarias del panel
├── docs/
│   ├── SYLLABUS.md        # Temario maestro consolidado de los 3 libros
│   └── DEPLOYMENT.md      # Guía de despliegue en servidor LAN con Docker y UFW
└── scripts/
    └── start-portal.sh    # Script de arranque rápido del panel web
```

---

## Libros Técnicos (`book/`)

Los tres volúmenes están redactados en Typst con diagramas vectoriales (`fletcher`), análisis formal de causas raíz y remediación defensiva:

| Libro | Archivo Maestro | PDF Compilado | Capítulos | Ejes Temáticos (Quechua) | Págs. A4 |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **Pukara Qhaway I** | [`book/libro-01.typ`](book/libro-01.typ) | [`book/pukara-qhaway-I.pdf`](book/pukara-qhaway-I.pdf) | I – VI | `MASK'AY · RIKCH'AY · PAKAY · CHIMPUY · KICHAY · CH'UYA` | 139 |
| **Pukara Qhaway II** | [`book/libro-02.typ`](book/libro-02.typ) | [`book/pukara-qhaway-II.pdf`](book/pukara-qhaway-II.pdf) | VII – XII | `YAYKUY · CHASKI · LLANTHU · APAYCHAY · WAQAYCHAY · K'USKIKUY` | 124 |
| **Pukara Qhaway III** | [`book/libro-03.typ`](book/libro-03.typ) | [`book/pukara-qhaway-III.pdf`](book/pukara-qhaway-III.pdf) | XIII – XIX | `UKHUPI · PUKARA · PURIY · T'INKIY · PHUYU · QHAWARIY · AMACHAY` | 138 |

Consulta el índice detallado de capítulos y módulos en [`docs/SYLLABUS.md`](docs/SYLLABUS.md).

### Recompilar los PDFs

Requiere [`typst`](https://typst.app/) y la familia tipográfica **Fira** (`Fira Sans`, `Fira Code`, `Fira Math`).

```bash
typst compile book/libro-01.typ book/pukara-qhaway-I.pdf
typst compile book/libro-02.typ book/pukara-qhaway-II.pdf
typst compile book/libro-03.typ book/pukara-qhaway-III.pdf
```

---

## Laboratorios Aislados (`labs/`)

Cada uno de los **92 laboratorios** (`lab-01` a `lab-92`) corresponde a un módulo técnico del temario e incluye:

* `lab.json`: metadatos, escenario operativo, alcance, pistas y resumen de remediación.
* `docker-compose.yml`: despliegue de línea base (configuración vulnerable).
* `docker-compose.patched.yml`: despliegue endurecido aplicando el parche defensivo.
* `patch/remediation.diff`: diferencias entre la implementación base y la remediada.
* `verify/test_lab.py`: pruebas automatizadas de comportamiento nominal y controles defensivos.
* `README.md`: instrucciones específicas de uso del laboratorio.

Los laboratorios de los capítulos V–XIX (`lab-20` a `lab-92`) están implementados con la biblioteca estándar de Python 3.12 sin dependencias externas ni acceso a red exterior.

### Distribución de Puertos

* `lab-01` a `lab-89`: puertos `8001`–`8089` (`lab-01` utiliza además `9101`).
* `lab-90` a `lab-92`: puertos `8091`–`8093`.
* **Puerto `8090`:** reservado para el panel web de control (`portal/`).

### Ejecución Manual de un Laboratorio

```bash
cd labs/lab-20-object-level-authz

# Levantar versión base
LAB_BIND_IP=127.0.0.1 docker compose up -d --build

# Levantar versión parcheada
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build

# Ejecutar pruebas automatizadas offline
python3 verify/test_lab.py

# Detener y limpiar recursos
docker compose down -v --remove-orphans
```

---

## Panel Web de Control (`portal/`)

El panel permite explorar los 92 laboratorios por libro y capítulo, consultar briefings y pistas, desplegar o detener contenedores en red local privada con flags dinámicas y validar la flag encontrada.

```bash
./scripts/start-portal.sh
```

Por defecto queda disponible en `http://127.0.0.1:8090`. Puedes ajustar la IP de enlace (solo loopback o IPv4 privada RFC 1918) y el puerto mediante variables de entorno:

```bash
PORTAL_BIND_IP=192.168.1.50 PORTAL_PORT=8090 ./scripts/start-portal.sh
```

Para despliegue en un servidor dedicado dentro de tu red local (LAN) con Docker y reglas de firewall UFW, sigue la guía en [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).

---

## Pruebas y Validación

```bash
# Pruebas unitarias del panel de control
python3 -m unittest discover -s portal/tests -v

# Validación de sintaxis de Docker Compose para un laboratorio
docker compose -f labs/lab-19-internal-ca/docker-compose.yml config --quiet
docker compose -f labs/lab-19-internal-ca/docker-compose.patched.yml config --quiet

# Pruebas offline de un laboratorio individual
python3 labs/lab-19-internal-ca/verify/test_lab.py
```

---

## Aislamiento y Uso Responsable

Todo el contenido, código y datos de este repositorio (`PQ{pq_demo_*}`) son **sintéticos** y están diseñados con fines **estrictamente educativos y de auditoría defensiva**. Los laboratorios están configurados para enlazarse únicamente a `127.0.0.1` o subredes LAN privadas (`192.168.x.x` / `10.x.x.x`) y no deben exponerse a internet ni ejecutarse en entornos con datos o credenciales reales.
