// ============================================================================
// Pukara Qhaway II — Ciberseguridad Ofensiva II
// Autor: Gerardo M. Venegas
// Compilar con:
//   typst compile book/libro-02.typ book/pukara-qhaway-II.pdf
// ============================================================================

#import "styles/pukara-master.typ": apply-style, volume-frontmatter
#import "styles/pukara-covers.typ": render-book-cover

#show: apply-style.with(book-title: "Pukara Qhaway II")

#volume-frontmatter(
  vol-num: "II",
  vol-title: "Ciberseguridad Ofensiva II",
  vol-subtitle: "Ejecución en Servidor, Sistemas Distribuidos, Navegador, Plataformas Móviles, Privacidad y Fuzzing.",
  author: "Gerardo M. Venegas",
  chapters-list: (
    "Capítulo VII — Fronteras de Ejecución en Servidor (Yaykuy)",
    "Capítulo VIII — Sistemas Distribuidos Asíncronos (Chaski)",
    "Capítulo IX — Aislamiento en el Navegador (Llanthu)",
    "Capítulo X — Seguridad en Plataformas Móviles (Apaychay)",
    "Capítulo XI — Ingeniería de Privacidad (Waqaychay)",
    "Capítulo XII — Descubrimiento de Vulnerabilidades (K'uskikuy)",
  ),
  cover-page: render-book-cover(
    vol-num: "II",
    quechua-list: "YAYKUY · CHASKI · LLANTHU · APAYCHAY · WAQAYCHAY · K'USKIKUY",
    book-subtitle-es: "Ciberseguridad Ofensiva II",
    author: "Gerardo M. Venegas",
    graphic-variant: 2,
    bottom-title: "Servicios Backend, Sistemas Distribuidos y Plataformas Cliente",
    bottom-overview: "Aislamiento de procesos, archivos y enmarcado HTTP en servidor; seguridad en brókers de mensajería, webhooks y resistencia a complejidad algorítmica; confinamiento en navegadores y plataformas móviles MASVS; ingeniería de privacidad diferencial y descubrimiento sistemático de fallos con SAST, fuzzing y agentes LLM.",
    accent: rgb("#9a3412"),
  ),
)

#include "chapters/cap-07-yaykuy.typ"
#include "chapters/cap-08-chaski.typ"
#include "chapters/cap-09-llanthu.typ"
#include "chapters/cap-10-apaychay.typ"
#include "chapters/cap-11-waqaychay.typ"
#include "chapters/cap-12-kuskikuy.typ"
