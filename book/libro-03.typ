// ============================================================================
// Pukara Qhaway III — Ciberseguridad Ofensiva III
// Autor: Gerardo M. Venegas
// Compilar con:
//   typst compile book/libro-03.typ book/pukara-qhaway-III.pdf
// ============================================================================

#import "styles/pukara-master.typ": apply-style, volume-frontmatter
#import "styles/pukara-covers.typ": render-book-cover

#show: apply-style.with(book-title: "Pukara Qhaway III")

#volume-frontmatter(
  vol-num: "III",
  vol-title: "Ciberseguridad Ofensiva III",
  vol-subtitle: "Memoria Dinámica, Núcleo Linux, Redes Profundas, Nube, Forense Digital y Arquitectura Defensiva.",
  author: "Gerardo M. Venegas",
  chapters-list: (
    "Capítulo XIII — Integridad del Montículo Dinámico (Ukhupi)",
    "Capítulo XIV — Seguridad en el Núcleo Linux (Pukara)",
    "Capítulo XV — Segmentación y Tránsito en Red (Puriy)",
    "Capítulo XVI — Protocolos de Red Perimetrales (T'inkiy)",
    "Capítulo XVII — Infraestructura Nativa de Nube (Phuyu)",
    "Capítulo XVIII — Forense Digital e Instrumentación (Qhawariy)",
    "Capítulo XIX — Arquitectura Defensiva Integral (Amachay)",
  ),
  cover-page: render-book-cover(
    vol-num: "III",
    quechua-list: "UKHUPI · PUKARA · PURIY · T'INKIY · PHUYU · QHAWARIY · AMACHAY",
    book-subtitle-es: "Ciberseguridad Ofensiva III",
    author: "Gerardo M. Venegas",
    graphic-variant: 3,
    bottom-title: "Memoria, Núcleo Linux, Redes, Nube e Instrumentación Forense",
    bottom-overview: "Seguridad de memoria en montículo y análisis de binarios ELF, modelo de privilegios y contenedores en Linux, microsegmentación y protocolos perimetrales DNSSEC/WireGuard/802.1X/WPA3, gobierno de identidad en nube y Kubernetes, forense volátil con eBPF/YARA y arquitectura defensiva integral.",
    accent: rgb("#1e3a8a"),
  ),
)

#include "chapters/cap-13-ukhupi.typ"
#include "chapters/cap-14-pukara.typ"
#include "chapters/cap-15-puriy.typ"
#include "chapters/cap-16-tinkiy.typ"
#include "chapters/cap-17-phuyu.typ"
#include "chapters/cap-18-qhawariy.typ"
#include "chapters/cap-19-amachay.typ"
