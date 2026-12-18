// ============================================================================
// Pukara Qhaway I — Ciberseguridad Ofensiva I
// Autor: Gerardo M. Venegas
// Compilar con:
//   typst compile book/libro-01.typ book/pukara-qhaway-I.pdf
// ============================================================================

#import "styles/pukara-master.typ": apply-style, volume-frontmatter
#import "styles/pukara-covers.typ": render-book-cover

#show: apply-style.with(book-title: "Pukara Qhaway I")

#volume-frontmatter(
  vol-num: "I",
  vol-title: "Ciberseguridad Ofensiva I",
  vol-subtitle: "Superficie de Exposición, Criptografía, PKI, Control de Acceso e Inyección de Datos.",
  author: "Gerardo M. Venegas",
  chapters-list: (
    "Capítulo I — Superficie de Exposición (Mask'ay)",
    "Capítulo II — Autenticación Criptográfica (Rikch'ay)",
    "Capítulo III — Integridad Criptográfica (Pakay)",
    "Capítulo IV — Infraestructura de Clave Pública (Chimpuy)",
    "Capítulo V — Control de Acceso (Kichay)",
    "Capítulo VI — Inyección en Motores de Datos (Ch'uya)",
  ),
  cover-page: render-book-cover(
    vol-num: "I",
    quechua-list: "MASK'AY · RIKCH'AY · PAKAY · CHIMPUY · KICHAY · CH'UYA",
    book-subtitle-es: "Ciberseguridad Ofensiva I",
    author: "Gerardo M. Venegas",
    graphic-variant: 1,
    bottom-title: "Superficie de Exposición, Criptografía e Identidad",
    bottom-overview: "Análisis profundo de superficies de red y contratos de API, teoría de la información aplicada a credenciales y tokens, custodia criptográfica con KMS, infraestructura de clave pública TLS/X.509, control de acceso con federación de identidad e inmunización sintáctica de motores SQL, NoSQL, GraphQL y gRPC.",
    accent: rgb("#155e75"),
  ),
)

#include "chapters/cap-01-maskay.typ"
#include "chapters/cap-02-rikchay.typ"
#include "chapters/cap-03-pakay.typ"
#include "chapters/cap-04-chimpuy.typ"
#include "chapters/cap-05-kichay.typ"
#include "chapters/cap-06-chuya.typ"
