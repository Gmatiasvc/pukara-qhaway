// ============================================================================
// Pukara Qhaway — Generador de Portadas Candidatas (1 a 5 o catálogo completo)
// Uso:
//   typst compile --input mode=all book/portadas_preview.typ book/portadas-candidatas.pdf
//   typst compile --input mode=1   book/portadas_preview.typ book/portada-candidata-1.pdf
// ============================================================================

#import "styles/pukara-covers.typ": render-cover

#set document(title: "Pukara Qhaway — Portadas Candidatas")
#set page(paper: "a4", margin: 0mm, header: none, footer: none, numbering: none)

#let mode = sys.inputs.at("mode", default: "all")

#let sample-meta = (
  vol-num: "I",
  vol-quechua: "Mask'ay · Rikch'ay",
  vol-title: "Superficie de Ataque, Criptografía e Identidad Base",
  vol-subtitle: "Reconocimiento activo y pasivo, OSINT, entropía, funciones KDF y auditoría de autenticación.",
)

#if mode == "all" {
  render-cover(candidate: 1, ..sample-meta, accent: rgb("#155e75"))
  pagebreak()
  render-cover(candidate: 2, ..sample-meta, accent: rgb("#9a3412"))
  pagebreak()
  render-cover(candidate: 3, ..sample-meta, accent: rgb("#881337"))
  pagebreak()
  render-cover(candidate: 4, ..sample-meta, accent: rgb("#1e3a8a"))
  pagebreak()
  render-cover(candidate: 5, ..sample-meta, accent: rgb("#14532d"))
} else {
  let accents = (
    "1": rgb("#155e75"),
    "2": rgb("#9a3412"),
    "3": rgb("#881337"),
    "4": rgb("#1e3a8a"),
    "5": rgb("#14532d"),
  )
  let acc = accents.at(mode, default: rgb("#155e75"))
  render-cover(candidate: int(mode), ..sample-meta, accent: acc)
}
