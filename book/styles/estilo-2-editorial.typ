// ============================================================================
// Pukara Qhaway — Estilo 2: Editorial Académico Moderno
// Inspirado en libros técnicos de referencia (O'Reilly / No Starch Press).
// Tipografía limpia, acentos sobrios en carmesí/grafito y cajas editoriales.
// ============================================================================

#import "@preview/hydra:0.6.3": hydra, anchor

#let ed-crimson = rgb("#9f1239")
#let ed-graphite = rgb("#1e293b")
#let ed-slate = rgb("#475569")
#let ed-muted = rgb("#64748b")
#let ed-rule = rgb("#d1d5db")
#let ed-paper = rgb("#f9fafb")
#let ed-sage = rgb("#166534")

#let _ed-meta(kind) = {
  if kind == "attack" {
    (accent: ed-crimson, label: "Vector de Ataque")
  } else if kind == "patch" {
    (accent: ed-sage, label: "Remediación Defensiva")
  } else if kind == "lowlevel" {
    (accent: ed-graphite, label: "Análisis Formal")
  } else if kind == "ai" {
    (accent: rgb("#6d28d9"), label: "Automatización")
  } else {
    (accent: ed-slate, label: "Nota Técnica")
  }
}

// ----------------------------------------------------------------------------
// Componentes Reutilizables
// ----------------------------------------------------------------------------

#let badge(text-content, kind: "neutral") = {
  let col = if kind == "critical" or kind == "high" {
    ed-crimson
  } else if kind == "patch" or kind == "low" {
    ed-sage
  } else {
    ed-graphite
  }
  box(
    baseline: 18%,
    inset: (x: 4.5pt, y: 1.5pt),
    stroke: (bottom: 1.2pt + col, top: 0.4pt + ed-rule, left: 0.4pt + ed-rule, right: 0.4pt + ed-rule),
    fill: rgb("#ffffff"),
    text(font: "Fira Code", size: 7.3pt, weight: "semibold", fill: col, text-content),
  )
}

#let callout(kind: "network", title: none, body) = {
  let meta = _ed-meta(kind)
  block(
    width: 100%,
    breakable: true,
    above: 11pt,
    below: 12pt,
    fill: rgb("#ffffff"),
    stroke: (
      top: 1.2pt + meta.accent,
      bottom: 0.7pt + ed-rule,
    ),
    inset: (x: 6pt, y: 8pt),
    {
      block(below: 5pt)[
        #text(font: "Fira Sans", size: 8pt, weight: "bold", fill: meta.accent, tracking: 0.7pt, upper(meta.label))
        #if title != none [
          #h(5pt)
          #text(font: "Fira Sans", size: 9.5pt, weight: "bold", fill: ed-graphite)[— #title]
        ]
      ]
      set text(font: "Fira Sans", size: 9.4pt, fill: ed-graphite)
      body
    },
  )
}

#let code-block(code, lang: "bash", title: none, kind: "neutral") = {
  let meta = _ed-meta(kind)
  block(
    width: 100%,
    breakable: true,
    above: 9pt,
    below: 11pt,
    {
      if title != none {
        block(below: 3pt)[
          #text(font: "Fira Sans", size: 8pt, weight: "semibold", fill: ed-slate)[Listado: ]
          #text(font: "Fira Code", size: 8pt, weight: "medium", fill: ed-graphite, title)
        ]
      }
      block(
        width: 100%,
        fill: ed-paper,
        stroke: (left: 2pt + meta.accent, top: 0.4pt + ed-rule, right: 0.4pt + ed-rule, bottom: 0.4pt + ed-rule),
        inset: (x: 10pt, y: 8pt),
        if type(code) == str {
          raw(code, lang: lang, block: true)
        } else if code.has("text") {
          raw(code.text, lang: lang, block: true)
        } else {
          code
        },
      )
    },
  )
}

#let tech-meta(items: ()) = {
  block(
    width: 100%,
    above: 8pt,
    below: 12pt,
    stroke: (top: 0.8pt + ed-graphite, bottom: 0.8pt + ed-graphite),
    inset: (x: 4pt, y: 7pt),
    grid(
      columns: (auto, 1fr, auto, 1fr),
      column-gutter: 12pt,
      row-gutter: 5pt,
      ..items.map(it => (
        text(font: "Fira Sans", size: 8pt, weight: "bold", fill: ed-crimson, it.at(0) + ":"),
        text(font: "Fira Sans", size: 8.5pt, fill: ed-graphite, it.at(1)),
      )).flatten(),
    ),
  )
}

#let diagram-frame(caption: none, body) = {
  figure(
    kind: "diagram",
    supplement: [Figura],
    caption: if caption != none {
      text(font: "Fira Sans", size: 8.5pt, style: "italic", fill: ed-slate, caption)
    } else { none },
    block(
      width: 100%,
      above: 8pt,
      below: 6pt,
      stroke: (top: 0.5pt + ed-rule, bottom: 0.5pt + ed-rule),
      inset: (x: 8pt, y: 12pt),
      align(center, body),
    ),
  )
}

#let chapter-opener(num: "I", quechua: "Mask'ay", subtitle: "", lab-id: "", summary: "") = {
  block(
    width: 100%,
    below: 18pt,
    inset: (bottom: 12pt),
    stroke: (bottom: 1.5pt + ed-graphite),
    {
      text(font: "Fira Sans", size: 9pt, weight: "bold", fill: ed-crimson, tracking: 1.2pt)[
        CAPÍTULO #num #if lab-id != "" [ · #upper(lab-id)]
      ]
      v(4pt)
      heading(level: 1, outlined: true)[#num. #quechua: #subtitle]
      if summary != "" {
        block(above: 7pt)[
          #text(font: "Fira Sans", size: 10pt, fill: ed-slate, summary)
        ]
      }
    },
  )
}

// ----------------------------------------------------------------------------
// Regla Maestra de Estilo y Maquetación A4
// ----------------------------------------------------------------------------

#let apply-style(book-title: "Pukara Qhaway", body) = {
  set document(title: book-title)

  set page(
    paper: "a4",
    fill: white,
    margin: (top: 25mm, bottom: 23mm, inside: 24mm, outside: 20mm),
    header: context {
      anchor()
      let pg = counter(page).get().first()
      if pg > 1 {
        let ch = hydra(1, skip-starting: false)
        let sec = hydra(2, skip-starting: false)
        block(
          width: 100%,
          inset: (bottom: 4pt),
          stroke: (bottom: 0.5pt + ed-rule),
          grid(
            columns: (1fr, auto),
            align: (left + bottom, right + bottom),
            text(font: "Fira Sans", size: 8pt, weight: "semibold", fill: ed-crimson, tracking: 0.4pt)[
              #if ch != none { upper(ch) } else { upper(book-title) }
            ],
            text(font: "Fira Sans", size: 8pt, style: "italic", fill: ed-slate)[
              #if sec != none { sec } else [Introducción]
            ],
          ),
        )
      }
    },
    footer: context {
      let pg = counter(page).get().first()
      let total = counter(page).final().first()
      let ch = hydra(1, skip-starting: false)
      let sec = hydra(2, skip-starting: false, use-last: true)
      block(
        width: 100%,
        inset: (top: 4pt),
        stroke: (top: 0.5pt + ed-rule),
        grid(
          columns: (1fr, auto),
          column-gutter: 12pt,
          align: (left + top, right + top),
          text(font: "Fira Sans", size: 7.5pt, fill: ed-muted)[
            #book-title
            #if ch != none [ — #ch ]
            #if sec != none [ · #sec ]
          ],
          text(font: "Fira Sans", size: 8.5pt, weight: "bold", fill: ed-graphite)[
            #pg #text(weight: "regular", fill: ed-muted)[\/ #total]
          ],
        ),
      )
    },
  )

  // Tipografía exclusiva Fira
  set text(
    font: "Fira Sans",
    size: 10pt,
    fill: ed-graphite,
    lang: "es",
  )
  set par(
    leading: 0.72em,
    spacing: 0.92em,
    justify: true,
  )

  show raw.where(block: false): it => box(
    fill: ed-paper,
    inset: (x: 3pt, y: 1pt),
    baseline: 10%,
    text(font: "Fira Code", size: 8.5pt, fill: ed-crimson, it.text),
  )
  show raw.where(block: true): set text(font: "Fira Code", size: 8.1pt, fill: ed-graphite)

  show math.equation: set text(font: "Fira Math", size: 10pt)
  show math.equation.where(block: true): it => block(
    width: 100%,
    above: 9pt,
    below: 9pt,
    inset: (y: 4pt),
    align(center, it),
  )

  // Jerarquía de encabezados
  show heading.where(level: 1): it => {
    set text(font: "Fira Sans", size: 20pt, weight: "bold", fill: ed-graphite)
    it
  }
  show heading.where(level: 2): it => {
    block(above: 15pt, below: 6pt, stroke: (bottom: 0.6pt + ed-rule), inset: (bottom: 3pt), width: 100%)[
      #text(font: "Fira Sans", size: 13pt, weight: "bold", fill: ed-crimson, it.body)
    ]
  }
  show heading.where(level: 3): it => {
    block(above: 10pt, below: 4pt)[
      #text(font: "Fira Sans", size: 10.8pt, weight: "bold", fill: ed-graphite, it.body)
    ]
  }

  body
}
