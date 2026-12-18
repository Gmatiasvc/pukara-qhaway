// ============================================================================
// Pukara Qhaway — Estilo 1: NodeZero Tactical Spectrum
// Inspirado en la paleta cromática de NodeZero, optimizado para impresión A4
// sobre papel blanco (alto contraste, tintes sutiles, cero fondos pesados).
// ============================================================================

#import "@preview/hydra:0.6.3": hydra, anchor

// Paleta semántica NodeZero (adaptada a alto contraste sobre papel blanco)
#let nz-colors = (
  network:  (accent: rgb("#0284c7"), bg: rgb("#f0f9ff"), border: rgb("#bae6fd"), label: "RED / RECON"),
  attack:   (accent: rgb("#ea580c"), bg: rgb("#fff7ed"), border: rgb("#fed7aa"), label: "ATAQUE / VECTOR"),
  lowlevel: (accent: rgb("#1d4ed8"), bg: rgb("#eff6ff"), border: rgb("#bfdbfe"), label: "BAJO NIVEL / CRIPTO"),
  ai:       (accent: rgb("#c026d3"), bg: rgb("#fdf4ff"), border: rgb("#f5d0fe"), label: "AUTOMATIZACIÓN / IA"),
  patch:    (accent: rgb("#059669"), bg: rgb("#ecfdf5"), border: rgb("#a7f3d0"), label: "PARCHE DEFENSIVO"),
  neutral:  (accent: rgb("#334155"), bg: rgb("#f8fafc"), border: rgb("#cbd5e1"), label: "REFERENCIA"),
)

#let _get-palette(kind) = {
  if kind in nz-colors { nz-colors.at(kind) } else { nz-colors.neutral }
}

// ----------------------------------------------------------------------------
// Componentes Reutilizables
// ----------------------------------------------------------------------------

#let badge(text-content, kind: "neutral") = {
  let pal = if kind == "critical" {
    (accent: rgb("#dc2626"), bg: rgb("#fef2f2"), border: rgb("#fecaca"))
  } else if kind == "high" {
    (accent: rgb("#ea580c"), bg: rgb("#fff7ed"), border: rgb("#fed7aa"))
  } else if kind == "medium" {
    (accent: rgb("#b45309"), bg: rgb("#fffbeb"), border: rgb("#fde68a"))
  } else if kind == "info" or kind == "network" {
    (accent: rgb("#0284c7"), bg: rgb("#f0f9ff"), border: rgb("#bae6fd"))
  } else if kind == "patch" or kind == "low" {
    (accent: rgb("#059669"), bg: rgb("#ecfdf5"), border: rgb("#a7f3d0"))
  } else if kind == "ai" {
    (accent: rgb("#c026d3"), bg: rgb("#fdf4ff"), border: rgb("#f5d0fe"))
  } else if kind == "lowlevel" {
    (accent: rgb("#1d4ed8"), bg: rgb("#eff6ff"), border: rgb("#bfdbfe"))
  } else {
    (accent: rgb("#334155"), bg: rgb("#f1f5f9"), border: rgb("#cbd5e1"))
  }
  box(
    baseline: 20%,
    inset: (x: 5pt, y: 2pt),
    radius: 3pt,
    fill: pal.bg,
    stroke: 0.6pt + pal.border,
    text(font: "Fira Code", size: 7.5pt, weight: "semibold", fill: pal.accent, text-content),
  )
}

#let callout(kind: "network", title: none, body) = {
  let pal = _get-palette(kind)
  let heading-text = if title != none { title } else { pal.label }
  block(
    width: 100%,
    breakable: true,
    above: 10pt,
    below: 12pt,
    fill: pal.bg,
    stroke: (
      left: 3pt + pal.accent,
      top: 0.5pt + pal.border,
      right: 0.5pt + pal.border,
      bottom: 0.5pt + pal.border,
    ),
    radius: (right: 3pt),
    inset: (x: 11pt, y: 9pt),
    {
      block(below: 5pt)[
        #text(font: "Fira Code", size: 7.5pt, weight: "bold", fill: pal.accent, tracking: 0.6pt)[#pal.label]
        #if title != none [
          #h(6pt)
          #text(font: "Fira Sans", size: 9.5pt, weight: "bold", fill: rgb("#0f172a"))[· #heading-text]
        ]
      ]
      set text(font: "Fira Sans", size: 9.5pt, fill: rgb("#1e293b"))
      body
    },
  )
}

#let code-block(code, lang: "bash", title: none, kind: "neutral") = {
  let pal = _get-palette(kind)
  let label = if title != none { title } else { upper(lang) }
  block(
    width: 100%,
    breakable: true,
    above: 9pt,
    below: 11pt,
    radius: 3pt,
    stroke: 0.7pt + pal.border,
    fill: rgb("#ffffff"),
    clip: true,
    {
      block(
        width: 100%,
        fill: pal.bg,
        stroke: (bottom: 0.6pt + pal.border, top: 2pt + pal.accent),
        inset: (x: 9pt, y: 4.5pt),
        {
          grid(
            columns: (1fr, auto),
            align: (left + horizon, right + horizon),
            text(font: "Fira Code", size: 7.8pt, weight: "semibold", fill: rgb("#0f172a"), label),
            text(font: "Fira Code", size: 7pt, weight: "bold", fill: pal.accent, upper(lang)),
          )
        },
      )
      block(
        width: 100%,
        fill: rgb("#f8fafc"),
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
    fill: rgb("#f8fafc"),
    stroke: 0.7pt + rgb("#cbd5e1"),
    radius: 3pt,
    inset: 8pt,
    grid(
      columns: (auto, 1fr, auto, 1fr),
      column-gutter: 10pt,
      row-gutter: 5pt,
      ..items.map(it => (
        text(font: "Fira Code", size: 7.5pt, weight: "bold", fill: rgb("#0284c7"), it.at(0) + ":"),
        text(font: "Fira Sans", size: 8.5pt, fill: rgb("#0f172a"), it.at(1)),
      )).flatten(),
    ),
  )
}

#let diagram-frame(caption: none, body) = {
  figure(
    kind: "diagram",
    supplement: [Diagrama],
    caption: if caption != none {
      text(font: "Fira Sans", size: 8.5pt, fill: rgb("#475569"), caption)
    } else { none },
    block(
      width: 100%,
      above: 8pt,
      below: 6pt,
      fill: rgb("#ffffff"),
      stroke: 0.7pt + rgb("#cbd5e1"),
      radius: 3pt,
      inset: 12pt,
      align(center, body),
    ),
  )
}

#let chapter-opener(num: "I", quechua: "Mask'ay", subtitle: "", lab-id: "", summary: "") = {
  block(
    width: 100%,
    below: 16pt,
    inset: (bottom: 12pt),
    stroke: (bottom: 1.5pt + rgb("#0284c7")),
    {
      if lab-id != "" {
        block(below: 6pt)[
          #badge("CAPÍTULO " + num, kind: "info")
          #h(5pt)
          #badge(lab-id, kind: "attack")
        ]
      }
      heading(level: 1, outlined: true)[#num. #quechua: #subtitle]
      if summary != "" {
        block(above: 6pt)[
          #text(font: "Fira Sans", size: 10pt, style: "italic", fill: rgb("#475569"), summary)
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
    margin: (top: 24mm, bottom: 21mm, left: 20mm, right: 20mm),
    header: context {
      anchor()
      let pg = counter(page).get().first()
      if pg > 1 {
        let ch = hydra(1, skip-starting: false)
        let sec = hydra(2, skip-starting: false)
        block(
          width: 100%,
          inset: (bottom: 4pt),
          stroke: (bottom: 0.6pt + rgb("#cbd5e1")),
          grid(
            columns: (1fr, auto),
            align: (left + bottom, right + bottom),
            {
              text(font: "Fira Code", size: 7.5pt, weight: "bold", fill: rgb("#0284c7"))[■ ]
              text(font: "Fira Sans", size: 8pt, weight: "semibold", fill: rgb("#0f172a"))[
                #if ch != none { ch } else { book-title }
              ]
            },
            text(font: "Fira Sans", size: 8pt, fill: rgb("#475569"))[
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
        stroke: (top: 0.6pt + rgb("#cbd5e1")),
        grid(
          columns: (1fr, auto),
          column-gutter: 12pt,
          align: (left + top, right + top),
          text(font: "Fira Code", size: 7.2pt, fill: rgb("#64748b"))[
            #upper(book-title)
            #if ch != none [ · #ch ]
            #if sec != none [ \/ #sec ]
          ],
          box(
            fill: rgb("#f0f9ff"),
            stroke: 0.6pt + rgb("#bae6fd"),
            radius: 2.5pt,
            inset: (x: 5pt, y: 1.5pt),
            text(font: "Fira Code", size: 7.5pt, weight: "bold", fill: rgb("#0284c7"))[
              Pág. #pg / #total
            ],
          ),
        ),
      )
    },
  )

  // Tipografía exclusiva Fira
  set text(
    font: "Fira Sans",
    size: 10pt,
    fill: rgb("#0f172a"),
    lang: "es",
  )
  set par(
    leading: 0.68em,
    spacing: 0.9em,
    justify: true,
  )

  show raw.where(block: false): it => box(
    fill: rgb("#f1f5f9"),
    stroke: 0.4pt + rgb("#cbd5e1"),
    inset: (x: 3.5pt, y: 1pt),
    baseline: 12%,
    radius: 2pt,
    text(font: "Fira Code", size: 8.5pt, fill: rgb("#0f172a"), it.text),
  )
  show raw.where(block: true): set text(font: "Fira Code", size: 8.2pt, fill: rgb("#0f172a"))

  show math.equation: set text(font: "Fira Math", size: 10pt)
  show math.equation.where(block: true): it => block(
    width: 100%,
    above: 8pt,
    below: 8pt,
    fill: rgb("#f8fafc"),
    stroke: (left: 2pt + rgb("#1d4ed8")),
    inset: (x: 10pt, y: 7pt),
    align(center, it),
  )

  // Jerarquía de encabezados
  show heading.where(level: 1): it => {
    set text(font: "Fira Sans", size: 19pt, weight: "bold", fill: rgb("#0f172a"))
    it
  }
  show heading.where(level: 2): it => {
    block(above: 14pt, below: 6pt)[
      #text(font: "Fira Code", size: 11.5pt, weight: "bold", fill: rgb("#0284c7"), "// ")
      #text(font: "Fira Sans", size: 13pt, weight: "bold", fill: rgb("#0f172a"), it.body)
    ]
  }
  show heading.where(level: 3): it => {
    block(above: 10pt, below: 4pt)[
      #text(font: "Fira Sans", size: 10.8pt, weight: "semibold", fill: rgb("#1d4ed8"), it.body)
    ]
  }

  body
}
