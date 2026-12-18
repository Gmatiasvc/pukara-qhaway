// ============================================================================
// Pukara Qhaway — Estilo 3: Blueprint & Dossier de Auditoría Técnica
// Plano de ingeniería y ficha técnica que rinde homenaje a Hatun Yachay,
// con etiquetas tipo especificación (FILE REF, TARGET, CVSS) y limpieza Fira.
// ============================================================================

#import "@preview/hydra:0.6.3": hydra, anchor

#let bp-navy = rgb("#1e3a8a")
#let bp-steel = rgb("#334155")
#let bp-line = rgb("#94a3b8")
#let bp-hair = rgb("#cbd5e1")
#let bp-tint = rgb("#f8fafc")
#let bp-amber = rgb("#b45309")
#let bp-teal = rgb("#0f766e")
#let bp-red = rgb("#b91c1c")
#let bp-violet = rgb("#6d28d9")

#let _bp-spec(kind) = {
  if kind == "attack" {
    (accent: bp-red, tag: "EXPLOIT // VECTOR", bg: rgb("#fef2f2"))
  } else if kind == "patch" {
    (accent: bp-teal, tag: "PATCH // HARDENING", bg: rgb("#f0fdfa"))
  } else if kind == "lowlevel" {
    (accent: bp-navy, tag: "SPEC // PROTOCOL-MATH", bg: rgb("#eff6ff"))
  } else if kind == "ai" {
    (accent: bp-violet, tag: "AUTO // PIPELINE", bg: rgb("#f5f3ff"))
  } else {
    (accent: bp-steel, tag: "NET // TOPOLOGY", bg: bp-tint)
  }
}

// ----------------------------------------------------------------------------
// Componentes Reutilizables
// ----------------------------------------------------------------------------

#let badge(text-content, kind: "neutral") = {
  let col = if kind == "critical" {
    bp-red
  } else if kind == "high" {
    bp-amber
  } else if kind == "patch" or kind == "low" {
    bp-teal
  } else if kind == "info" or kind == "network" or kind == "lowlevel" {
    bp-navy
  } else {
    bp-steel
  }
  box(
    baseline: 18%,
    inset: (x: 4.5pt, y: 1.5pt),
    stroke: 0.7pt + col,
    fill: rgb("#ffffff"),
    text(font: "Fira Code", size: 7.2pt, weight: "bold", fill: col)[#text-content],
  )
}

#let callout(kind: "network", title: none, body) = {
  let sp = _bp-spec(kind)
  block(
    width: 100%,
    breakable: true,
    above: 10pt,
    below: 12pt,
    fill: rgb("#ffffff"),
    stroke: 0.8pt + bp-hair,
    {
      // Barra superior tipo ficha de ingeniería
      block(
        width: 100%,
        fill: sp.bg,
        stroke: (bottom: 0.8pt + sp.accent),
        inset: (x: 8pt, y: 4pt),
        grid(
          columns: (auto, 1fr),
          align: (left + horizon, right + horizon),
          text(font: "Fira Code", size: 7.4pt, weight: "bold", fill: sp.accent)[[ #sp.tag ]],
          if title != none {
            text(font: "Fira Sans", size: 8.8pt, weight: "bold", fill: bp-steel, title)
          } else { [] },
        ),
      )
      block(
        width: 100%,
        inset: (x: 10pt, y: 8pt),
        {
          set text(font: "Fira Sans", size: 9.4pt, fill: rgb("#0f172a"))
          body
        },
      )
    },
  )
}

#let code-block(code, lang: "bash", title: none, kind: "neutral") = {
  let sp = _bp-spec(kind)
  let file-ref = if title != none { title } else { "STDOUT // " + upper(lang) }
  block(
    width: 100%,
    breakable: true,
    above: 9pt,
    below: 11pt,
    stroke: 0.8pt + bp-line,
    fill: rgb("#ffffff"),
    {
      block(
        width: 100%,
        fill: rgb("#f1f5f9"),
        stroke: (bottom: 0.7pt + bp-line),
        inset: (x: 8pt, y: 3.5pt),
        grid(
          columns: (auto, 1fr, auto),
          column-gutter: 8pt,
          align: (left + horizon, left + horizon, right + horizon),
          text(font: "Fira Code", size: 7pt, weight: "bold", fill: sp.accent)[FILE REF:],
          text(font: "Fira Code", size: 7.6pt, weight: "medium", fill: rgb("#0f172a"), file-ref),
          text(font: "Fira Code", size: 7pt, fill: bp-steel, "[" + upper(lang) + "]"),
        ),
      )
      block(
        width: 100%,
        fill: bp-tint,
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
    stroke: 0.8pt + bp-navy,
    fill: rgb("#ffffff"),
    {
      block(
        width: 100%,
        fill: rgb("#eff6ff"),
        stroke: (bottom: 0.6pt + bp-navy),
        inset: (x: 8pt, y: 3pt),
        text(font: "Fira Code", size: 7.2pt, weight: "bold", fill: bp-navy, "FICHA TÉCNICA DEL OBJETIVO // DOSSIER"),
      )
      block(
        width: 100%,
        inset: 7pt,
        grid(
          columns: (auto, 1fr, auto, 1fr),
          column-gutter: 10pt,
          row-gutter: 5pt,
          ..items.map(it => (
            text(font: "Fira Code", size: 7.4pt, weight: "bold", fill: bp-navy, upper(it.at(0)) + ":"),
            text(font: "Fira Code", size: 7.8pt, fill: rgb("#0f172a"), it.at(1)),
          )).flatten(),
        ),
      )
    },
  )
}

#let diagram-frame(caption: none, body) = {
  figure(
    kind: "diagram",
    supplement: [Esquema],
    caption: if caption != none {
      text(font: "Fira Code", size: 8pt, fill: bp-steel, caption)
    } else { none },
    block(
      width: 100%,
      above: 8pt,
      below: 6pt,
      stroke: (paint: bp-line, thickness: 0.8pt, dash: "dashed"),
      fill: rgb("#ffffff"),
      inset: 12pt,
      align(center, body),
    ),
  )
}

#let chapter-opener(num: "I", quechua: "Mask'ay", subtitle: "", lab-id: "", summary: "") = {
  block(
    width: 100%,
    below: 12pt,
    stroke: 1pt + bp-navy,
    fill: rgb("#ffffff"),
    {
      block(
        width: 100%,
        fill: rgb("#eff6ff"),
        stroke: (bottom: 0.8pt + bp-navy),
        inset: (x: 10pt, y: 5pt),
        grid(
          columns: (1fr, auto),
          text(font: "Fira Code", size: 7.5pt, weight: "bold", fill: bp-navy, "PUKARA QHAWAY // BLOQUE " + num),
          text(font: "Fira Code", size: 7.5pt, weight: "bold", fill: bp-steel)[
            #if lab-id != "" { upper(lab-id) } else { "SPEC-00" }
          ],
        ),
      )
      block(
        width: 100%,
        inset: 10pt,
        {
          heading(level: 1, outlined: true)[#num. #quechua: #subtitle]
          if summary != "" {
            block(above: 6pt)[
              #text(font: "Fira Sans", size: 9.6pt, fill: bp-steel, summary)
            ]
          }
        },
      )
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
    margin: (top: 22mm, bottom: 19mm, left: 19mm, right: 19mm),
    header: context {
      anchor()
      let pg = counter(page).get().first()
      if pg > 1 {
        let ch = hydra(1, skip-starting: false)
        let sec = hydra(2, skip-starting: false)
        block(
          width: 100%,
          stroke: 0.6pt + bp-line,
          fill: rgb("#ffffff"),
          inset: (x: 6pt, y: 3.5pt),
          grid(
            columns: (auto, 1fr, auto),
            column-gutter: 8pt,
            align: (left + horizon, left + horizon, right + horizon),
            text(font: "Fira Code", size: 7.2pt, weight: "bold", fill: bp-navy, "CAP //"),
            text(font: "Fira Sans", size: 7.8pt, weight: "semibold", fill: rgb("#0f172a"))[
              #if ch != none { ch } else { book-title }
            ],
            text(font: "Fira Code", size: 7.4pt, fill: bp-steel)[
              SEC: #if sec != none { sec } else [INTRO]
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
        stroke: (top: 0.7pt + bp-navy),
        inset: (top: 4pt),
        grid(
          columns: (1fr, auto),
          column-gutter: 12pt,
          align: (left + top, right + top),
          text(font: "Fira Code", size: 7pt, fill: bp-steel)[
            DOC: #upper(book-title)
            #if ch != none [ | #ch ]
            #if sec != none [ | #sec ]
          ],
          box(
            stroke: 0.6pt + bp-navy,
            fill: rgb("#eff6ff"),
            inset: (x: 5pt, y: 1.5pt),
            text(font: "Fira Code", size: 7.3pt, weight: "bold", fill: bp-navy)[
              PAGE #pg / #total
            ],
          ),
        ),
      )
    },
  )

  // Tipografía exclusiva Fira
  set text(
    font: "Fira Sans",
    size: 9.8pt,
    fill: rgb("#0f172a"),
    lang: "es",
  )
  set par(
    leading: 0.66em,
    spacing: 0.88em,
    justify: true,
  )

  show raw.where(block: false): it => box(
    fill: bp-tint,
    stroke: 0.5pt + bp-hair,
    inset: (x: 3pt, y: 1pt),
    baseline: 12%,
    text(font: "Fira Code", size: 8.3pt, fill: bp-navy, it.text),
  )
  show raw.where(block: true): set text(font: "Fira Code", size: 8pt, fill: rgb("#0f172a"))

  show math.equation: set text(font: "Fira Math", size: 9.8pt)
  show math.equation.where(block: true): it => block(
    width: 100%,
    above: 8pt,
    below: 8pt,
    fill: bp-tint,
    stroke: 0.6pt + bp-hair,
    inset: (x: 10pt, y: 6pt),
    align(center, it),
  )

  // Jerarquía de encabezados
  show heading.where(level: 1): it => {
    set text(font: "Fira Sans", size: 18pt, weight: "bold", fill: bp-navy)
    it
  }
  show heading.where(level: 2): it => {
    block(
      width: 100%,
      above: 14pt,
      below: 6pt,
      inset: (bottom: 3pt),
      stroke: (bottom: 1pt + bp-navy),
    )[
      #text(font: "Fira Code", size: 9.5pt, weight: "bold", fill: bp-amber)[[SEC] ]
      #text(font: "Fira Sans", size: 12.5pt, weight: "bold", fill: rgb("#0f172a"), it.body)
    ]
  }
  show heading.where(level: 3): it => {
    block(above: 10pt, below: 4pt)[
      #text(font: "Fira Code", size: 9pt, weight: "bold", fill: bp-navy)[▸ ]
      #text(font: "Fira Sans", size: 10.5pt, weight: "semibold", fill: bp-steel, it.body)
    ]
  }

  body
}
