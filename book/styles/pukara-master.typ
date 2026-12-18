// ============================================================================
// Pukara Qhaway — Estilo Editorial Maestro (Versión Final Aprobada)
// Optimizado para impresión física A4 en papel blanco.
// Tipografía exclusiva: Fira Sans, Fira Code, Fira Math.
// ============================================================================

#import "@preview/hydra:0.6.3": hydra, anchor
#import "@preview/cetz:0.5.3"

// Estados dinámicos para preliminares, capítulos y encabezados/pies
#let _chapter-quechua = state("pq-chapter-quechua", "")
#let _chapter-title = state("pq-chapter-title", "")
#let _page-mode = state("pq-page-mode", "content")
#let _chapter-opener-page = state("pq-opener-page", 0)
#let _vol-title = state("pq-vol-title", "")

// Colores tipográficos base
#let pq-black = rgb("#1e293b")
#let pq-crimson = rgb("#9f1239")
#let pq-slate = rgb("#475569")
#let pq-muted = rgb("#64748b")
#let pq-rule = rgb("#cbd5e1")
#let pq-rule-light = rgb("#d1d5db")

// Paleta semántica sobria y oscura para cajas (6 categorías),
// con fondo muy claro derivado del mismo color y texto principal en negro.
#let _callout-palette = (
  // Azul: Bajo nivel, arquitectura interna, kernel, hardware
  lowlevel: (accent: rgb("#1e3a8a"), bg: rgb("#f3f6fb"), label: "Bajo nivel"),
  azul:     (accent: rgb("#1e3a8a"), bg: rgb("#f3f6fb"), label: "Bajo nivel"),
  // Naranja: Macroarquitectura, distribución de red, load balancers
  macro:    (accent: rgb("#9a3412"), bg: rgb("#fcf6f3"), label: "Macroarquitectura"),
  network:  (accent: rgb("#9a3412"), bg: rgb("#fcf6f3"), label: "Macroarquitectura"),
  naranja:  (accent: rgb("#9a3412"), bg: rgb("#fcf6f3"), label: "Macroarquitectura"),
  // Rojo: Exploits, Vulnerabilidades, CVEs
  attack:   (accent: rgb("#881337"), bg: rgb("#fbf4f6"), label: "Vulnerabilidad"),
  vuln:     (accent: rgb("#881337"), bg: rgb("#fbf4f6"), label: "Vulnerabilidad"),
  rojo:     (accent: rgb("#881337"), bg: rgb("#fbf4f6"), label: "Vulnerabilidad"),
  // Verde: Bases de datos en general
  db:       (accent: rgb("#14532d"), bg: rgb("#f3f9f5"), label: "Bases de datos"),
  database: (accent: rgb("#14532d"), bg: rgb("#f3f9f5"), label: "Bases de datos"),
  verde:    (accent: rgb("#14532d"), bg: rgb("#f3f9f5"), label: "Bases de datos"),
  // Cian: Web, protocolos de comunicación
  web:      (accent: rgb("#155e75"), bg: rgb("#f2f8fa"), label: "Web y protocolos"),
  protocol: (accent: rgb("#155e75"), bg: rgb("#f2f8fa"), label: "Web y protocolos"),
  cian:     (accent: rgb("#155e75"), bg: rgb("#f2f8fa"), label: "Web y protocolos"),
  // Morado: Automatización, LLMs, ML, IA
  ai:       (accent: rgb("#4c1d95"), bg: rgb("#f6f4fb"), label: "Automatización"),
  "auto":   (accent: rgb("#4c1d95"), bg: rgb("#f6f4fb"), label: "Automatización"),
  morado:   (accent: rgb("#4c1d95"), bg: rgb("#f6f4fb"), label: "Automatización"),
)

#let _get-callout(kind) = {
  if kind in _callout-palette {
    _callout-palette.at(kind)
  } else {
    (accent: pq-black, bg: rgb("#f8fafc"), label: "Nota")
  }
}

// Paleta de cabeceras sobrias para bloques de código (sintaxis resaltada en el cuerpo)
#let _lang-palette = (
  bash:       (accent: rgb("#155e75"), header-bg: rgb("#f2f8fa"), border: rgb("#cbd5e1")),
  sh:         (accent: rgb("#155e75"), header-bg: rgb("#f2f8fa"), border: rgb("#cbd5e1")),
  python:     (accent: rgb("#1e3a8a"), header-bg: rgb("#f3f6fb"), border: rgb("#cbd5e1")),
  sql:        (accent: rgb("#14532d"), header-bg: rgb("#f3f9f5"), border: rgb("#cbd5e1")),
  javascript: (accent: rgb("#92400e"), header-bg: rgb("#fbf8f3"), border: rgb("#cbd5e1")),
  js:         (accent: rgb("#92400e"), header-bg: rgb("#fbf8f3"), border: rgb("#cbd5e1")),
  typescript: (accent: rgb("#1e40af"), header-bg: rgb("#f3f6fb"), border: rgb("#cbd5e1")),
  http:       (accent: rgb("#881337"), header-bg: rgb("#fbf4f6"), border: rgb("#cbd5e1")),
  diff:       (accent: rgb("#334155"), header-bg: rgb("#f8fafc"), border: rgb("#cbd5e1")),
  yaml:       (accent: rgb("#4c1d95"), header-bg: rgb("#f6f4fb"), border: rgb("#cbd5e1")),
  json:       (accent: rgb("#4c1d95"), header-bg: rgb("#f6f4fb"), border: rgb("#cbd5e1")),
  c:          (accent: rgb("#334155"), header-bg: rgb("#f8fafc"), border: rgb("#cbd5e1")),
)

#let _get-lang(lang) = {
  let key = lower(lang)
  if key in _lang-palette {
    _lang-palette.at(key)
  } else {
    (accent: rgb("#334155"), header-bg: rgb("#f8fafc"), border: rgb("#cbd5e1"))
  }
}

// ----------------------------------------------------------------------------
// Componentes Reutilizables
// ----------------------------------------------------------------------------

// Caja editorial: bordes completos en color de énfasis (superior grueso),
// fondo sutil derivado del mismo color, título sobrio y texto principal en negro.
#let callout(kind: "lowlevel", title: none, body) = {
  let meta = _get-callout(kind)
  let c = meta.accent
  block(
    width: 100%,
    breakable: false,
    above: 12pt,
    below: 14pt,
    fill: meta.bg,
    stroke: (
      top: 2.2pt + c,
      left: 0.6pt + c,
      right: 0.6pt + c,
      bottom: 0.6pt + c,
    ),
    inset: (x: 10pt, y: 10pt),
    {
      block(below: 11pt)[
        #grid(
          columns: (1fr, auto),
          column-gutter: 10pt,
          align: (left + bottom, right + bottom),
          if title != none {
            text(font: "Fira Sans", size: 9.8pt, weight: "bold", fill: c, title)
          } else {
            text(font: "Fira Sans", size: 9.8pt, weight: "bold", fill: c, meta.label)
          },
          if title != none {
            text(font: "Fira Sans", size: 8pt, weight: "semibold", fill: c, meta.label)
          } else { [] },
        )
      ]
      set text(font: "Fira Sans", size: 9.6pt, fill: pq-black)
      body
    },
  )
}

// Bloque de código: estilo 1 sin bordes redondeados, fondo blanco puro,
// números de línea y resaltado de sintaxis por lenguaje.
#let code-block(code, lang: "bash", title: none) = {
  let pal = _get-lang(lang)
  let header-title = if title != none { title } else { upper(lang) }
  let raw-str = if type(code) == str {
    code
  } else if code.has("text") {
    code.text
  } else {
    ""
  }
  let clean-str = raw-str.trim("\n")
  let line-count = clean-str.split("\n").len()

  let header-bar(has-bottom: true) = block(
    width: 100%,
    above: 0pt,
    below: 0pt,
    sticky: true,
    fill: pal.header-bg,
    stroke: if has-bottom {
      (
        top: 2.2pt + pal.accent,
        left: 0.6pt + pal.accent,
        right: 0.6pt + pal.accent,
        bottom: 0.6pt + pal.accent,
      )
    } else {
      (
        top: 2.2pt + pal.accent,
        left: 0.6pt + pal.accent,
        right: 0.6pt + pal.accent,
      )
    },
    inset: (x: 9pt, y: 4.5pt),
    grid(
      columns: (1fr, auto),
      align: (left + horizon, right + horizon),
      text(font: "Fira Code", size: 7.8pt, weight: "semibold", fill: pq-black, header-title),
      text(font: "Fira Code", size: 7pt, weight: "bold", fill: pal.accent, upper(lang)),
    ),
  )

  let render-lines(ln-slice, x-inset: 8pt) = block(
    width: 100%,
    above: 0pt,
    below: 0pt,
    inset: (x: x-inset, y: 0pt),
    grid(
      columns: (2.2em, 1fr),
      column-gutter: 8pt,
      row-gutter: 4.4pt,
      align: (right + top, left + top),
      ..ln-slice.map(ln => (
        text(font: "Fira Code", size: 7.4pt, fill: pq-muted, str(ln.number)),
        if ln.text == "" { [ ] } else { ln.body },
      )).flatten(),
    ),
  )

  show raw.where(block: true): it => {
    set text(font: "Fira Code", size: 8.1pt, ligatures: false, features: (calt: 0))
    set par(justify: false, leading: 0.65em)
    let total = it.lines.len()
    if total <= 14 {
      block(
        width: 100%,
        breakable: false,
        above: 11pt,
        below: 13pt,
        radius: 0pt,
        fill: rgb("#ffffff"),
        stroke: (
          left: 0.6pt + pal.accent,
          right: 0.6pt + pal.accent,
          bottom: 0.6pt + pal.accent,
        ),
        {
          header-bar(has-bottom: true)
          v(7pt)
          render-lines(it.lines, x-inset: 8pt)
          v(7pt)
        },
      )
    } else {
      let head-n = 5
      let tail-n = 3
      let head-cell = grid.cell(
        colspan: 2,
        inset: (x: 8pt, top: 2.2pt, bottom: 2.2pt),
        render-lines(it.lines.slice(0, head-n), x-inset: 0pt),
      )
      let mid-cells = if total > head-n + tail-n {
        it.lines.slice(head-n, total - tail-n).map(ln => (
          text(font: "Fira Code", size: 7.4pt, fill: pq-muted, str(ln.number)),
          if ln.text == "" { [ ] } else { ln.body },
        )).flatten()
      } else { () }
      let tail-cell = grid.cell(
        colspan: 2,
        inset: (x: 8pt, top: 2.2pt, bottom: 2.2pt),
        render-lines(it.lines.slice(total - tail-n, total), x-inset: 0pt),
      )

      block(width: 100%, above: 11pt, below: 0pt, sticky: true, header-bar(has-bottom: false))
      block(
        width: 100%,
        above: 0pt,
        below: 13pt,
        breakable: true,
        grid(
          columns: (2.2em + 8pt, 1fr),
          column-gutter: 0pt,
          row-gutter: 0pt,
          fill: rgb("#ffffff"),
          stroke: none,
          align: (right + top, left + top),
          inset: (x, y) => if x == 0 {
            (left: 8pt, right: 0pt, top: 2.2pt, bottom: 2.2pt)
          } else {
            (left: 8pt, right: 8pt, top: 2.2pt, bottom: 2.2pt)
          },
          grid.vline(x: 0, stroke: 0.6pt + pal.accent),
          grid.vline(x: 2, stroke: 0.6pt + pal.accent),
          grid.header(
            repeat: true,
            grid.hline(stroke: 0.6pt + pal.accent),
            grid.cell(colspan: 2, inset: 0pt, block(height: 7pt)),
          ),
          head-cell,
          ..mid-cells,
          tail-cell,
          grid.footer(
            repeat: true,
            grid.cell(colspan: 2, inset: 0pt, block(height: 7pt)),
            grid.hline(stroke: 0.6pt + pal.accent),
          ),
        ),
      )
    }
  }
  raw(clean-str, lang: lang, block: true)
}

// Diagramas: cuadro del Estilo 1 + título de figura del Estilo 2 (con auto-escala segura)
#let diagram-frame(caption: none, body) = {
  figure(
    kind: "diagram",
    supplement: [Figura],
    caption: if caption != none {
      text(font: "Fira Sans", size: 8.5pt, style: "italic", fill: pq-slate, caption)
    } else { none },
    block(
      width: 100%,
      breakable: false,
      above: 10pt,
      below: 6pt,
      fill: rgb("#ffffff"),
      stroke: 0.7pt + pq-rule,
      radius: 3pt,
      inset: 10pt,
      layout(bounds => {
        let sz = measure(body)
        if sz.width > bounds.width {
          let r = bounds.width / sz.width
          align(center, scale(x: r * 100%, y: r * 100%, reflow: true, body))
        } else {
          align(center, body)
        }
      }),
    ),
  )
}

// Carátula de capítulo basada en Portada Nro. 5 (doble marco, sello octogonal,
// lista automática de temas del capítulo y número de página al pie del marco).
#let chapter-opener(
  num: "I",
  quechua: "Mask'ay",
  quechua-meaning: "",
  title: "",
  summary: "",
  accent: pq-crimson,
) = {
  let accent = pq-crimson
  page(margin: 0mm, header: none, footer: none)[
    #_chapter-quechua.update(quechua)
    #_chapter-title.update(title)
    #context { _chapter-opener-page.update(here().page()) }

    #box(width: 100%, height: 100%, fill: white)[
      // Doble marco editorial (Portada 5) en rojo oscuro del libro
      #place(top + left, dx: 14mm, dy: 14mm,
        rect(width: 182mm, height: 269mm, stroke: 1.6pt + pq-black, fill: none)
      )
      #place(top + left, dx: 17mm, dy: 17mm,
        rect(width: 176mm, height: 263mm, stroke: 0.6pt + accent, fill: none)
      )

      #pad(x: 26mm, y: 25mm)[
        #align(center)[
          // Arriba: Capítulo N + línea corta
          #text(font: "Fira Sans", size: 9.5pt, weight: "semibold", tracking: 3pt, fill: accent)[
            CAPÍTULO #num
          ]
          #v(4.5mm)
          #line(length: 30mm, stroke: 0.8pt + accent)
          #v(10mm)

          // Título grande en español (registrado en el Índice como "Capítulo N: Título")
          #show heading.where(level: 1): _ => block(width: 94%)[
            #set par(justify: false)
            #text(font: "Fira Sans", size: 23pt, weight: "bold", fill: pq-black, hyphenate: false, title)
          ]
          #heading(level: 1, outlined: true)[Capítulo #num: #title]

          // Traducción / significado del término quechua debajo del título grande
          #if quechua-meaning != "" [
            #v(4mm)
            #set par(justify: false)
            #text(font: "Fira Sans", size: 11pt, style: "italic", fill: pq-slate, quechua-meaning)
          ]

          #v(10mm)

          // Sello octogonal central con el número del capítulo
          #cetz.canvas(length: 1cm, {
            import cetz.draw: *
            let poly(r, rot) = {
              let pts = ()
              for i in range(0, 8) {
                let a = rot + i * 45deg
                pts.push((r * calc.cos(a), r * calc.sin(a)))
              }
              pts
            }
            line(..poly(2.05, 22.5deg), close: true, stroke: 1.4pt + pq-black, fill: white)
            line(..poly(1.78, 22.5deg), close: true, stroke: 0.7pt + accent, fill: accent.lighten(94%))
            line(..poly(1.2, 0deg), close: true, stroke: 1.0pt + accent, fill: white)
            circle((0, 0), radius: 0.65, stroke: 0.85pt + pq-black, fill: white)
            content((0, 0), text(font: "Fira Sans", size: 13pt, weight: "bold", fill: accent)[#num])
          })

          #v(9mm)

          // Nombre quechua en monoespaciado
          #text(font: "Fira Code", size: 10pt, weight: "bold", tracking: 2pt, fill: accent)[
            #upper(quechua)
          ]

          // Overview general alineado a izquierda
          #if summary != "" [
            #v(5mm)
            #block(width: 90%)[
              #set align(left)
              #set par(justify: false, leading: 0.65em)
              #text(font: "Fira Sans", size: 9.2pt, fill: pq-slate, summary)
            ]
          ]

          // Lista automática de temas (encabezados nivel 2 del capítulo)
          #context {
            let h1s = query(heading.where(level: 1))
            let cur-pg = here().page()
            let idx = h1s.position(h => h.location().page() == cur-pg)
            if idx != none {
              let next-pg = if idx + 1 < h1s.len() { h1s.at(idx + 1).location().page() } else { 999999 }
              let h2s = query(heading.where(level: 2)).filter(h => {
                let p = h.location().page()
                p >= cur-pg and p < next-pg
              })
              if h2s.len() > 0 {
                v(7mm)
                block(width: 92%)[
                  #set align(left)
                  #set par(justify: false, leading: 0.55em)
                  #grid(
                    columns: (1fr, 1fr),
                    column-gutter: 12pt,
                    row-gutter: 5pt,
                    ..h2s.map(h => box[
                      #text(font: "Fira Code", size: 7.5pt, weight: "bold", fill: accent)[▪ ]
                      #text(font: "Fira Sans", size: 8.3pt, weight: "medium", fill: pq-black, h.body)
                    ]),
                  )
                ]
              }
            }
          }

          #v(1fr)
          #line(length: 40mm, stroke: 0.6pt + pq-rule)
          #v(4.5mm)
          // Número de página donde antes iba el pie de serie
          #context {
            text(font: "Fira Sans", size: 9.5pt, weight: "bold", fill: pq-black, counter(page).display("1"))
          }
        ]
      ]
    ]
  ]
}

// Preliminares de cada libro: Portada externa, Portada interna, Dedicatoria
// sin comillas e Índice de Contenidos numerado con letras (A, B, C...).
#let volume-frontmatter(
  book-series: "Pukara Qhaway",
  series-subtitle: "Vigilancia y Auditoría de la Fortaleza",
  vol-num: "I",
  vol-title: "",
  vol-subtitle: "",
  author: "Gerardo M. Venegas",
  chapters-list: (),
  cover-page: none,
) = {
  _vol-title.update(book-series + " " + vol-num)
  _page-mode.update("silent")

  // 1. Portada externa (página completa sin márgenes)
  if cover-page != none {
    page(margin: 0mm, header: none, footer: none, numbering: none)[
      #cover-page
    ]
  }

  // 2. Portada interna (portadilla sobria sobre papel blanco, sin pie editorial A4)
  page(header: none, footer: none, numbering: none)[
    #v(20mm)
    #set par(justify: false)
    #align(center)[
      #text(font: "Fira Sans", size: 10pt, weight: "semibold", tracking: 2pt, fill: pq-crimson, upper(book-series))
      #v(4pt)
      #text(font: "Fira Sans", size: 9.5pt, style: "italic", fill: pq-slate, series-subtitle)
      #v(22mm)
      #block(width: 90%)[
        #text(font: "Fira Sans", size: 24pt, weight: "bold", fill: pq-black, hyphenate: false)[
          #book-series #vol-num
        ]
      ]
      #v(6pt)
      #if vol-title != "" [
        #block(width: 86%)[
          #text(font: "Fira Sans", size: 14pt, style: "italic", fill: pq-slate, hyphenate: false, vol-title)
        ]
      ]
      #if vol-subtitle != "" [
        #v(8pt)
        #block(width: 82%)[
          #set par(justify: false)
          #text(font: "Fira Sans", size: 10pt, fill: pq-muted, vol-subtitle)
        ]
      ]
      #v(10mm)
      #text(font: "Fira Sans", size: 11pt, weight: "semibold", fill: pq-black, author)
      #v(14mm)
      #line(length: 45%, stroke: 0.8pt + pq-crimson)
      #v(12mm)
      #if chapters-list.len() > 0 [
        #block(width: 82%)[
          #for ch in chapters-list [
            #block(below: 5pt)[
              #text(font: "Fira Sans", size: 9.2pt, weight: "medium", fill: pq-black, ch)
            ]
          ]
        ]
      ]
    ]
  ]

  // 3. Página de Dedicatoria (sin comillas, inmediatamente después de la portada interna)
  page(header: none, footer: none, numbering: none)[
    #v(36%)
    #align(right)[
      #block(width: 68%)[
        #set par(justify: false, leading: 0.85em)
        #text(font: "Fira Sans", size: 10.8pt, style: "italic", fill: pq-black)[
          Dedico este trabajo a mi esposa, quien en las buenas y en las malas me ha acompañado, impulsándome a ser mejor y superarme cada día. Te amo con todo mi ser, mi Valentina.
        ]
      ]
    ]
  ]

  // 4. Índice / Tabla de Contenidos numerado con LETRAS (A, B, C...)
  page(numbering: "A")[
    #_page-mode.update("toc")
    #counter(page).update(1)

    #block(
      width: 100%,
      below: 18pt,
      inset: (bottom: 10pt),
      stroke: (bottom: 1.5pt + pq-black),
      align(center)[
        #text(font: "Fira Sans", size: 18pt, weight: "bold", fill: pq-black)[Tabla de Contenidos]
      ],
    )

    #show outline.entry.where(level: 1): it => {
      v(10pt, weak: true)
      strong(text(font: "Fira Sans", size: 10.5pt, fill: pq-crimson, it))
    }
    #show outline.entry.where(level: 2): it => {
      text(font: "Fira Sans", size: 9.6pt, weight: "medium", fill: pq-black, it)
    }
    #show outline.entry.where(level: 3): it => {
      text(font: "Fira Sans", size: 8.8pt, fill: pq-slate, it)
    }
    #outline(title: none, depth: 3, indent: 1.2em)
  ]

  // 5. Transición limpia al contenido numerado únicamente con NÚMEROS (1, 2, 3...)
  _page-mode.update("content")
  counter(page).update(1)
}

// ----------------------------------------------------------------------------
// Regla Maestra de Estilo y Maquetación A4
// ----------------------------------------------------------------------------

#let apply-style(book-title: "Pukara Qhaway", body) = {
  set document(title: book-title)

  set page(
    paper: "a4",
    fill: white,
    numbering: "1",
    margin: (top: 25mm, bottom: 23mm, inside: 24mm, outside: 20mm),
    header: context {
      anchor()
      let mode = _page-mode.get()
      let pg = counter(page).get().first()
      if mode == "toc" and pg > 1 {
        let vt = _vol-title.get()
        layout(bounds => {
          let sizes = (8pt, 7.4pt, 6.8pt, 6.2pt)
          let chosen = 6.2pt
          for sz in sizes {
            let w-l = measure(text(font: "Fira Sans", size: sz, weight: "semibold")[Tabla de Contenidos]).width
            let w-r = measure(text(font: "Fira Sans", size: sz, style: "italic", vt)).width
            if w-l + w-r + 14pt <= bounds.width {
              chosen = sz
              break
            }
          }
          block(
            width: 100%,
            inset: (bottom: 4pt),
            stroke: (bottom: 0.6pt + pq-rule-light),
            grid(
              columns: (auto, 1fr),
              column-gutter: 12pt,
              align: (left + bottom, right + bottom),
              text(font: "Fira Sans", size: chosen, weight: "semibold", fill: pq-crimson)[Tabla de Contenidos],
              text(font: "Fira Sans", size: chosen, style: "italic", fill: pq-slate, vt),
            ),
          )
        })
      } else if mode == "content" {
        let this-pg = here().page()
        let is-chapter-start = query(heading.where(level: 1)).any(h => h.location().page() == this-pg)
        if not is-chapter-start and pg > 1 {
          let ch-title = _chapter-title.get()
          let sec = hydra(2, skip-starting: false)
          let ch-node = if ch-title != "" { text(ch-title) } else { text(book-title) }
          let sec-node = if sec != none { sec } else { text("Introducción") }

          layout(bounds => {
            let sizes = (8pt, 7.4pt, 6.8pt, 6.2pt)
            let chosen = 6.2pt
            for sz in sizes {
              let w-ch = measure(text(font: "Fira Sans", size: sz, weight: "semibold", ch-node)).width
              let w-sec = measure(text(font: "Fira Sans", size: sz, style: "italic", sec-node)).width
              if w-ch + w-sec + 14pt <= bounds.width {
                chosen = sz
                break
              }
            }
            block(
              width: 100%,
              inset: (bottom: 4pt),
              stroke: (bottom: 0.6pt + pq-rule-light),
              grid(
                columns: (auto, 1fr),
                column-gutter: 12pt,
                align: (left + bottom, right + bottom),
                text(font: "Fira Sans", size: chosen, weight: "semibold", fill: pq-crimson, ch-node),
                text(font: "Fira Sans", size: chosen, style: "italic", fill: pq-slate, sec-node),
              ),
            )
          })
        }
      }
    },
    footer: context {
      let mode = _page-mode.get()
      if mode == "toc" {
        block(
          width: 100%,
          inset: (top: 4pt),
          stroke: (top: 0.5pt + pq-rule-light),
          grid(
            columns: (1fr, auto),
            column-gutter: 12pt,
            align: (left + top, right + top),
            text(font: "Fira Sans", size: 8.2pt, style: "italic", fill: pq-slate)[Tabla de Contenidos],
            text(font: "Fira Sans", size: 8.5pt, weight: "bold", fill: pq-black, counter(page).display("A")),
          ),
        )
      } else if mode == "content" {
        let q-name = _chapter-quechua.get()
        block(
          width: 100%,
          inset: (top: 4pt),
          stroke: (top: 0.5pt + pq-rule-light),
          grid(
            columns: (1fr, auto),
            column-gutter: 12pt,
            align: (left + top, right + top),
            text(font: "Fira Sans", size: 8.2pt, style: "italic", fill: pq-slate, q-name),
            text(font: "Fira Sans", size: 8.5pt, weight: "bold", fill: pq-black, counter(page).display("1")),
          ),
        )
      }
    },
  )

  // Tipografía exclusiva Fira y mayor aire entre párrafos
  set text(
    font: "Fira Sans",
    size: 10pt,
    fill: pq-black,
    lang: "es",
  )
  set par(
    leading: 0.74em,
    spacing: 1.15em,
    justify: true,
  )

  // Monoespaciado en línea: rojo oscuro, sin fondo gris, alineado al texto regular
  show raw.where(block: false): it => text(
    font: "Fira Code",
    size: 8.6pt,
    fill: pq-crimson,
    ligatures: false,
    features: (calt: 0),
    it.text,
  )

  // Ecuaciones en Fira Math, bloques centrados
  show math.equation: set text(font: "Fira Math", size: 10pt)
  show math.equation.where(block: true): it => block(
    width: 100%,
    above: 10pt,
    below: 11pt,
    inset: (y: 3pt),
    align(center, it),
  )

  // Tablas siempre alineadas a la izquierda, sin justificación y con envoltura segura de códigos
  set table(align: left)
  show table: it => {
    set par(justify: false)
    set text(size: 8.6pt)
    show raw.where(block: false): r => text(
      font: "Fira Code",
      size: 7.6pt,
      fill: pq-crimson,
      ligatures: false,
      features: (calt: 0),
      r.text.replace("_", "_" + sym.zws).replace(".", "." + sym.zws),
    )
    it
  }

  // Jerarquía exacta de encabezados (sin numeración a partir del 2, sin '//')
  // H1: Capítulo X: Título. Centrado
  show heading.where(level: 1): it => {
    set text(font: "Fira Sans", size: 19pt, weight: "bold", fill: pq-black)
    align(center, it)
  }
  // H2: Temas centrados en rojo oscuro del libro
  show heading.where(level: 2): it => {
    pagebreak(weak: true)
    block(above: 4pt, below: 12pt, width: 100%, sticky: true)[
      #align(center)[
        #text(font: "Fira Sans", size: 15.5pt, weight: "bold", fill: pq-crimson, hyphenate: false, it.body)
      ]
    ]
  }
  // H3: Carmesí oscuro + línea inferior, sin numerar
  show heading.where(level: 3): it => {
    block(above: 14pt, below: 8pt, stroke: (bottom: 0.6pt + pq-rule-light), inset: (bottom: 3pt), width: 100%, sticky: true)[
      #text(font: "Fira Sans", size: 12.5pt, weight: "bold", fill: pq-crimson, it.body)
    ]
  }
  // H4: Mismo tamaño que H3 (12.5pt), color negro y sin línea
  show heading.where(level: 4): it => {
    block(above: 12pt, below: 6pt, width: 100%, sticky: true)[
      #text(font: "Fira Sans", size: 12.5pt, weight: "bold", fill: pq-black, it.body)
    ]
  }
  // H5: Negrita, tamaño intermedio entre H4 (12.5pt) y texto normal (10pt)
  show heading.where(level: 5): it => {
    block(above: 10pt, below: 5pt, width: 100%, sticky: true)[
      #text(font: "Fira Sans", size: 11pt, weight: "bold", fill: pq-black, it.body)
    ]
  }
  // H6: Texto normal en negrita (10pt)
  show heading.where(level: 6): it => {
    block(above: 8pt, below: 4pt, width: 100%, sticky: true)[
      #text(font: "Fira Sans", size: 10pt, weight: "bold", fill: pq-black, it.body)
    ]
  }

  body
}
