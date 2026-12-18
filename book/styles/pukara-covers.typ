// ============================================================================
// Pukara Qhaway — 5 Propuestas de Portadas Vectoriales A4 (Candidatas 1 a 5)
// Impresión optimizada sobre papel blanco / marfil, exclusivamente familia Fira
// y gráficos vectoriales puros con CeTZ 0.5.3.
// ============================================================================

#import "@preview/cetz:0.5.3"

#let _ink = rgb("#1e293b")
#let _slate = rgb("#475569")
#let _muted = rgb("#64748b")
#let _rule = rgb("#cbd5e1")
#let _paper = rgb("#ffffff")

// ----------------------------------------------------------------------------
// Candidata 1: Chakana Andina & Grafo de Fortaleza
// Emblema escalonado andino (Chakana) integrado con perímetro de nodos y anillos.
// ----------------------------------------------------------------------------
#let cover-1-chakana(
  vol-num: "I",
  vol-quechua: "Mask'ay · Rikch'ay",
  vol-title: "Superficie de Ataque, Criptografía e Identidad Base",
  vol-subtitle: "Reconocimiento, OSINT, entropía, KDFs y auditoría de autenticación",
  accent: rgb("#155e75"),
) = {
  box(width: 100%, height: 100%, fill: _paper)[
    // Banda superior fina
    #place(top + left, rect(width: 100%, height: 7mm, fill: accent))

    #pad(x: 22mm, y: 20mm)[
      #align(center)[
        #v(6mm)
        #text(font: "Fira Code", size: 9pt, weight: "bold", tracking: 2.5pt, fill: accent)[
          SERIE DE CIBERSEGURIDAD OFENSIVA Y ARQUITECTURA DEFENSIVA
        ]
        #v(10mm)
        #text(font: "Fira Sans", size: 36pt, weight: "bold", tracking: 2pt, fill: _ink)[
          PUKARA QHAWAY
        ]
        #v(3pt)
        #text(font: "Fira Sans", size: 11.5pt, style: "italic", fill: _slate)[
          Vigilancia y Auditoría de la Fortaleza
        ]

        #v(14mm)

        // Emblema vectorial Chakana + red de perímetro
        #cetz.canvas(length: 1cm, {
          import cetz.draw: *

          // Anillos concéntricos de perímetro defensivo
          circle((0, 0), radius: 4.1, stroke: (paint: _rule, thickness: 0.7pt, dash: "dashed"))
          circle((0, 0), radius: 3.35, stroke: (paint: accent.lighten(40%), thickness: 0.9pt))
          circle((0, 0), radius: 2.6, stroke: (paint: _rule, thickness: 0.5pt))

          // Ejes cardinales finos
          line((-4.5, 0), (4.5, 0), stroke: (paint: _rule, thickness: 0.5pt))
          line((0, -4.5), (0, 4.5), stroke: (paint: _rule, thickness: 0.5pt))

          // Polígono Chakana (cruz andina escalonada de 12 vértices exteriores)
          let pts = (
            (-0.7, 2.1), (0.7, 2.1),
            (0.7, 1.4), (1.4, 1.4), (1.4, 0.7), (2.1, 0.7),
            (2.1, -0.7),
            (1.4, -0.7), (1.4, -1.4), (0.7, -1.4), (0.7, -2.1),
            (-0.7, -2.1),
            (-0.7, -1.4), (-1.4, -1.4), (-1.4, -0.7), (-2.1, -0.7),
            (-2.1, 0.7),
            (-1.4, 0.7), (-1.4, 1.4), (-0.7, 1.4),
          )
          line(..pts, close: true, fill: accent.lighten(88%), stroke: (paint: accent, thickness: 1.8pt))

          // Chakana interior
          let pts-in = (
            (-0.4, 1.2), (0.4, 1.2),
            (0.4, 0.8), (0.8, 0.8), (0.8, 0.4), (1.2, 0.4),
            (1.2, -0.4),
            (0.8, -0.4), (0.8, -0.8), (0.4, -0.8), (0.4, -1.2),
            (-0.4, -1.2),
            (-0.4, -0.8), (-0.8, -0.8), (-0.8, -0.4), (-1.2, -0.4),
            (-1.2, 0.4),
            (-0.8, 0.4), (-0.8, 0.8), (-0.4, 0.8),
          )
          line(..pts-in, close: true, fill: _paper, stroke: (paint: _ink, thickness: 1.1pt))

          // Núcleo central
          circle((0, 0), radius: 0.36, fill: accent, stroke: none)
          circle((0, 0), radius: 0.16, fill: _paper, stroke: none)

          // Nodos perimetrales de auditoría
          for ang in (0deg, 45deg, 90deg, 135deg, 180deg, 225deg, 270deg, 315deg) {
            let x = 3.35 * calc.cos(ang)
            let y = 3.35 * calc.sin(ang)
            circle((x, y), radius: 0.14, fill: _paper, stroke: (paint: accent, thickness: 1.2pt))
          }
          for ang in (22.5deg, 112.5deg, 202.5deg, 292.5deg) {
            let x = 4.1 * calc.cos(ang)
            let y = 4.1 * calc.sin(ang)
            circle((x, y), radius: 0.1, fill: _ink, stroke: none)
          }
        })

        #v(14mm)

        // Bloque del tomo
        #box(
          stroke: (top: 1.6pt + accent, bottom: 0.6pt + accent, left: 0.6pt + accent, right: 0.6pt + accent),
          fill: accent.lighten(93%),
          inset: (x: 14pt, y: 5pt),
          text(font: "Fira Code", size: 10pt, weight: "bold", tracking: 2pt, fill: accent)[
            LIBRO #vol-num · #upper(vol-quechua)
          ],
        )

        #v(10mm)
        #block(width: 92%)[
          #text(font: "Fira Sans", size: 20pt, weight: "bold", fill: _ink, vol-title)
        ]
        #v(5mm)
        #block(width: 85%)[
          #text(font: "Fira Sans", size: 11pt, fill: _slate, vol-subtitle)
        ]

        #v(1fr)
        #line(length: 100%, stroke: 0.7pt + _rule)
        #v(5pt)
        #grid(
          columns: (1fr, auto),
          align: (left, right),
          text(font: "Fira Code", size: 8.2pt, fill: _muted)[VOLUMEN HERMANO DE HATUN YACHAY],
          text(font: "Fira Code", size: 8.2pt, weight: "semibold", fill: accent)[EDICIÓN TÉCNICA IMPRESA · A4],
        )
      ]
    ]
    #place(bottom + left, rect(width: 100%, height: 4mm, fill: _ink))
  ]
}

// ----------------------------------------------------------------------------
// Candidata 2: Murallas de Pukara (Bastiones en Zigzag & Capas de Defensa)
// ----------------------------------------------------------------------------
#let cover-2-fortaleza(
  vol-num: "I",
  vol-quechua: "Mask'ay · Rikch'ay",
  vol-title: "Superficie de Ataque, Criptografía e Identidad Base",
  vol-subtitle: "Reconocimiento, OSINT, entropía, KDFs y auditoría de autenticación",
  accent: rgb("#9a3412"),
) = {
  box(width: 100%, height: 100%, fill: _paper)[
    // Banda vertical izquierda estrecha
    #place(top + left, rect(width: 9mm, height: 100%, fill: _ink))
    #place(top + left, dx: 9mm, rect(width: 2.5mm, height: 100%, fill: accent))

    #pad(left: 26mm, right: 20mm, top: 24mm, bottom: 20mm)[
      #text(font: "Fira Code", size: 9pt, weight: "bold", tracking: 1.8pt, fill: accent, "LIBRO " + vol-num + " // " + upper(vol-quechua))
      #v(8mm)
      #text(font: "Fira Sans", size: 40pt, weight: "bold", fill: _ink)[
        Pukara\ Qhaway
      ]
      #v(4mm)
      #line(length: 52mm, stroke: 2.4pt + accent)
      #v(6mm)
      #text(font: "Fira Sans", size: 12pt, style: "italic", fill: _slate)[
        Vigilancia y Auditoría de la Fortaleza
      ]

      #v(14mm)

      // Ilustración arquitectónica: tres murallas en zigzag tipo Sacsayhuamán
      #cetz.canvas(length: 1cm, {
        import cetz.draw: *

        let draw-wall(y0, amp, col, thick, fill-col) = {
          let pts = ()
          for i in range(0, 15) {
            let x = i * 1.12
            let y = y0 + if calc.rem(i, 2) == 0 { 0 } else { amp }
            pts.push((x, y))
          }
          line(..pts, stroke: (paint: col, thickness: thick))
          // Sombra arquitectónica inferior
          let pts2 = pts.map(((x, y)) => (x, y - 0.35))
          line(..pts2, stroke: (paint: fill-col, thickness: 0.6pt))
          for i in range(0, pts.len()) {
            line(pts.at(i), pts2.at(i), stroke: (paint: fill-col, thickness: 0.5pt))
          }
        }

        // Fondo reticular sutil
        for x in range(0, 16) {
          line((x * 1.05, 0), (x * 1.05, 6.2), stroke: (paint: rgb("#f1f5f9"), thickness: 0.5pt))
        }
        for y in range(0, 7) {
          line((0, y * 1.0), (15.75, y * 1.0), stroke: (paint: rgb("#f1f5f9"), thickness: 0.5pt))
        }

        // Tres niveles de muralla (Perímetro -> Aplicación -> Núcleo)
        draw-wall(4.6, 0.85, _ink, 2.0pt, _rule)
        draw-wall(2.7, 0.85, accent, 2.0pt, accent.lighten(55%))
        draw-wall(0.8, 0.85, _slate, 1.5pt, _rule)

        // Vectores de auditoría atravesando fronteras
        line((2.24, 6.0), (2.24, 3.65), stroke: (paint: accent, thickness: 1.1pt, dash: "dashed"), mark: (end: ">"))
        line((7.84, 6.0), (7.84, 1.75), stroke: (paint: _ink, thickness: 1.1pt, dash: "dashed"), mark: (end: ">"))
        line((13.44, 6.0), (13.44, 4.7), stroke: (paint: accent, thickness: 1.1pt, dash: "dashed"), mark: (end: ">"))
        circle((2.24, 3.55), radius: 0.14, fill: accent, stroke: none)
        circle((7.84, 1.65), radius: 0.14, fill: _ink, stroke: none)
        circle((13.44, 4.6), radius: 0.14, fill: accent, stroke: none)
      })

      #v(14mm)
      #text(font: "Fira Sans", size: 19pt, weight: "bold", fill: _ink, vol-title)
      #v(5mm)
      #block(width: 92%)[
        #text(font: "Fira Sans", size: 10.8pt, fill: _slate, vol-subtitle)
      ]

      #v(1fr)
      #line(length: 100%, stroke: 0.6pt + _rule)
      #v(6pt)
      #grid(
        columns: (1fr, auto),
        text(font: "Fira Sans", size: 8.8pt, weight: "semibold", fill: _ink)[Ciberseguridad Ofensiva · Red Team · Defensa],
        text(font: "Fira Code", size: 8.2pt, fill: accent)[PUKARA-QHAWAY · VOL. #vol-num],
      )
    ]
  ]
}

// ----------------------------------------------------------------------------
// Candidata 3: Monografía Académica Clásica (Banda Estructural & Rigor Formal)
// ----------------------------------------------------------------------------
#let cover-3-academica(
  vol-num: "I",
  vol-quechua: "Mask'ay · Rikch'ay",
  vol-title: "Superficie de Ataque, Criptografía e Identidad Base",
  vol-subtitle: "Reconocimiento, OSINT, entropía, KDFs y auditoría de autenticación",
  accent: rgb("#881337"),
) = {
  box(width: 100%, height: 100%, fill: _paper)[
    // Banda estructural en lomo izquierdo + franja superior fina
    #place(top + left, rect(width: 16mm, height: 100%, fill: accent))
    #place(top + left, dx: 16mm, rect(width: 100%, height: 3mm, fill: _ink))

    // Texto vertical en banda izquierda (número de tomo)
    #place(top + left, dx: 4mm, dy: 24mm,
      text(font: "Fira Code", size: 14pt, weight: "bold", fill: _paper)[#vol-num]
    )

    #pad(left: 30mm, right: 20mm, top: 26mm, bottom: 22mm)[
      #grid(
        columns: (1fr, auto),
        align: (left + bottom, right + bottom),
        text(font: "Fira Sans", size: 10pt, weight: "bold", tracking: 2pt, fill: accent)[MONOGRAFÍA TÉCNICA],
        text(font: "Fira Code", size: 9pt, fill: _slate)[LIBRO #vol-num],
      )
      #v(4pt)
      #line(length: 100%, stroke: 1.5pt + _ink)

      #v(18mm)
      #text(font: "Fira Sans", size: 35pt, weight: "bold", fill: _ink)[PUKARA QHAWAY]
      #v(4mm)
      #text(font: "Fira Sans", size: 13pt, style: "italic", fill: _slate)[
        Vigilancia y Auditoría de la Fortaleza · #vol-quechua
      ]

      #v(14mm)
      #block(
        width: 100%,
        fill: accent.lighten(94%),
        stroke: (left: 3pt + accent, top: 0.5pt + _rule, right: 0.5pt + _rule, bottom: 0.5pt + _rule),
        inset: 14pt,
        {
          text(font: "Fira Sans", size: 18pt, weight: "bold", fill: _ink, vol-title)
          v(6pt)
          text(font: "Fira Sans", size: 10.5pt, fill: _slate, vol-subtitle)
        },
      )

      #v(16mm)

      // Motivo vectorial matemático y de entropía / grafo
      #align(center)[
        #cetz.canvas(length: 1cm, {
          import cetz.draw: *

          // Curva de entropía / distribución estilizada
          line((0, 0), (14, 0), stroke: (paint: _ink, thickness: 0.8pt))
          line((0, 0), (0, 4.4), stroke: (paint: _ink, thickness: 0.8pt))

          for y in (1, 2, 3, 4) {
            line((0, y), (14, y), stroke: (paint: rgb("#e2e8f0"), thickness: 0.5pt, dash: "dotted"))
          }

          // Curva 1 (ataque rápido / Zipf)
          let c1 = ()
          for i in range(0, 29) {
            let x = i * 0.5
            let y = 3.8 * calc.exp(-0.26 * x) + 0.25
            c1.push((x, y))
          }
          line(..c1, stroke: (paint: accent, thickness: 1.8pt))

          // Curva 2 (curva de entropía / defensa en profundidad)
          let c2 = ()
          for i in range(0, 29) {
            let x = i * 0.5
            let y = 3.4 * (1 - calc.exp(-0.22 * x)) + 0.35
            c2.push((x, y))
          }
          line(..c2, stroke: (paint: _ink, thickness: 1.4pt, dash: "dashed"))

          // Intersección marcada
          circle((3.15, 2.02), radius: 0.16, fill: _paper, stroke: (paint: accent, thickness: 1.5pt))
          content((7.2, 4.1), text(font: "Fira Math", size: 9pt, fill: _slate)[$H(X) = - sum p_i log_2 p_i$])
        })
      ]

      #v(1fr)
      #line(length: 100%, stroke: 0.8pt + _ink)
      #v(6pt)
      #grid(
        columns: (1fr, auto),
        text(font: "Fira Sans", size: 8.5pt, fill: _slate)[Ciberseguridad Ofensiva · Red Team · Ingeniería Defensiva],
        text(font: "Fira Code", size: 8.2pt, weight: "bold", fill: accent)[EDICIÓN A4],
      )
    ]
  ]
}

// ----------------------------------------------------------------------------
// Candidata 4: Topología de Superficie de Ataque (Esquema de Ingeniería)
// ----------------------------------------------------------------------------
#let cover-4-topologia(
  vol-num: "I",
  vol-quechua: "Mask'ay · Rikch'ay",
  vol-title: "Superficie de Ataque, Criptografía e Identidad Base",
  vol-subtitle: "Reconocimiento, OSINT, entropía, KDFs y auditoría de autenticación",
  accent: rgb("#1e3a8a"),
) = {
  box(width: 100%, height: 100%, fill: _paper)[
    // Marco técnico perimetral
    #place(top + left, dx: 12mm, dy: 12mm,
      rect(width: 186mm, height: 273mm, stroke: 0.8pt + _rule, fill: none)
    )
    #place(top + left, dx: 12mm, dy: 12mm,
      rect(width: 186mm, height: 9mm, fill: accent.lighten(92%), stroke: (bottom: 0.8pt + accent))
    )

    #pad(x: 20mm, y: 14.5mm)[
      #grid(
        columns: (1fr, auto),
        text(font: "Fira Code", size: 8pt, weight: "bold", fill: accent, "PUKARA QHAWAY // ARQUITECTURA OFENSIVA Y DEFENSIVA"),
        text(font: "Fira Code", size: 8pt, weight: "bold", fill: _ink)[TOMO #vol-num],
      )

      #v(16mm)
      #text(font: "Fira Sans", size: 36pt, weight: "bold", fill: _ink)[PUKARA QHAWAY]
      #v(3mm)
      #text(font: "Fira Code", size: 10pt, fill: accent)[#vol-quechua]

      #v(10mm)
      #line(length: 100%, stroke: 1.5pt + accent)
      #v(8mm)
      #text(font: "Fira Sans", size: 19pt, weight: "bold", fill: _ink, vol-title)
      #v(4mm)
      #text(font: "Fira Sans", size: 10.8pt, fill: _slate, vol-subtitle)

      #v(14mm)

      // Grafo dirigido de superficie de ataque y fronteras de confianza
      #align(center)[
        #cetz.canvas(length: 1cm, {
          import cetz.draw: *

          // Zonas de confianza
          rect((-7.2, -3.6), (-2.6, 3.6), stroke: (paint: _rule, thickness: 0.8pt, dash: "dashed"), fill: rgb("#f8fafc"))
          rect((-2.0, -3.6), (2.4, 3.6), stroke: (paint: accent.lighten(45%), thickness: 0.9pt, dash: "dashed"), fill: accent.lighten(95%))
          rect((3.0, -3.6), (7.2, 3.6), stroke: (paint: _ink, thickness: 0.8pt, dash: "dashed"), fill: rgb("#f8fafc"))

          content((-4.9, 3.15), text(font: "Fira Code", size: 7pt, weight: "bold", fill: _slate)[PERÍMETRO])
          content((0.2, 3.15), text(font: "Fira Code", size: 7pt, weight: "bold", fill: accent)[APLICACIÓN / API])
          content((5.1, 3.15), text(font: "Fira Code", size: 7pt, weight: "bold", fill: _ink)[NÚCLEO / DATOS])

          // Nodos
          let nd(pos, lbl, col) = {
            rect((pos.at(0) - 1.35, pos.at(1) - 0.55), (pos.at(0) + 1.35, pos.at(1) + 0.55),
              fill: _paper, stroke: (paint: col, thickness: 1.1pt))
            content(pos, text(font: "Fira Code", size: 7.5pt, weight: "semibold", fill: col, lbl))
          }

          nd((-4.9, 1.4), "RECON / OSINT", _slate)
          nd((-4.9, -1.4), "PROXY / TLS", _slate)
          nd((0.2, 1.4), "AUTH / CRYPTO", accent)
          nd((0.2, -1.4), "PARSER / EXEC", accent)
          nd((5.1, 1.4), "KERNEL / IAM", _ink)
          nd((5.1, -1.4), "DB / SECRETS", _ink)

          // Aristas dirigidas
          line((-3.55, 1.4), (-1.15, 1.4), stroke: 1pt + accent, mark: (end: ">"))
          line((-3.55, -1.4), (-1.15, -1.4), stroke: 1pt + accent, mark: (end: ">"))
          line((-3.55, 1.1), (-1.15, -1.1), stroke: (paint: _muted, thickness: 0.7pt, dash: "dotted"), mark: (end: ">"))
          line((1.55, 1.4), (3.75, 1.4), stroke: 1pt + _ink, mark: (end: ">"))
          line((1.55, -1.4), (3.75, -1.4), stroke: 1pt + _ink, mark: (end: ">"))
          line((0.2, 0.85), (0.2, -0.85), stroke: 0.8pt + accent, mark: (start: ">", end: ">"))
          line((5.1, 0.85), (5.1, -0.85), stroke: 0.8pt + _ink, mark: (start: ">", end: ">"))
        })
      ]

      #v(1fr)
      #line(length: 100%, stroke: 0.6pt + _rule)
      #v(6pt)
      #grid(
        columns: (1fr, auto),
        text(font: "Fira Sans", size: 8.5pt, style: "italic", fill: _slate)[Vigilancia y Auditoría de la Fortaleza],
        text(font: "Fira Code", size: 8pt, fill: accent)[SPEC-A4 · VOL. #vol-num],
      )
    ]
  ]
}

// ----------------------------------------------------------------------------
// Candidata 5: Doble Marco Minimalista & Sello Geométrico
// ----------------------------------------------------------------------------
#let cover-5-minimal(
  vol-num: "I",
  vol-quechua: "Mask'ay · Rikch'ay",
  vol-title: "Superficie de Ataque, Criptografía e Identidad Base",
  vol-subtitle: "Reconocimiento, OSINT, entropía, KDFs y auditoría de autenticación",
  accent: rgb("#14532d"),
) = {
  box(width: 100%, height: 100%, fill: _paper)[
    // Doble marco editorial de alta imprenta
    #place(top + left, dx: 14mm, dy: 14mm,
      rect(width: 182mm, height: 269mm, stroke: 1.6pt + _ink, fill: none)
    )
    #place(top + left, dx: 17mm, dy: 17mm,
      rect(width: 176mm, height: 263mm, stroke: 0.6pt + accent, fill: none)
    )

    #pad(x: 28mm, y: 28mm)[
      #align(center)[
        #text(font: "Fira Sans", size: 9.5pt, weight: "semibold", tracking: 3pt, fill: accent)[
          LIBRO #vol-num
        ]
        #v(6mm)
        #line(length: 30mm, stroke: 0.8pt + accent)
        #v(14mm)

        #text(font: "Fira Sans", size: 34pt, weight: "bold", tracking: 3.5pt, fill: _ink)[
          PUKARA QHAWAY
        ]
        #v(5mm)
        #text(font: "Fira Sans", size: 11.5pt, style: "italic", fill: _slate)[
          Vigilancia y Auditoría de la Fortaleza
        ]

        #v(20mm)

        // Sello geométrico octogonal limpio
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

          line(..poly(2.8, 22.5deg), close: true, stroke: 1.5pt + _ink, fill: _paper)
          line(..poly(2.45, 22.5deg), close: true, stroke: 0.7pt + accent, fill: accent.lighten(94%))
          line(..poly(1.65, 0deg), close: true, stroke: 1.1pt + accent, fill: _paper)
          circle((0, 0), radius: 0.85, stroke: 0.9pt + _ink, fill: _paper)
          content((0, 0), text(font: "Fira Sans", size: 15pt, weight: "bold", fill: accent)[#vol-num])
        })

        #v(20mm)
        #text(font: "Fira Code", size: 9pt, weight: "semibold", tracking: 1.5pt, fill: accent)[
          #upper(vol-quechua)
        ]
        #v(8mm)
        #block(width: 92%)[
          #text(font: "Fira Sans", size: 19pt, weight: "bold", fill: _ink, vol-title)
        ]
        #v(5mm)
        #block(width: 84%)[
          #text(font: "Fira Sans", size: 10.5pt, fill: _slate, vol-subtitle)
        ]

        #v(1fr)
        #line(length: 40mm, stroke: 0.6pt + _rule)
        #v(6mm)
        #text(font: "Fira Sans", size: 8.8pt, fill: _muted)[
          Ciberseguridad Ofensiva · Red Team · Arquitectura Defensiva
        ]
      ]
    ]
  ]
}

// ----------------------------------------------------------------------------
// Selector Unificado de Portada (candidate: 1..5)
// ----------------------------------------------------------------------------
#let render-cover(
  candidate: 1,
  vol-num: "I",
  vol-quechua: "Mask'ay · Rikch'ay",
  vol-title: "Superficie de Ataque, Criptografía e Identidad Base",
  vol-subtitle: "",
  accent: rgb("#155e75"),
) = {
  let c = int(candidate)
  if c == 2 {
    cover-2-fortaleza(vol-num: vol-num, vol-quechua: vol-quechua, vol-title: vol-title, vol-subtitle: vol-subtitle, accent: accent)
  } else if c == 3 {
    cover-3-academica(vol-num: vol-num, vol-quechua: vol-quechua, vol-title: vol-title, vol-subtitle: vol-subtitle, accent: accent)
  } else if c == 4 {
    cover-4-topologia(vol-num: vol-num, vol-quechua: vol-quechua, vol-title: vol-title, vol-subtitle: vol-subtitle, accent: accent)
  } else if c == 5 {
    cover-5-minimal(vol-num: vol-num, vol-quechua: vol-quechua, vol-title: vol-title, vol-subtitle: vol-subtitle, accent: accent)
  } else {
    cover-1-chakana(vol-num: vol-num, vol-quechua: vol-quechua, vol-title: vol-title, vol-subtitle: vol-subtitle, accent: accent)
  }
}

// ----------------------------------------------------------------------------
// Portada Definitiva de la Serie (Estilo 2 Modificado — Pukara Qhaway I..III)
// ----------------------------------------------------------------------------
#let render-book-cover(
  vol-num: "I",
  quechua-list: "MASK'AY · RIKCH'AY · PAKAY · CHIMPUY · KICHAY · CH'UYA",
  book-subtitle-es: "Ciberseguridad Ofensiva I",
  author: "Gerardo M. Venegas",
  graphic-variant: 1,
  bottom-title: "Superficie de Exposición, Criptografía e Identidad",
  bottom-overview: "",
  accent: rgb("#155e75"),
) = {
  box(width: 100%, height: 100%, fill: _paper)[
    // Banda vertical estructural izquierda (Estilo 2)
    #place(top + left, rect(width: 9mm, height: 100%, fill: _ink))
    #place(top + left, dx: 9mm, rect(width: 2.5mm, height: 100%, fill: accent))

    #pad(left: 25mm, right: 19mm, top: 22mm, bottom: 20mm)[
      // Solo nombres quechuas de los capítulos del libro (sin "Libro X")
      #text(font: "Fira Code", size: 8.2pt, weight: "bold", tracking: 1.4pt, fill: accent, quechua-list)

      #v(9mm)
      // Título en una sola línea: Pukara Qhaway I / II / III
      #text(font: "Fira Sans", size: 32pt, weight: "bold", fill: _ink, hyphenate: false)[
        Pukara Qhaway #vol-num
      ]

      #v(4mm)
      #line(length: 52mm, stroke: 2.4pt + accent)

      #v(5mm)
      #text(font: "Fira Sans", size: 13.5pt, style: "italic", fill: _slate, book-subtitle-es)
      #v(3mm)
      #text(font: "Fira Sans", size: 11pt, weight: "semibold", fill: _ink, author)

      #v(13mm)

      // Gráfico vectorial semi-abstracto representativo del tomo
      #cetz.canvas(length: 1cm, {
        import cetz.draw: *

        // Retícula sutil de fondo
        for x in range(0, 17) {
          line((x * 1.0, 0), (x * 1.0, 6.4), stroke: (paint: rgb("#f1f5f9"), thickness: 0.5pt))
        }
        for y in range(0, 7) {
          line((0, y * 1.05), (16.0, y * 1.05), stroke: (paint: rgb("#f1f5f9"), thickness: 0.5pt))
        }

        if graphic-variant == 1 {
          // Libro I: Escudo de Perímetro -> Llave y Sello X.509 -> Motor de Datos y Árbol de Consulta
          // 1) Bloque izquierdo: Escudo geométrico de perímetro
          let sh = ((2.6, 5.1), (4.1, 4.4), (3.85, 2.1), (2.6, 1.3), (1.35, 2.1), (1.1, 4.4))
          line(..sh, close: true, fill: accent.lighten(92%), stroke: (paint: _ink, thickness: 1.5pt))
          let sh-in = ((2.6, 4.55), (3.6, 4.05), (3.42, 2.35), (2.6, 1.78), (1.78, 2.35), (1.6, 4.05))
          line(..sh-in, close: true, fill: _paper, stroke: (paint: accent, thickness: 1.0pt))
          circle((2.6, 3.2), radius: 0.42, fill: accent, stroke: none)
          circle((2.6, 3.2), radius: 0.16, fill: _paper, stroke: none)
          for py in (2.2, 3.2, 4.2) {
            line((0.4, py), (1.25, py), stroke: (paint: _slate, thickness: 0.9pt), mark: (end: ">"))
            circle((0.4, py), radius: 0.1, fill: accent, stroke: none)
          }

          // Flecha Perímetro -> Criptografía/PKI
          line((4.15, 3.2), (5.75, 3.2), stroke: (paint: accent, thickness: 1.4pt), mark: (end: ">"))

          // 2) Bloque central: Certificado X.509 y Candado Criptográfico
          rect((5.85, 1.55), (9.95, 4.9), fill: _paper, stroke: (paint: _ink, thickness: 1.4pt))
          rect((5.85, 4.25), (9.95, 4.9), fill: accent.lighten(88%), stroke: (paint: _ink, thickness: 1.0pt))
          // Líneas simuladas de atributos X.509
          line((6.25, 3.65), (8.2, 3.65), stroke: (paint: _ink, thickness: 1.2pt))
          line((6.25, 3.15), (7.8, 3.15), stroke: (paint: _slate, thickness: 0.9pt))
          line((6.25, 2.65), (7.5, 2.65), stroke: (paint: _slate, thickness: 0.9pt))
          // Candado integrado abajo izquierda
          arc((6.75, 1.95), start: 0deg, stop: 180deg, radius: 0.25, stroke: (paint: accent, thickness: 1.2pt))
          rect((6.2, 1.7), (6.8, 2.02), fill: accent, stroke: none)
          // Sello circular de firma PKI
          circle((9.05, 2.65), radius: 0.56, fill: accent.lighten(92%), stroke: (paint: accent, thickness: 1.3pt))
          circle((9.05, 2.65), radius: 0.22, fill: accent, stroke: none)

          // Flecha Criptografía/PKI -> Motor de Datos
          line((10.0, 3.2), (11.55, 3.2), stroke: (paint: accent, thickness: 1.4pt), mark: (end: ">"))

          // 3) Bloque derecho: Base de datos y árbol sintáctico de consultas
          // Cilindro de datos
          rect((11.75, 1.65), (14.45, 3.35), fill: _paper, stroke: (paint: _ink, thickness: 1.3pt))
          rect((11.75, 2.85), (14.45, 3.35), fill: accent.lighten(90%), stroke: (paint: _ink, thickness: 1.1pt))
          line((11.75, 2.3), (14.45, 2.3), stroke: (paint: _rule, thickness: 0.8pt))
          // Árbol sintáctico AST verificado arriba
          let r = (13.1, 5.25)
          let c1 = (12.2, 4.25)
          let c2 = (14.0, 4.25)
          line(r, c1, stroke: (paint: accent, thickness: 1.1pt))
          line(r, c2, stroke: (paint: accent, thickness: 1.1pt))
          line(c1, (13.1, 3.4), stroke: (paint: _slate, thickness: 0.9pt, dash: "dotted"))
          line(c2, (13.1, 3.4), stroke: (paint: _slate, thickness: 0.9pt, dash: "dotted"))
          circle(r, radius: 0.2, fill: _ink, stroke: none)
          circle(c1, radius: 0.17, fill: _paper, stroke: (paint: accent, thickness: 1.4pt))
          circle(c2, radius: 0.17, fill: _paper, stroke: (paint: accent, thickness: 1.4pt))

          // Arco superior de verificación continua
          line((2.6, 5.15), (7.9, 5.8), (13.1, 5.45), stroke: (paint: _slate, thickness: 0.9pt, dash: "dashed"), mark: (end: ">"))
        } else if graphic-variant == 2 {
          // Libro II: Planos de aislamiento de origen y flujos distribuidos asíncronos
          for px in (3.2, 7.2, 11.2, 14.4) {
            line((px, 0.4), (px, 6.0), stroke: (paint: _ink, thickness: 1.4pt))
            line((px + 0.18, 0.7), (px + 0.18, 5.7), stroke: (paint: _rule, thickness: 0.6pt))
          }
          // Bandas paralelas de colas y eventos
          for (idx, y0) in (1.3, 2.55, 3.8, 5.05).enumerate() {
            let col = if calc.rem(idx, 2) == 0 { accent } else { _ink }
            line((0.4, y0), (15.6, y0), stroke: (paint: col, thickness: 1.6pt))
            for bx in (1.5 + idx * 0.4, 5.1, 9.2 - idx * 0.3, 12.8) {
              rect((bx - 0.38, y0 - 0.22), (bx + 0.38, y0 + 0.22), fill: _paper, stroke: (paint: col, thickness: 1.2pt))
            }
          }
          // Compuertas de validación en los planos
          for (px, py) in ((3.2, 2.55), (7.2, 3.8), (11.2, 1.3), (11.2, 5.05), (14.4, 3.8)) {
            circle((px, py), radius: 0.22, fill: accent, stroke: (paint: _paper, thickness: 1.2pt))
          }
          // Arco de aislamiento superior
          line((3.2, 5.05), (7.2, 5.8), (11.2, 5.05), stroke: (paint: accent.lighten(25%), thickness: 1.0pt, dash: "dashed"))
          line((7.2, 1.3), (11.2, 0.55), (14.4, 1.3), stroke: (paint: _slate, thickness: 0.9pt, dash: "dashed"))
        } else {
          // Libro III: Estratos de memoria/kernel y murallas zigzag Pukara con vectores de telemetría
          let draw-wall(y0, amp, col, thick, subcol) = {
            let pts = ()
            for i in range(0, 15) {
              let x = i * 1.14
              let y = y0 + if calc.rem(i, 2) == 0 { 0 } else { amp }
              pts.push((x, y))
            }
            line(..pts, stroke: (paint: col, thickness: thick))
            let pts2 = pts.map(((x, y)) => (x, y - 0.32))
            line(..pts2, stroke: (paint: subcol, thickness: 0.6pt))
            for i in range(0, pts.len()) {
              line(pts.at(i), pts2.at(i), stroke: (paint: subcol, thickness: 0.45pt))
            }
          }

          draw-wall(4.65, 0.85, _ink, 1.9pt, _rule)
          draw-wall(2.75, 0.85, accent, 1.9pt, accent.lighten(55%))
          draw-wall(0.85, 0.85, _slate, 1.5pt, _rule)

          // Bloques abstractos de marcos de memoria y sondas eBPF
          for (mx, my) in ((2.28, 3.6), (7.98, 1.7), (13.68, 4.65)) {
            line((mx, 6.2), (mx, my + 0.2), stroke: (paint: accent, thickness: 1.1pt, dash: "dashed"), mark: (end: ">"))
            rect((mx - 0.32, my - 0.32), (mx + 0.32, my + 0.32), fill: _paper, stroke: (paint: _ink, thickness: 1.3pt))
            circle((mx, my), radius: 0.13, fill: accent, stroke: none)
          }
        }
      })

      #v(13mm)
      #set align(left)
      #set par(justify: false)
      #text(font: "Fira Sans", size: 17.5pt, weight: "bold", fill: _ink, hyphenate: false, bottom-title)
      #v(4.5mm)
      #block(width: 94%)[
        #set par(justify: false, leading: 0.68em)
        #text(font: "Fira Sans", size: 10pt, fill: _slate, bottom-overview)
      ]

      #v(1fr)
      // Únicamente la línea horizontal inferior, nada debajo
      #line(length: 100%, stroke: 0.7pt + _rule)
    ]
  ]
}
