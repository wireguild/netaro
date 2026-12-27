import { useId, useLayoutEffect, useRef, useState } from "react"
import "./styles/emergency.css"
import type { alternativeThemes } from "./themes"

// A few ignition points spread across a flat-top hexagonal lattice.
const origins = [
  [0.1, 0.32],
  [0.9, 0.18],
  [0.68, 0.78],
  [0.22, 0.92],
] as const

export function Emergency({
  theme,
}: {
  theme: keyof typeof alternativeThemes
}) {
  const tile = useId()
  const ref = useRef<SVGSVGElement>(null)
  const [size, setSize] = useState({ width: 0, height: 0 })
  useLayoutEffect(() => {
    const svg = ref.current
    if (!svg) return
    const observer = new ResizeObserver(([entry]) => {
      if (!entry) return
      const { width, height } = entry.contentRect
      setSize({ width, height })
    })
    observer.observe(svg)
    return () => observer.disconnect()
  }, [])
  const { width, height } = size
  const pitch = Math.max(104, Math.min(140, width / 4), width / 18, height / 12)
  const step = (pitch * Math.sqrt(3)) / 2
  const hexagonal = theme === "amber"
  const horizontal = hexagonal ? pitch * 0.75 : pitch
  const columns = Math.ceil(width / horizontal)
  const cells = []
  for (let col = 0; col <= columns; col++) {
    const x = width / 2 + (col - columns / 2) * horizontal
    for (let row = 0; row <= Math.ceil(height / step) + 1; row++) {
      const y = (row - (hexagonal ? (col % 2) / 2 : 0)) * step
      const distance = Math.min(
        ...origins.map(([a, b]) => Math.hypot(x - a * width, y - b * height))
      )
      const delay =
        (distance / Math.max(width, height)) * 3700 +
        ((col * 17 + row * 13) % 11) * 23
      cells.push(
        <use
          key={col + "-" + row}
          href={"#" + tile}
          x={x - pitch / 2}
          y={y - step / 2}
          width={pitch}
          height={step}
          style={{ animationDelay: delay + "ms" }}
        />
      )
    }
  }
  return (
    <svg
      ref={ref}
      aria-hidden="true"
      focusable="false"
      className="emergency-field"
      data-theme={theme}
    >
      <defs>
        <symbol id={tile} viewBox="0 0 140 121">
          {theme === "amber" ? (
            <>
              <path
                fill="currentColor"
                d="M2 60.5 36 2h68l34 58.5-34 58.5H36Z"
              />
              <path fill="#100909" d="M70 13 50 46h40ZM70 108 50 75h40Z" />
              <text
                x="70"
                y="67"
                textAnchor="middle"
                fill="#100909"
                textLength="108"
                lengthAdjust="spacingAndGlyphs"
              >
                EMERGENCY
              </text>
            </>
          ) : theme === "modern" ? (
            <>
              <path fill="currentColor" d="M3 3h134v115H3Z" />
              <path
                stroke="#171717"
                strokeWidth="9"
                d="m4 26 23-23m0 115 110-110M3 76 76 3m1 115 60-60"
              />
              <rect x="3" y="46" width="134" height="30" fill="#171717" />
              <text
                x="70"
                y="67"
                textAnchor="middle"
                fill="currentColor"
                textLength="112"
                lengthAdjust="spacingAndGlyphs"
              >
                CONFIRM
              </text>
            </>
          ) : (
            <>
              <path
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                d="M4 4h132v113H4Z"
              />
              <path
                stroke="currentColor"
                d="M4 34h132M4 87h132M34 4v30M106 87v30"
              />
              <text
                x="70"
                y="67"
                textAnchor="middle"
                fill="currentColor"
                textLength="104"
                lengthAdjust="spacingAndGlyphs"
              >
                CONFIRM
              </text>
            </>
          )}
        </symbol>
      </defs>
      {cells}
    </svg>
  )
}
