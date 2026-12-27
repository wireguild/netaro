import { useLayoutEffect, useRef } from "react"

type Matrix = {
  getModuleCount(): number
  isDark(row: number, col: number): boolean
}

type Props = {
  label: string
  className: string
  margin?: number
} & ({ matrix: Matrix; src?: never } | { src: string; matrix?: never })

// /export renders six pixels per module with a four-module quiet zone.
// Sample module centres so the profile never needs to be decoded in JS.
function readExport(image: HTMLImageElement): Matrix {
  const size = image.naturalWidth
  const cell = 6
  const center = 4 * cell + cell / 2
  const count = size / cell - 8
  if (
    size !== image.naturalHeight ||
    count < 21 ||
    count > 177 ||
    count % 4 !== 1
  )
    throw Error()
  const buffer = document.createElement("canvas")
  buffer.width = buffer.height = size
  const ctx = buffer.getContext("2d")
  if (!ctx) throw Error()
  ctx.drawImage(image, 0, 0)
  const { data } = ctx.getImageData(0, 0, size, size)
  const pixels = new DataView(data.buffer, data.byteOffset, data.byteLength)
  return {
    getModuleCount: () => count,
    isDark: (row, col) =>
      pixels.getUint8(
        4 * ((row * cell + center) * size + col * cell + center)
      ) < 128,
  }
}

// Ripple motion adapted from https://beui.dev/components/motion/qr-code
function ripple(canvas: HTMLCanvasElement, matrix: Matrix, margin: number) {
  const ctx = canvas.getContext("2d")
  if (!ctx) return
  const n = matrix.getModuleCount()
  const extent = n + 2 * margin
  const cell = Math.max(
    6,
    Math.ceil((canvas.clientWidth * devicePixelRatio) / extent)
  )
  canvas.width = canvas.height = extent * cell
  ctx.scale(cell, cell)
  ctx.translate(extent / 2, extent / 2)
  const pieces: { x: number; y: number; eye: boolean; distance: number }[] = []
  let reach = 0
  for (let row = 0; row < n; row++) {
    for (let col = 0; col < n; col++) {
      if (!matrix.isDark(row, col)) continue
      const eye =
        (row < 7 && (col < 7 || col >= n - 7)) || (row >= n - 7 && col < 7)
      if (
        eye &&
        !((col === 0 || col === n - 7) && (row === 0 || row === n - 7))
      )
        continue
      const offset = (eye ? 3.5 : 0.5) - n / 2
      const x = col + offset
      const y = row + offset
      const distance = Math.hypot(x, y)
      reach = Math.max(reach, distance)
      pieces.push({ x, y, eye, distance })
    }
  }

  const spread = 600
  const arrival = 500
  const duration = spread + arrival
  const start = performance.now()
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)")
  let frame = 0
  const draw = (now: number) => {
    const elapsed = reduced.matches ? duration : now - start
    ctx.globalAlpha = 1
    ctx.fillStyle = "#fff"
    ctx.fillRect(-extent / 2, -extent / 2, extent, extent)
    ctx.fillStyle = "#000"
    const wave = elapsed / spread
    if (wave > 0 && wave < 1) {
      ctx.globalAlpha = 0.22 * Math.sin(Math.PI * wave)
      ctx.lineWidth = 1.5 / cell
      ctx.beginPath()
      ctx.arc(0, 0, wave * reach, 0, Math.PI * 2)
      ctx.stroke()
    }
    for (const { x, y, eye, distance } of pieces) {
      const t = Math.min(1, (elapsed - (spread * distance) / reach) / arrival)
      if (t <= 0) continue
      const k =
        t === 1
          ? 1
          : (1 - (1 + 7 * t) * Math.exp(-7 * t)) / (1 - 8 * Math.exp(-7))
      ctx.globalAlpha = Math.min(1, t * 4)
      if (eye) {
        ctx.beginPath()
        for (const [half, radius] of [
          [3.44, 1],
          [2.44, 0.65],
          [1.44, 0.3],
        ] as const) {
          ctx.roundRect(
            x - half * k,
            y - half * k,
            2 * half * k,
            2 * half * k,
            radius * k
          )
        }
        ctx.fill("evenodd")
      } else {
        const side = 0.88 * k
        ctx.beginPath()
        ctx.roundRect(
          x - side / 2,
          y - side / 2,
          side,
          side,
          side * (0.5 - 0.18 * k)
        )
        ctx.fill()
      }
    }
    if (elapsed < duration) frame = requestAnimationFrame(draw)
  }
  draw(start)
  return () => cancelAnimationFrame(frame)
}

export function RippleQR({ matrix, src, label, className, margin = 4 }: Props) {
  const ref = useRef<HTMLCanvasElement>(null)
  useLayoutEffect(() => {
    const canvas = ref.current
    if (!canvas) return
    if (matrix) return ripple(canvas, matrix, margin)
    const image = new Image()
    let stop: (() => void) | undefined
    image.onload = () => {
      try {
        stop = ripple(canvas, readExport(image), margin)
      } catch {
        canvas.width = canvas.height = image.naturalWidth
        canvas.getContext("2d")?.drawImage(image, 0, 0)
      }
    }
    image.src = src
    return () => {
      image.onload = null
      stop?.()
    }
  }, [matrix, src, margin])
  return (
    <canvas
      ref={ref}
      role="img"
      aria-label={label}
      className={"block aspect-square rounded-xl bg-white " + className}
    />
  )
}
