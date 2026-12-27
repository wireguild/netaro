import { useEffect, useRef } from "react"
import { useTheme } from "next-themes"
import { NetaroLogo } from "@/components/netaro"
import "./styles/login-field.css"

const grid = ["#2f3ac2", "#1f6192", "#1e8e62", "#2ac448"]
const cells = ["#601c12", "#ba3a1e", "#f4662a"] as const

export function LoginField() {
  const { resolvedTheme } = useTheme()
  if (resolvedTheme !== "amber") return null
  return (
    <div className="login-field" aria-hidden="true">
      <div className="field-band">
        <span>
          <NetaroLogo className="h-[0.8em] w-auto" />
        </span>
      </div>
      <div className="field-mesh">
        <FieldLights />
        <svg width="100%" height="100%" focusable="false">
          <defs>
            <linearGradient id="field-spectrum" x2="0" y2="1">
              {grid.map((color, i) => (
                <stop key={color} offset={i / 3} stopColor={color} />
              ))}
            </linearGradient>
            <pattern
              id="field-grid"
              width="64"
              height="112"
              patternUnits="userSpaceOnUse"
            >
              <path
                d="M0 0v37.33L32 56l32-18.67V0M32 56v37.33L0 112m32-18.67L64 112"
                stroke="white"
                strokeWidth={1.05}
                fill="none"
              />
              <path d="M64 0v37.33" stroke="white" strokeWidth={1.05} />
            </pattern>
            <mask id="field-lines">
              <rect width="100%" height="100%" fill="url(#field-grid)" />
            </mask>
          </defs>
          <rect
            width="100%"
            height="100%"
            fill="url(#field-spectrum)"
            opacity={0.72}
            mask="url(#field-lines)"
          />
        </svg>
      </div>
      <div className="field-band" />
    </div>
  )
}

// Match the SVG lattice: two staggered rows per 64 × 112 tile.
const pitch = 64
const rowHeight = 56
const radius = (rowHeight * 2) / 3

function FieldLights() {
  const ref = useRef<HTMLCanvasElement>(null)
  useEffect(() => {
    const canvas = ref.current
    if (!canvas) return
    const ctx = canvas.getContext("2d")
    if (!ctx) return

    const cell = new Path2D()
    for (let i = 0; i < 6; i++) {
      const angle = (i * Math.PI) / 3
      cell.lineTo(35 * Math.sin(angle), 35 * Math.cos(angle))
    }
    cell.closePath()

    const motion = window.matchMedia("(prefers-reduced-motion: reduce)")
    let width = 0,
      height = 0,
      scale = 1,
      frame = 0,
      last = 0
    let pointer: { x: number; y: number } | undefined
    const waves: { x: number; y: number; start: number }[] = []

    function draw(now: number) {
      if (!ctx || !width || !height) return
      const t = motion.matches ? 0 : now / 1000
      const narrow = width < 720
      const lights = [
        {
          x: width * (0.19 + 0.12 * Math.sin(t * 0.62)),
          y: narrow
            ? height * 0.16
            : height * (0.38 + 0.24 * Math.sin(t * 0.84)),
        },
        {
          x: width * (0.81 + 0.12 * Math.cos(t * 0.54)),
          y: narrow
            ? height * 0.84
            : height * (0.62 + 0.25 * Math.sin(t * 0.73)),
        },
        {
          x: width * (0.5 + 0.37 * Math.sin(t * 0.47)),
          y: height * (0.14 + 0.07 * Math.cos(t)),
        },
      ]
      while (waves[0] && now - waves[0].start > 1300) waves.shift()
      ctx.clearRect(0, 0, width, height)
      for (let row = 0; row * rowHeight < height + radius; row++) {
        const y = row * rowHeight + radius / 2
        for (
          let x = row % 2 ? 0 : pitch / 2;
          x < width + pitch / 2;
          x += pitch
        ) {
          let brightness = 0
          for (const light of lights) {
            const distance =
              ((x - light.x) / 116) ** 2 + ((y - light.y) / 64) ** 2
            if (distance < 5) brightness += Math.exp(-distance)
          }
          if (pointer) {
            const d = ((x - pointer.x) ** 2 + (y - pointer.y) ** 2) / 6400
            brightness += Math.exp(-d)
          }
          for (const wave of waves) {
            const progress = (now - wave.start) / 1300
            const edge = Math.hypot(x - wave.x, y - wave.y) - progress * 530
            brightness += Math.max(0, 1 - Math.abs(edge) / 85) * (1 - progress)
          }
          if (brightness < 0.025) continue
          ctx.fillStyle =
            cells[brightness > 0.66 ? 2 : brightness > 0.25 ? 1 : 0]
          ctx.globalAlpha = Math.min(0.95, Math.sqrt(brightness))
          ctx.setTransform(scale, 0, 0, scale, x * scale, y * scale)
          ctx.fill(cell)
        }
      }
      ctx.setTransform(scale, 0, 0, scale, 0, 0)
    }

    function tick(now: number) {
      if (now - last >= 1000 / 30) {
        draw(now)
        last = now
      }
      frame = requestAnimationFrame(tick)
    }
    const sync = () => {
      cancelAnimationFrame(frame)
      pointer = undefined
      waves.length = 0
      if (document.hidden) return
      width = canvas.clientWidth
      height = canvas.clientHeight
      scale = Math.min(window.devicePixelRatio, 2)
      canvas.width = Math.round(width * scale)
      canvas.height = Math.round(height * scale)
      ctx?.setTransform(scale, 0, 0, scale, 0, 0)
      draw(performance.now())
      if (!motion.matches) frame = requestAnimationFrame(tick)
    }
    function move(event: PointerEvent) {
      if (event.pointerType !== "touch")
        pointer = { x: event.offsetX, y: event.offsetY }
    }
    function leave() {
      pointer = undefined
    }
    function ripple(event: PointerEvent) {
      if (motion.matches || event.button !== 0) return
      if (waves.length === 3) waves.shift()
      waves.push({
        x: event.offsetX,
        y: event.offsetY,
        start: performance.now(),
      })
    }

    const observer = new ResizeObserver(sync)
    observer.observe(canvas)
    motion.addEventListener("change", sync)
    document.addEventListener("visibilitychange", sync)
    canvas.addEventListener("pointermove", move)
    canvas.addEventListener("pointerleave", leave)
    canvas.addEventListener("pointerdown", ripple)
    return () => {
      cancelAnimationFrame(frame)
      observer.disconnect()
      motion.removeEventListener("change", sync)
      document.removeEventListener("visibilitychange", sync)
      canvas.removeEventListener("pointermove", move)
      canvas.removeEventListener("pointerleave", leave)
      canvas.removeEventListener("pointerdown", ripple)
    }
  }, [])
  return <canvas ref={ref} />
}
