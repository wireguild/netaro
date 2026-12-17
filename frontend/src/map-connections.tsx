import { useIsMobile } from "./hooks/use-mobile"
import { Hint } from "@/components/ui/hint"
import {
  memo,
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent,
} from "react"
import {
  Cable,
  Globe2,
  Laptop,
  Maximize2,
  Minus,
  Plus,
  Server,
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { ButtonGroup } from "@/components/ui/button-group"
import { cn } from "@/lib/utils"
import type { RecordData } from "./api"
import { tr } from "./locale"
import "./styles/synapse.css"

export type MapPoint = {
  id: string
  label: string
  detail: string
  group: "client" | "router" | "exit"
  status: string
  data: RecordData
}

type Lane = {
  synapse: boolean
  side: "client" | "exit"
  points: MapPoint[]
  height: number
  width: number
  level: number
  selected?: string
  pick: (group: MapPoint["group"], id: string) => void
}

function density(count: number, width: number, height: number) {
  const capacity =
    Math.max(1, Math.floor((width - 4) / 98)) * Math.floor(height / 36)
  if (count * 56 <= height) return 2
  if (count * 36 <= height) return 1
  return count <= capacity ? 0 : -1
}

export function connected(point: MapPoint) {
  return ["online", "up", "running", "ok"].includes(point.status)
}

function summary(point: Pick<MapPoint, "label" | "detail">) {
  return point.label === point.detail
    ? point.label
    : point.label + " · " + point.detail
}

// Links stay inside the viewport even when a lane contains thousands of rows.
// For a grid, draw a branch per row rather than crossing neighbouring buttons.
type BranchProps = Omit<Lane, "level" | "pick"> & {
  columns: number
  pitch: number
  offset: number
}

function Branches(props: BranchProps) {
  const { points, side, height, selected, columns, pitch, offset } = props
  const first = Math.max(0, Math.floor(offset / pitch))
  const last = Math.min(
    Math.ceil(points.length / columns),
    Math.ceil((offset + height) / pitch)
  )
  if (props.synapse)
    return (
      <SynapseRail
        {...props}
        width={props.width / 2}
        first={first}
        last={last}
      />
    )
  const branches = []
  for (let row = first; row < last; row++) {
    const group = points.slice(row * columns, (row + 1) * columns)
    const active = group.some(connected)
    const chosen = group.some((point) => point.id === selected)
    const y = (row + 0.5) * pitch - offset
    branches.push(
      <path
        key={row}
        d={`M0 ${y} C50 ${y} 50 ${height / 2} 100 ${height / 2}`}
        vectorEffect="non-scaling-stroke"
        strokeWidth={chosen ? 2.5 : 1.25}
        strokeDasharray={active ? undefined : "4 4"}
        opacity={chosen ? 1 : active ? 0.58 : 0.35}
      />
    )
  }
  return (
    <svg
      aria-hidden
      className={cn(
        "pointer-events-none absolute top-0 h-full w-1/2 fill-none stroke-current",
        side === "client"
          ? "left-full text-foreground"
          : "right-full -scale-x-100 text-chart-2"
      )}
      preserveAspectRatio="none"
      viewBox={`0 0 100 ${height}`}
    >
      {branches}
    </svg>
  )
}

// The rail is mirrored on the exit side. Its origin is the inner edge
// of the node column, and the gateway sits at x = width.
function SynapseRail({
  points,
  side,
  height,
  selected,
  columns,
  pitch,
  offset,
  first,
  last,
  width,
}: BranchProps & {
  first: number
  last: number
}) {
  const center = height / 2
  const bus = width * 0.18
  const rows = Math.ceil(points.length / columns)
  const traces = []
  const contacts = []
  const compact = width < 85
  const rowY = (row: number) => (row + 0.5) * pitch - offset
  for (let row = first; row < last; row++) {
    const group = points.slice(row * columns, (row + 1) * columns)
    const selection = group.find((p) => p.id === selected)
    const chosen = Boolean(selection)
    const active = selection ? connected(selection) : group.some(connected)
    const y = rowY(row)
    const tracePath = `M0 ${y} H${bus} V${center} H${width}`
    const trace = (
      <g
        key={row}
        className="synapse-trace"
        data-selected={chosen}
        data-live={active}
      >
        <path d={tracePath} />
        {chosen && active && (
          <path className="synapse-pulse" pathLength={100} d={tracePath} />
        )}
        <rect x={bus - 2.5} y={y - 2.5} width="5" height="5" />
      </g>
    )
    if (chosen) traces.push(trace)
    else traces.unshift(trace)
  }
  // Unwired contacts have no device label, status light or interaction.
  if (!compact) {
    const halfRows = Math.max(1, Math.floor((center - 14) / 41))
    const spacing = (center - 18) / halfRows
    const length = Math.min(width * 0.55, 86)
    for (let i = -halfRows; i <= halfRows; i++) {
      const y = center + i * spacing
      const nearest = Math.round((y + offset) / pitch - 0.5)
      const occupied =
        nearest >= 0 && nearest < rows && Math.abs(y - rowY(nearest)) < 40
      const socket = (x: number, angle: number) => (
        <g transform={`translate(${x} ${y}) rotate(${angle})`}>
          <rect x={-length / 2} y="-3" width={length} height="6" rx="3" />
          <circle r="4" />
          <circle r="1.25" fill="currentColor" stroke="none" />
        </g>
      )
      contacts.push(
        <g key={i} className="synapse-spare">
          {!occupied && (
            <>
              {socket(-width * 0.31, -18)}
              {width > 110 && (
                <>
                  {socket(-width * 1.52, 18)}
                  <path
                    className="synapse-jumper"
                    d={`M${-width * 1.52 + length * 0.5} ${y + length * 0.16} H${-width * 0.98} l8 -8 H${-width * 0.72}`}
                  />
                </>
              )}
            </>
          )}
          {(y < center - 32 || y > center + 65) && (
            <>
              {socket(width * 0.6, 18)}
              <path
                className="synapse-jumper"
                d={`M${bus + 4} ${y - 9} H${width * 0.6 - length * 0.5 - 2}`}
              />
            </>
          )}
          {!occupied && <path d={`M${bus - 6} ${y}h12`} />}
        </g>
      )
    }
  }
  return (
    <svg
      aria-hidden
      className={cn(
        "synapse-rail pointer-events-none absolute top-0 h-full w-1/2 overflow-visible",
        side === "client" ? "left-full" : "right-full -scale-x-100"
      )}
    >
      <path
        className="synapse-bus"
        d={`M${bus} 0V${height} M${bus + 4} 0v${center - 18}l12 12 M${bus + 4} ${height}V${center + 18}l12 -12`}
      />
      {width > 110 && rows <= 1 && (
        <path
          className="synapse-bus"
          d={`M${-width * 0.97} 0V${center - 27} M${-width * 0.97} ${height}V${center + 27}`}
        />
      )}
      {contacts}
      {traces}
    </svg>
  )
}

const PointButtons = memo(function PointButtons({
  points,
  side,
  pick,
  selected,
  level,
  tabStop,
  markerStart,
  markerEnd,
  setFocused,
}: Omit<Lane, "height" | "width" | "synapse"> & {
  tabStop: number
  markerStart: number
  markerEnd: number
  setFocused: (id: string) => void
}) {
  return points.map((point, index) => (
    <PointButton
      key={point.id}
      id={point.id}
      label={point.label}
      detail={point.detail}
      up={connected(point)}
      index={index}
      side={side}
      level={level}
      pressed={selected === point.id}
      tabbable={index === tabStop}
      drawMarker={
        index === tabStop ||
        selected === point.id ||
        (index >= markerStart && index < markerEnd)
      }
      pick={pick}
      setFocused={setFocused}
    />
  ))
})

const PointButton = memo(function PointButton({
  id,
  label,
  detail,
  up,
  index,
  side,
  level,
  pressed,
  tabbable,
  drawMarker,
  pick,
  setFocused,
}: Pick<Lane, "side" | "level" | "pick"> & {
  id: string
  label: string
  detail: string
  up: boolean
  index: number
  pressed: boolean
  tabbable: boolean
  drawMarker: boolean
  setFocused: (id: string) => void
}) {
  const symbols = level === -1
  const detailed = level === 2
  const Icon = side === "client" ? Laptop : id === "direct" ? Globe2 : Cable
  const title = summary({ label, detail })
  return (
    <Button
      variant="outline"
      type="button"
      data-index={index}
      data-live={up}
      data-port={
        (side === "client" ? "C" : "E") + String(index + 1).padStart(2, "0")
      }
      data-density={level}
      data-map-node={side}
      aria-pressed={pressed}
      data-preview={title}
      aria-label={detailed ? undefined : title}
      tabIndex={tabbable ? 0 : -1}
      onFocus={() => setFocused(id)}
      onClick={() => pick(side, id)}
      className={cn(
        "@container w-full max-w-56 justify-start gap-1.5 bg-card px-1 text-left aria-pressed:border-primary aria-pressed:ring-1 aria-pressed:ring-primary",
        side === "client" ? "justify-self-end" : "justify-self-start",
        !up && "border-dashed",
        detailed ? "h-12" : level === 1 ? "h-8" : "h-7",
        symbols && "max-w-9 justify-center justify-self-center"
      )}
    >
      {drawMarker && (
        <span
          className={cn(
            "relative grid shrink-0 place-items-center rounded",
            detailed ? "size-7 @max-[128px]:hidden" : "size-4",
            side === "exit" ? "text-chart-2" : "text-foreground",
            detailed && (side === "exit" ? "bg-chart-2/10" : "bg-muted")
          )}
        >
          <Icon className="size-4" aria-hidden />
          <i
            className={cn(
              "absolute -right-1 -bottom-1 size-2.5 rounded-full border-2 border-card",
              up ? "bg-chart-2" : "bg-muted-foreground"
            )}
          />
        </span>
      )}
      {!symbols && (
        <span className="grid min-w-0 flex-1">
          <strong className="truncate text-xs/4 font-semibold">{label}</strong>
          {detailed && (
            <small className="truncate font-mono text-[11px]/4 text-muted-foreground @max-[100px]:line-clamp-2 @max-[100px]:leading-3 @max-[100px]:whitespace-normal">
              {detail}
            </small>
          )}
        </span>
      )}
    </Button>
  )
})

const PointLane = memo(function PointLane({
  synapse,
  layoutWidth,
  points,
  side,
  height,
  width,
  level,
  selected,
  pick,
}: Lane & { layoutWidth: number }) {
  const viewport = useRef<HTMLDivElement>(null)
  const [offset, setOffset] = useState(0)
  const [focused, setFocused] = useState("")
  const symbols = level === -1
  const detailed = level === 2
  const cellWidth = symbols ? 30 : level === 0 ? 98 : Infinity
  const columns = Math.min(
    Math.max(1, points.length),
    Math.max(1, Math.floor((layoutWidth - 4) / cellWidth))
  )
  const rows = Math.ceil(points.length / columns)
  const mobile = useIsMobile()
  const pitch = Math.max(
    detailed ? 56 : mobile ? 48 : symbols ? 32 : 36,
    height / Math.max(1, rows)
  )
  const index = points.findIndex((point) => point.id === selected)
  const current = points.findIndex((point) => point.id === focused)
  const tabStop = current >= 0 ? current : Math.max(0, index)
  // Keep the roving tab stop and selection mounted. Only compact buttons
  // have purely decorative children and fixed dimensions.
  const windowMarkers = symbols && !synapse
  const markerStart = windowMarkers
    ? Math.max(0, Math.floor((offset - height) / pitch) * columns)
    : 0
  const markerEnd = windowMarkers
    ? Math.min(
        points.length,
        Math.ceil((offset + 2 * height) / pitch) * columns
      )
    : points.length

  useLayoutEffect(() => {
    const host = viewport.current
    if (!host) return
    if (index >= 0) {
      const top = Math.floor(index / columns) * pitch
      if (top < host.scrollTop || top + pitch > host.scrollTop + height)
        host.scrollTop = top + (pitch - height) / 2
    }
    setOffset(host.scrollTop)
  }, [columns, pitch, selected, height, index])

  function navigate(event: KeyboardEvent<HTMLDivElement>) {
    const moves: Record<string, number> = {
      ArrowUp: tabStop - columns,
      ArrowDown: tabStop + columns,
      ArrowLeft: tabStop - 1,
      ArrowRight: tabStop + 1,
      Home: 0,
      End: points.length - 1,
    }
    const next = moves[event.key]
    if (
      typeof next !== "number" ||
      event.altKey ||
      event.metaKey ||
      event.ctrlKey
    )
      return
    event.preventDefault()
    const index = Math.max(0, Math.min(next, points.length - 1))
    viewport.current
      ?.querySelector<HTMLButtonElement>(`[data-index="${index}"]`)
      ?.focus()
  }

  return (
    <div className="relative min-w-0">
      <Branches
        synapse={synapse}
        width={width}
        points={points}
        side={side}
        height={height}
        columns={columns}
        pitch={pitch}
        offset={offset}
        selected={selected}
      />
      <div
        ref={viewport}
        role="group"
        aria-label={side === "client" ? tr("Клиенты") : tr("Выходы")}
        onKeyDown={navigate}
        onScroll={(event) => setOffset(event.currentTarget.scrollTop)}
        className="grid [scrollbar-width:thin] items-center gap-x-1 overflow-x-hidden overflow-y-auto px-1"
        style={{
          height,
          gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))`,
          gridAutoRows: pitch,
        }}
      >
        <PointButtons
          points={points}
          side={side}
          pick={pick}
          selected={selected}
          level={level}
          tabStop={tabStop}
          markerStart={markerStart}
          markerEnd={markerEnd}
          setFocused={setFocused}
        />
      </div>
    </div>
  )
})

export function ConnectionMap({
  synapse,
  clients,
  exits,
  router,
  selected,
  pick,
}: {
  synapse: boolean
  clients: MapPoint[]
  exits: MapPoint[]
  router: MapPoint
  selected: MapPoint
  pick: Lane["pick"]
}) {
  const [zoom, setZoom] = useState(0)
  const [preview, setPreview] = useState("")
  const count = Math.max(clients.length, exits.length)
  const diagram = useRef<HTMLDivElement>(null)
  const [size, setSize] = useState({ width: 0, height: 0 })
  useLayoutEffect(() => {
    const host = diagram.current
    if (!host) return
    // Give the first frame real lane dimensions before the observer fires.
    const initial = host.getBoundingClientRect()
    setSize({
      width: Math.floor(initial.width),
      height: Math.floor(initial.height),
    })
    const resize = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect
      const w = Math.floor(width)
      const h = Math.floor(height)
      setSize((prev) =>
        prev.width === w && prev.height === h ? prev : { width: w, height: h }
      )
    })
    resize.observe(host)
    return () => resize.disconnect()
  }, [])
  // Pick a layout once for the available space. Zoom scales the same scene
  // (including the hub and edges), so no point changes rows or loses its label.
  const scale = 1 + zoom / 10
  const sceneWidth = Math.floor(size.width / Math.max(1, scale))
  const height = Math.max(1, Math.floor(size.height / Math.max(1, scale)))
  const width = size.width / 3
  const clientLevel = density(clients.length, width, size.height)
  const exitLevel = density(exits.length, width, size.height)
  const minZoom = -2
  const maxZoom = 2
  function describe(target: EventTarget) {
    if (!(target instanceof Element)) return
    const node = target.closest<HTMLButtonElement>("[data-map-node]")
    const name = node?.querySelector("strong")
    const detail = node?.querySelector("small")
    setPreview(
      !detail ||
        detail.scrollWidth > detail.clientWidth ||
        (name && name.scrollWidth > name.clientWidth)
        ? (node?.dataset.preview ?? "")
        : ""
    )
  }
  return (
    <div
      data-map-viewport
      data-synapse={synapse || undefined}
      className="relative isolate flex min-w-0 flex-col justify-center bg-muted/50 [background-image:radial-gradient(var(--border)_1px,transparent_1px)] [background-size:18px_18px] text-foreground"
    >
      <div
        ref={diagram}
        className="relative mx-1 mt-2 grow overflow-hidden sm:mx-2"
        style={{ minHeight: Math.max(312, Math.min(448, count * 56)) }}
      >
        <div
          role="group"
          aria-label={tr("Карта шлюза")}
          className="absolute top-1/2 left-1/2 grid -translate-1/2 grid-cols-3 items-center"
          style={{ width: sceneWidth, height, scale }}
          onFocusCapture={(event) => describe(event.target)}
          onBlurCapture={() => setPreview("")}
          onMouseOver={(event) => describe(event.target)}
          onMouseLeave={() => setPreview("")}
        >
          <PointLane
            synapse={synapse}
            points={clients}
            side="client"
            height={height}
            selected={selected.group === "client" ? selected.id : undefined}
            pick={pick}
            layoutWidth={width}
            width={sceneWidth / 3}
            level={clientLevel}
          />
          <Button
            variant="ghost"
            type="button"
            data-map-node="router"
            data-live={connected(router)}
            className="relative z-10 grid h-auto w-fit justify-items-center justify-self-center rounded-xl p-0 hover:bg-transparent dark:hover:bg-transparent"
            aria-pressed={selected.group === "router"}
            onClick={() => pick(router.group, router.id)}
            data-preview={summary(router)}
          >
            <span
              className={cn(
                "grid size-12 place-items-center rounded-xl bg-primary text-primary-foreground shadow-sm hover:ring-2 hover:ring-ring sm:size-14",
                selected.group === "router" &&
                  "ring-2 ring-ring ring-offset-2 ring-offset-background"
              )}
            >
              <Server className="size-6" />
            </span>
            <span className="absolute top-full mt-2 grid w-max max-w-32 min-w-0 rounded-md bg-card px-1.5">
              <strong className="truncate text-xs/5 font-semibold">
                {router.label}
              </strong>
              <small className="truncate font-mono text-[11px]/4 text-muted-foreground">
                {router.detail}
              </small>
            </span>
          </Button>
          <PointLane
            synapse={synapse}
            points={exits}
            side="exit"
            height={height}
            selected={selected.group === "exit" ? selected.id : undefined}
            pick={pick}
            layoutWidth={width}
            width={sceneWidth / 3}
            level={exitLevel}
          />
        </div>
      </div>
      <div className="relative flex flex-wrap items-center justify-between gap-2 p-2 text-xs text-muted-foreground">
        {preview && (
          <span
            aria-hidden
            className="pointer-events-none absolute start-2 end-30 bottom-1 z-10 rounded bg-card px-1 py-1.5 wrap-anywhere whitespace-normal text-card-foreground"
          >
            {preview}
          </span>
        )}
        <div className="flex gap-2 ps-1 [&>span]:flex [&>span]:items-center [&>span]:gap-1">
          <span>
            <i className="w-3 border-t-2 border-foreground" /> {tr("Клиенты")}{" "}
            {clients.length}
          </span>
          <span>
            <i className="w-3 border-t-2 border-chart-2" /> {tr("Выходы")}{" "}
            {exits.length}
          </span>
        </div>
        <ButtonGroup className="bg-background" aria-label={tr("Масштаб карты")}>
          <Hint text={tr("Уменьшить")}>
            <Button
              variant="outline"
              size="icon-sm"
              type="button"
              aria-label={tr("Уменьшить карту")}

              disabled={zoom <= minZoom}
              onClick={() => setZoom(zoom - 1)}
            >
              <Minus />
            </Button>
          </Hint>
          <Hint text={tr("Сбросить масштаб")}>
            <Button
              variant="outline"
              size="icon-sm"
              type="button"
              aria-label={tr("Сбросить масштаб")}

              onClick={() => setZoom(0)}
            >
              <Maximize2 />
            </Button>
          </Hint>
          <Hint text={tr("Увеличить")}>
            <Button
              variant="outline"
              size="icon-sm"
              type="button"
              aria-label={tr("Увеличить карту")}

              disabled={zoom >= maxZoom}
              onClick={() => setZoom(zoom + 1)}
            >
              <Plus />
            </Button>
          </Hint>
        </ButtonGroup>
      </div>
    </div>
  )
}
