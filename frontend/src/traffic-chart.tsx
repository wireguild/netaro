import { useId } from "react"
import { tr, locale, hourCycle } from "./locale"
import {
  CartesianGrid,
  Area,
  AreaChart,
  XAxis,
  YAxis,
  type DotItemDotProps,
} from "recharts"
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart"
import { bytes, dateTime } from "./api"
import {
  showsTrafficDot,
  type TrafficPoint,
  type TrafficKey,
} from "./traffic-history"

// Recharts still measures X ticks for the grid when vertical lines are off.
const noVerticalLines = () => []

const latencyFormat = new Intl.NumberFormat(locale, {
  maximumFractionDigits: 1,
})
const config = {
  latency: { label: tr("Задержка"), color: "var(--chart-latency)" },
  rx: {
    label: tr("Входящий"),
    color: "var(--chart-rx)",
  },
  tx: { label: tr("Исходящий"), color: "var(--chart-2)" },
} satisfies ChartConfig

const patterns = { rx: undefined, tx: "8 3", latency: "2 3" }

export function SeriesMark({ series }: { series: TrafficKey }) {
  return (
    <svg
      aria-hidden="true"
      width="21"
      height="8"
      viewBox="0 0 21 8"
      className="series-mark shrink-0"
    >
      <path
        d="M0 4H21"
        stroke={config[series].color}
        strokeWidth={2}
        strokeDasharray={patterns[series]}
      />
    </svg>
  )
}

export default function TrafficChart({
  points,
  keys,
}: {
  points: TrafficPoint[]
  keys: TrafficKey[]
}) {
  const id = useId()
  const speed = keys.some((key) => key !== "latency")
  const latency = keys.includes("latency")
  const format = (value: number, ms: boolean) =>
    ms ? tr("{0} мс", latencyFormat.format(value)) : bytes(value, tr("/с"))
  const scale = points.filter((point) => point.time !== undefined)
  const idle =
    speed &&
    latency &&
    !scale.some(
      (point) =>
        (keys.includes("rx") && point.rx) || (keys.includes("tx") && point.tx)
    )
  // Avoid mounting a dot renderer per sample on continuous lines.
  const isolatedDot = (direction: keyof typeof config) =>
    scale.some((_, index) => showsTrafficDot(scale, index, direction))
      ? renderDot(direction)
      : false
  const renderDot =
    (direction: keyof typeof config) =>
    ({ cx, cy, index }: DotItemDotProps) =>
      showsTrafficDot(scale, index, direction) ? (
        <circle cx={cx} cy={cy} r={3} fill={`var(--color-${direction})`} />
      ) : null
  const span = (scale.at(-1)?.time ?? 0) - (scale[0]?.time ?? 0)
  const timeFormat = new Intl.DateTimeFormat(
    locale,
    span > 2 * 86_400_000
      ? { day: "numeric", month: "short" }
      : { hourCycle, hour: "2-digit", minute: "2-digit" }
  )
  return (
    <ChartContainer config={config} className="h-60 w-full sm:h-72 xl:h-80">
      <AreaChart
        accessibilityLayer
        data={scale}
        margin={{ right: speed && latency ? 0 : 12, top: 8 }}
        title={keys.map((key) => config[key].label).join(", ")}
      >
        <defs>
          {keys.map((key) => (
            <linearGradient key={key} id={id + key} x1="0" y1="0" x2="0" y2="1">
              <stop
                offset="5%"
                stopColor={`var(--color-${key})`}
                stopOpacity={0.38}
              />
              <stop
                offset="95%"
                stopColor={`var(--color-${key})`}
                stopOpacity={0.05}
              />
            </linearGradient>
          ))}
        </defs>
        <CartesianGrid
          vertical={false}
          verticalCoordinatesGenerator={noVerticalLines}
        />
        <XAxis
          tick={{ fill: "var(--plot-tick, var(--muted-foreground))" }}
          dataKey="time"
          type="number"
          scale="time"
          domain={["dataMin", "dataMax"]}
          tickLine={false}
          axisLine={false}
          minTickGap={28}
          tickFormatter={(value: number) => timeFormat.format(value)}
        />
        {speed && (
          <YAxis
            tick={{ fill: "var(--plot-tick, var(--muted-foreground))" }}
            yAxisId="speed"
            domain={[0, "auto"]}
            axisLine={false}
            tickLine={false}
            width="auto"
            tickFormatter={(value: number) =>
              format(value, false).replaceAll(" ", "\u202f")
            }
          />
        )}
        {latency && (
          <YAxis
            yAxisId="latency"
            tick={{ fill: "var(--chart-latency)" }}
            orientation={speed ? "right" : "left"}
            domain={[0, "auto"]}
            axisLine={false}
            tickLine={false}
            width="auto"
            tickFormatter={(value: number) => format(value, true)}
          />
        )}
        <ChartTooltip
          content={
            <ChartTooltipContent
              className="traffic-tip"
              labelFormatter={(_, payload) =>
                dateTime(payload[0]?.payload?.time)
              }
              formatter={(value, name) => (
                <div className="flex flex-1 justify-between gap-3">
                  <span className="flex items-center gap-1.5">
                    <SeriesMark series={name as TrafficKey} />
                    {config[name as TrafficKey].label}
                  </span>
                  <span className="font-mono tabular-nums">
                    {format(Number(value), name === "latency")}
                  </span>
                </div>
              )}
            />
          }
        />
        {keys.map((key) => (
          <Area
            key={key}
            className={`plot-${key}`}
            yAxisId={key === "latency" ? "latency" : "speed"}
            type="monotone"
            baseValue={0}
            connectNulls={false}
            fill={`url(#${id}${key})`}
            fillOpacity={key === "latency" && speed && !idle ? 0 : 1}
            dataKey={key}
            stroke={`var(--color-${key})`}
            strokeWidth={key === "latency" && speed && !idle ? 1.5 : 2}
            strokeDasharray={patterns[key]}
            activeDot={{
              fill: config[key].color,
              stroke: "var(--card)",
              strokeWidth: 2,
              r: 4,
            }}
            dot={isolatedDot(key)}
            isAnimationActive={false}
          />
        ))}
      </AreaChart>
    </ChartContainer>
  )
}
