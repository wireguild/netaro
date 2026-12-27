import { config, patterns, SeriesMark } from "./chart-series"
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
} from "@/components/ui/chart"
import { rate, type RateUnit } from "./traffic-units"
import { dateTime } from "./api"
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
export default function TrafficChart({
  points,
  keys,
  timeline,
  latencyLabel,
  unit = "bytes",
}: {
  unit?: RateUnit
  latencyLabel?: string
  timeline?: { domain: [number, number]; ticks: number[] }
  points: TrafficPoint[]
  keys: TrafficKey[]
}) {
  const id = useId()
  const percent = keys.includes("cpu") || keys.includes("memory")
  const speed = keys.some((key) => key !== "latency")
  const latency = keys.includes("latency")
  const label = (key: TrafficKey) =>
    key === "latency" && latencyLabel ? latencyLabel : config[key].label
  const format = (value: number, ms: boolean) =>
    ms
      ? timeline
        ? tr("{0} мс", latencyFormat.format(value))
        : tr("{0} ms", latencyFormat.format(value))
      : percent
        ? latencyFormat.format(value) + "%"
        : rate(value, unit)
  const scale = points.filter((point) => point.time !== undefined)
  const idle =
    !percent &&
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
  const span = timeline
    ? timeline.domain[1] - timeline.domain[0]
    : (scale.at(-1)?.time ?? 0) - (scale[0]?.time ?? 0)
  const timeFormat = new Intl.DateTimeFormat(
    locale,
    span > 2 * 86_400_000
      ? { timeZone: "UTC", day: "numeric", month: "short" }
      : {
          timeZone: "UTC",
          hourCycle,
          hour: "2-digit",
          minute: "2-digit",
          ...(timeline && span >= 86400000
            ? ({ day: "numeric", month: "short" } as const)
            : {}),
        }
  )
  return (
    <ChartContainer
      config={config}
      className={
        timeline && !keys.includes("rx") && !keys.includes("tx")
          ? "aspect-auto h-[185px] w-full min-w-0 sm:h-[222px]"
          : "h-60 w-full sm:h-72 xl:h-80"
      }
    >
      <AreaChart
        accessibilityLayer
        data={scale}
        margin={{ right: speed && latency ? 0 : 12, top: 8 }}
        title={keys.map(label).join(", ")}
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
          domain={timeline?.domain ?? ["dataMin", "dataMax"]}
          {...(timeline?.ticks !== undefined && { ticks: timeline?.ticks })}
          allowDataOverflow={!!timeline}
          interval={timeline ? "preserveStartEnd" : "preserveEnd"}
          tickLine={false}
          axisLine={false}
          minTickGap={timeline ? 14 : 28}
          tickFormatter={(value: number) => timeFormat.format(value)}
        />
        {speed && (
          <YAxis
            tick={{ fill: "var(--plot-tick, var(--muted-foreground))" }}
            yAxisId="speed"
            domain={[0, percent ? 100 : "auto"]}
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
                dateTime(payload[0]?.payload?.time) + (timeline ? " UTC" : "")
              }
              formatter={(value, name) => {
                const key = keys.find((k) => k === name)
                if (!key) return null
                return (
                  <div className="flex flex-1 justify-between gap-3">
                    <span className="flex items-center gap-1.5">
                      <SeriesMark series={key} />
                      {label(key)}
                    </span>
                    <span className="font-mono tabular-nums">
                      {format(Number(value), name === "latency")}
                    </span>
                  </div>
                )
              }}
            />
          }
        />
        {keys.map((key) => (
          <Area
            key={key}
            className={`plot-${key}`}
            yAxisId={key === "latency" ? "latency" : "speed"}
            type={timeline ? "linear" : "monotone"}
            baseValue={0}
            connectNulls={false}
            fill={`url(#${id}${key})`}
            fillOpacity={
              percent
                ? key !== keys[0]
                  ? 0
                  : 0.45
                : key === "latency" && speed && !idle
                  ? 0
                  : 1
            }
            dataKey={key}
            stroke={`var(--color-${key})`}
            strokeWidth={key === "latency" && speed && !idle ? 1.5 : 2}
            {...(patterns[key] && { strokeDasharray: patterns[key] })}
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
