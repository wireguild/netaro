import { lazyView } from "./lazy-view"
import { Hint } from "@/components/ui/hint"
import { Suspense, memo, useMemo, useState } from "react"
import { ArrowDown, ArrowUp, Timer, Check } from "lucide-react"
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
} from "@/components/ui/card"
import { Picker, PickerOption } from "@/components/ui/picker"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { Separator } from "@/components/ui/separator"
import { tr, locale } from "./locale"
import { useRateUnit } from "./use-rate-unit"
import { rate, trafficTotals, volume, type RateUnit } from "./traffic-units"
import { dateTime, num, object, rows, type RecordData } from "./api"
import { historyHours, withHistoryGaps } from "./traffic-history"
import { MonitorText, Readout } from "./monitor"
import { SeriesMark } from "./chart-series"
import { useHistoryHour, useResource } from "./hooks"
import { Blank, Loading, Notice } from "./ui"

export const TrafficChart = lazyView(() => import("./traffic-chart"))

const latencyFormat = new Intl.NumberFormat(locale, {
  maximumFractionDigits: 1,
})
export function RateSwitch({
  unit,
  selectUnit,
}: ReturnType<typeof useRateUnit>) {
  return (
    <ToggleGroup
      type="single"
      variant="outline"
      size="sm"
      spacing={0}
      aria-label="Speed units"
      value={unit}
      onValueChange={selectUnit}
    >
      <ToggleGroupItem value="bits">Bits/s</ToggleGroupItem>
      <ToggleGroupItem value="bytes">Bytes/s</ToggleGroupItem>
    </ToggleGroup>
  )
}

const ranges = [
  ["15m", tr("15 минут")],
  ["1h", tr("1 час")],
  ["3h", tr("3 часа")],
  ["24h", tr("24 часа")],
  ["7d", tr("7 дней")],
  ["30d", tr("30 дней")],
  ["3mo", tr("За 3 месяца")],
] as const

const series = [
  {
    key: "rx",
    jp: "受信",
    icon: ArrowDown,
    title: tr("Входящий"),
    format: rate,
  },
  {
    key: "tx",
    jp: "送信",
    icon: ArrowUp,
    title: tr("Исходящий"),
    format: rate,
  },
  {
    key: "latency",
    jp: "遅延",
    icon: Timer,
    title: tr("Задержка"),
    format: (value: number) => tr("{0} ms", latencyFormat.format(value)),
  },
] as const

function readHistory(unit: RateUnit, data?: RecordData) {
  const points = rows(data?.points).map((point) => {
    const total = object(point.total_rate)
    const time = num(point.at_ms ?? point.t)
    const rx = num(total.in_bytes_per_second ?? point.rxBps)
    const tx = num(total.out_bytes_per_second ?? point.txBps)
    const latency = num(point.latency_ms)
    return {
      rxBytes: num(point.rxBytes),
      txBytes: num(point.txBytes),
      ...(time !== undefined && { time }),
      ...(rx !== undefined && { rx }),
      ...(tx !== undefined && { tx }),
      ...(latency !== undefined && { latency }),
    }
  })
  // Calculate over observed buckets only. Missing measurements are not zeroes.
  const metrics = series.flatMap((metric) => {
    let sum = 0,
      count = 0,
      peak = 0
    for (const point of points) {
      const value = point[metric.key]
      if (value === undefined) continue
      sum += value
      count++
      peak = Math.max(peak, value)
    }
    return count
      ? [
          {
            ...metric,
            average: metric.format(sum / count, unit),
            peak: metric.format(peak, unit),
          },
        ]
      : []
  })
  return {
    metrics,
    totals: trafficTotals(points),
    samples: points.length,
    points: withHistoryGaps(points, num(data?.step_ms)),
  }
}

function stepLabel(ms: number) {
  if (ms % 3600000 === 0) return tr("{0} h", ms / 3600000)
  if (ms % 60000 === 0) return tr("{0} min", ms / 60000)
  return tr("{0} s", ms / 1000)
}

export const TrafficCard = memo(function TrafficCard({
  base,
  exit,
  revision,
  title = tr("Трафик"),
}: {
  base: string
  exit: string
  revision: number
  title?: string
}) {
  const [range, setRange] = useState("24h")
  const { hour, setHour, anchor } = useHistoryHour()
  function selectRange(next: string) {
    if (!next) return
    setRange(next)
    setHour("")
  }
  const [attempt, retry] = useState(0)
  const history = useResource(
    exit
      ? `exits/${encodeURIComponent(exit)}/history?range=${hour ? "1h&from_ms=" + hour : range}`
      : null,
    base,
    revision + attempt
  )
  return (
    <TrafficView
      title={title}
      exit={exit}
      history={history}
      range={range}
      hour={hour}
      setHour={setHour}
      selectRange={selectRange}
      anchor={anchor}
      retry={() => retry((x) => x + 1)}
    />
  )
})

export function TrafficView({
  controls,
  title,
  exit,
  history,
  range,
  hour,
  setHour,
  selectRange,
  anchor,
  retry,
  description,
  latencyLabel,
  timeline,
}: {
  timeline?: { domain: [number, number]; ticks: number[] }
  controls?: React.ReactNode
  title: string
  exit: string
  description?: string
  latencyLabel?: string
  history: { pending?: boolean; error?: string; data?: RecordData }
  range: string
  hour: string
  setHour: (hour: string) => void
  selectRange: (range: string) => void
  anchor: number
  retry: () => void
}) {
  const units = useRateUnit()
  const { metrics, samples, points, totals } = useMemo(
    () => readHistory(units.unit, history.data),
    [units.unit, history.data]
  )
  const step = num(history.data?.step_ms)
  const [hidden, setHidden] = useState<string[]>([])
  const available = metrics.map((metric) => metric.key)
  const visible = available.filter((key) => !hidden.includes(key))
  // A new period or exit may only have samples for previously hidden series.
  const keys = visible.length ? visible : available
  return (
    <Card className="traffic-panel min-w-0" aria-label={title}>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-3">
          {controls || (
            <div className="traffic-heading flex flex-col gap-1">
              <CardTitle>
                {title}
                <MonitorText>通信履歴</MonitorText>
              </CardTitle>
              <CardDescription>
                {description ??
                  (exit === "direct"
                    ? tr("Прямое интернет-соединение")
                    : tr("Измерения выбранного выхода"))}
                {history.data?.simulated === true && (
                  <span className="traffic-demo-inline">
                    {tr(" · Демотрафик")}
                  </span>
                )}
                {metrics.length > 0 && (
                  <span className="monitor-only">
                    {tr("Среднее по измерениям")}
                  </span>
                )}
              </CardDescription>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <RateSwitch {...units} />
            <div className="traffic-range-select">
              <Picker
                aria-label={tr("Период трафика")}
                value={range}
                onValueChange={selectRange}
              >
                {ranges.map(([value, label]) => (
                  <PickerOption key={value} value={value}>
                    {label}
                  </PickerOption>
                ))}
              </Picker>
            </div>
            <ToggleGroup
              type="single"
              className="traffic-ranges"
              value={range}
              spacing={0}
              aria-label={tr("Период трафика")}
              onValueChange={selectRange}
            >
              {ranges.map(([value, label]) => (
                <Hint key={value} text={label}>
                  <ToggleGroupItem value={value} aria-label={label}>
                    {value}
                  </ToggleGroupItem>
                </Hint>
              ))}
            </ToggleGroup>
            {range === "24h" && history.data?.enabled !== false && (
              <Picker
                aria-label={tr("Час для детализации")}

                value={hour}
                onValueChange={setHour}
              >
                <PickerOption value="">{tr("Весь период")}</PickerOption>
                {historyHours(anchor).map((time) => (
                  <PickerOption value={String(time)} key={time}>
                    {dateTime(time)}
                  </PickerOption>
                ))}
              </Picker>
            )}
            {history.data?.simulated === true && (
              <span className="monitor-only traffic-mode">
                {tr("Демотрафик")}
                <MonitorText>模擬</MonitorText>
              </span>
            )}
          </div>
        </div>
      </CardHeader>
      <Separator />
      <CardContent
        className="flex min-w-0 flex-col gap-4"
        aria-busy={history.pending}
      >
        {history.error && <Notice error={history.error} retry={retry} />}
        {!exit ? (
          <Blank title={tr("Выберите шлюз")} />
        ) : !history.data ? (
          history.pending && (
            <div className="grid min-h-80 place-items-center sm:min-h-96 xl:min-h-[26rem]">
              <Loading />
            </div>
          )
        ) : (
          <>
            {timeline &&
              points.length > 0 &&
              !metrics.some((m) => m.key === "rx" || m.key === "tx") && (
                <p className="mb-3 text-sm text-muted-foreground">
                  {tr("Для графика нужны два последовательных измерения.")}
                </p>
              )}
            {metrics.length ? (
              <>
                <div className="traffic-readings">
                  <ToggleGroup
                    type="multiple"
                    variant="outline"
                    aria-label={tr("Показатель графика")}
                    className="w-full flex-wrap max-sm:flex-col"
                    value={keys}
                    onValueChange={(next) => {
                      if (next.length)
                        setHidden(
                          available.filter((key) => !next.includes(key))
                        )
                    }}
                  >
                    {metrics.map(
                      ({ icon: Icon, key, title, jp, average, peak }) => (
                        <ToggleGroupItem
                          key={key}
                          value={key}
                          data-series={key}
                          aria-disabled={
                            keys.length === 1 && keys.includes(key)
                          }
                          className="@container h-auto min-w-40 flex-1 cursor-pointer flex-col items-start gap-1 py-2 text-start aria-disabled:cursor-default data-[state=off]:text-foreground/75 data-[state=on]:border-foreground/25 max-sm:grid max-sm:w-full max-sm:grid-cols-[minmax(0,1fr)_auto] max-sm:items-center max-sm:gap-x-2 max-sm:gap-y-0 sm:has-data-[icon=inline-start]:px-3"
                        >
                          <span className="flex w-full items-center gap-1.5 max-sm:row-span-2">
                            <Icon
                              data-icon="inline-start"
                              aria-hidden
                              className="size-4"
                            />
                            {key === "latency"
                              ? (latencyLabel ?? title)
                              : title}
                            <MonitorText>{jp}</MonitorText>
                            <span className="series-code hidden text-foreground/75 sm:@min-[11rem]:inline">
                              {key === "latency" ? "LAT" : key.toUpperCase()}
                            </span>
                            <span className="ms-auto flex items-center gap-1">
                              {keys.includes(key) && <Check aria-hidden />}
                              <SeriesMark series={key} />
                            </span>
                          </span>
                          <span className="text-end text-base font-semibold tracking-tight tabular-nums sm:text-xl">
                            <span className="sr-only">
                              {tr("Среднее по измерениям")}{" "}
                            </span>
                            <Readout value={average} />
                          </span>
                          <span className="text-end font-normal text-foreground/75 tabular-nums">
                            {tr("Пик · {0}", peak)}
                            {totals && key !== "latency" && (
                              <span className="block">
                                Total · {volume(totals[key])}
                              </span>
                            )}
                          </span>
                        </ToggleGroupItem>
                      )
                    )}
                  </ToggleGroup>
                  {step !== undefined && step > 0 && (
                    <div className="monitor-only traffic-samples">
                      <span>
                        {tr("Точки графика")} <MonitorText>標本数</MonitorText>
                      </span>
                      <Readout value={samples} />
                      <span>{tr("Шаг · {0}", stepLabel(step))}</span>
                    </div>
                  )}
                </div>
                <Suspense fallback={<Loading />}>
                  <TrafficChart
                    {...(timeline !== undefined && { timeline })}
                    unit={units.unit}
                    points={points}
                    keys={keys}
                    {...(latencyLabel !== undefined && { latencyLabel })}
                  />
                </Suspense>
              </>
            ) : (
              <Blank
                title={
                  history.data.enabled === false
                    ? tr("История трафика выключена")
                    : tr("За этот период нет измерений")
                }
              />
            )}
            {metrics.length > 0 && (
              <div className="flex flex-wrap justify-between gap-2 text-muted-foreground">
                <span className="traffic-average-note">
                  {tr("Среднее по измерениям")}
                </span>
                {totals && (
                  <span className="font-medium text-foreground tabular-nums">
                    Total traffic · {volume(totals.total)}
                  </span>
                )}
                {num(history.data.from_ms) !== undefined &&
                  num(history.data.to_ms) !== undefined && (
                    <span className="tabular-nums">
                      {dateTime(history.data.from_ms)} –{" "}
                      {dateTime(history.data.to_ms)} UTC
                    </span>
                  )}
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}
