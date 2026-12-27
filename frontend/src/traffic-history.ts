import { isRecord } from "./json-values.ts"
type HostPoint = {
  time: number
  cpu: number | undefined
  memory: number | undefined
  latency: number | undefined
  rx?: never
  tx?: never
}

export type TrafficPoint =
  | HostPoint
  | {
      time?: number
      rx?: number
      tx?: number
      latency?: number
      cpu?: number
      memory?: number
    }

export type TrafficKey = Exclude<keyof TrafficPoint, "time">

export function showsTrafficDot(
  points: TrafficPoint[],
  index: number,
  direction: TrafficKey
) {
  return (
    points[index]?.[direction] !== undefined &&
    points[index - 1]?.[direction] === undefined &&
    points[index + 1]?.[direction] === undefined
  )
}

const hour = 3_600_000

export function historyHours(end: number) {
  const boundary = Math.floor(end / hour) * hour
  return Array.from({ length: 24 }, (_, i) => boundary - (i + 1) * hour)
}

export function withHistoryGaps(
  points: TrafficPoint[],
  step?: number
): TrafficPoint[] {
  if (step === undefined || !Number.isFinite(step) || step <= 0) return points
  const series: TrafficPoint[] = []
  let previous: number | undefined
  for (const point of points) {
    if (point.time !== undefined) {
      if (
        previous !== undefined &&
        Math.floor(point.time / step) > Math.floor(previous / step) + 1
      ) {
        series.push({ time: (Math.floor(previous / step) + 1) * step })
      }
      previous = point.time
    }
    series.push(point)
  }
  return series
}

export function historyHourEnd(anchor: number, start: number) {
  return historyHours(anchor).includes(start) ? start + hour : undefined
}

// Same minute buckets as chartWindow and SampledHostMetrics on the master.
export const hostWindows = {
  "15m": { minutes: 15, step: 1, divisions: 5 },
  "1h": { minutes: 60, step: 1, divisions: 6 },
  "3h": { minutes: 180, step: 1, divisions: 6 },
  "6h": { minutes: 360, step: 1, divisions: 6 },
  "24h": { minutes: 1440, step: 5, divisions: 6 },
  "7d": { minutes: 10080, step: 30, divisions: 7 },
  "30d": { minutes: 43200, step: 120, divisions: 6 },
  "3mo": { minutes: 129600, step: 360, divisions: 6 },
}
export type HostPeriod = keyof typeof hostWindows
export type HostReading = {
  At: number
  CPU: number | null
  Used: number
  Total: number
  Uptime: number
  SyncMicros: number
}

export function hostHistory(
  data: HostReading[],
  period: HostPeriod,
  seen: number
) {
  const { minutes, step, divisions } = hostWindows[period]
  const end = Math.max(data.at(-1)?.At ?? 0, seen) * 1000
  const start = Math.floor(end / 60000) * 60000 - minutes * 60000
  const ticks = Array.from(
    { length: divisions + 1 },
    (_, i) => start + i * (minutes / divisions) * 60000
  )
  const points: TrafficPoint[] = []
  let previous: number | undefined
  for (const sample of data) {
    const time = sample.At * 1000
    const bucket = Math.floor(sample.At / (60 * step))
    if (previous !== undefined && bucket > previous + 1) {
      points.push({ time: (previous + 1) * step * 60000 })
    }
    points.push({
      time,
      cpu: sample.CPU ?? undefined,
      memory: sample.Total ? (100 * sample.Used) / sample.Total : undefined,
      latency: sample.SyncMicros ? sample.SyncMicros / 1000 : undefined,
    })
    previous = bucket
  }
  return { points, ticks, domain: [start, end] satisfies [number, number] }
}

export type Sample = {
  Bucket?: number
  Measured: number
  Generation: number
  RX: number
  TX: number
  SyncMicros?: number
}

type GatewayRate = {
  Bucket: number
  SyncMicros: number
  RXBytes?: number
  TXBytes?: number
  RXRate: number | null
  TXRate: number | null
}
export function isSamples(data: unknown): data is Sample[] {
  return (
    Array.isArray(data) &&
    data.every(
      (s: unknown) =>
        isRecord(s) &&
        [s.Measured, s.Generation, s.RX, s.TX].every(Number.isFinite) &&
        (s.Bucket === undefined || Number.isFinite(s.Bucket)) &&
        (s.SyncMicros === undefined || Number.isFinite(s.SyncMicros))
    )
  )
}
export function isGatewayRates(data: unknown): data is GatewayRate[] {
  return (
    Array.isArray(data) &&
    data.every(
      (s: unknown) =>
        isRecord(s) &&
        Number.isFinite(s.Bucket) &&
        Number.isFinite(s.SyncMicros) &&
        (s.RXBytes === undefined || Number.isFinite(s.RXBytes)) &&
        (s.TXBytes === undefined || Number.isFinite(s.TXBytes)) &&
        (s.RXRate === null || Number.isFinite(s.RXRate)) &&
        (s.TXRate === null || Number.isFinite(s.TXRate))
    )
  )
}
export function sampleRates(
  data: Sample[],
  period: HostPeriod,
  profile: boolean
) {
  return data.map((s, i) => {
    // The master groups reports by receipt minute. Agent clocks can straddle that boundary.
    const time = s.Bucket === undefined ? s.Measured * 1000 : s.Bucket * 60000
    const point: TrafficPoint & {
      time: number
      rxBytes?: number
      txBytes?: number
    } = {
      time,
      ...(s.SyncMicros && { latency: s.SyncMicros / 1000 }),
    }
    const p = data[i - 1]
    const dt = p ? s.Measured - p.Measured : 0
    if (
      !p ||
      dt <= 0 ||
      dt > hostWindows[period].step * 120 + 5 ||
      p.Generation !== s.Generation ||
      p.RX > s.RX ||
      p.TX > s.TX ||
      (profile &&
        new Date(p.Measured * 1000).getUTCMonth() !==
          new Date(s.Measured * 1000).getUTCMonth())
    )
      return point
    // Gateway RX is client upload for both tunnels and proxy profiles.
    const rxBytes = profile ? s.TX - p.TX : s.RX - p.RX
    const txBytes = profile ? s.RX - p.RX : s.TX - p.TX
    return { ...point, rxBytes, txBytes, rx: rxBytes / dt, tx: txBytes / dt }
  })
}

// Rates and byte deltas belong to the interval ending at the sample time.
export function inTrafficWindow(time: number, [start, end]: [number, number]) {
  return time > start && time <= end
}

export function trafficTimeline(period: HostPeriod, end: number) {
  const { minutes, divisions } = hostWindows[period]
  const start = end - minutes * 60000
  return {
    domain: [start, end] satisfies [number, number],
    ticks: Array.from(
      { length: divisions + 1 },
      (_, i) => start + (i * minutes * 60000) / divisions
    ),
  }
}
