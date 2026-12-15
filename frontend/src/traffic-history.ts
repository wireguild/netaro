export type TrafficPoint = {
  time?: number
  rx?: number
  tx?: number
  latency?: number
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

export function historyHours(end: number) {
  let boundary = localHour(end)
  return Array.from({ length: 24 }, () => {
    boundary = localHour(boundary - 1)
    return boundary
  })
}

function localHour(at: number) {
  for (;;) {
    const local = new Date(at)
    const remainder =
      (local.getMinutes() * 60 + local.getSeconds()) * 1000 +
      local.getMilliseconds()
    if (!remainder) return at
    // A non-hour DST shift can make the nominal start disappear.
    // Check the resulting wall-clock time again after stepping back.
    at -= remainder
  }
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
      if (previous !== undefined && point.time - previous > step) {
        series.push({ time: previous + step })
      }
      previous = point.time
    }
    series.push(point)
  }
  return series
}
