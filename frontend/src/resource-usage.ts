import { isRecord } from "./json-values.ts"
import type { RecordData } from "./api"

export function usagePercent(value: unknown) {
  return typeof value === "number" && Number.isFinite(value)
    ? Math.round(value) + "%"
    : "—"
}

export function gatewayUsage(router?: RecordData) {
  const stats =
    router?.online === true && !router.stale && isRecord(router.runtime)
      ? router.runtime
      : undefined
  return { cpu: usagePercent(stats?.cpu), memory: usagePercent(stats?.memory) }
}

export function memoryUsage(mem: unknown) {
  if (!Array.isArray(mem)) return
  const [used, total] = mem
  if (
    typeof used === "number" &&
    Number.isFinite(used) &&
    typeof total === "number" &&
    Number.isFinite(total) &&
    total > 0 &&
    used >= 0 &&
    used <= total
  ) {
    return { used, total, percent: usagePercent((100 * used) / total) }
  }
}
