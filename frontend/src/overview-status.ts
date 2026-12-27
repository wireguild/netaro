import { isRecord } from "./json-values.ts"
import type { RecordData } from "./api"

export function gatewayStatus(router: RecordData) {
  if (router.stale) return "stale"
  if (router.online !== true) return router.online === false ? "offline" : ""
  const runtime = isRecord(router.runtime) ? router.runtime : undefined
  if (runtime?.status === "server_down") return "down"
  if (runtime?.status === "server_restart" || runtime?.status === "engine")
    return "starting"
  return typeof runtime?.status === "string" && runtime.status
    ? runtime.status
    : "online"
}

// Select the latest state of each incident before filtering its severity:
// otherwise an informational recovery leaves the older failure on screen.
export function recentIncidents(events: RecordData[]) {
  const seen = new Set<unknown>()
  return [...events]
    .sort((a, b) => Number(b.t ?? 0) - Number(a.t ?? 0))
    .filter((event) => {
      const key = event.incidentId || event.operationId || event.id
      if (key && seen.has(key)) return false
      if (key) seen.add(key)
      return true
    })
    .filter(
      (event) =>
        event.stage === "recovered" ||
        (!event.resolvedAt &&
          (event.level === "warn" || event.level === "error"))
    )
    .slice(0, 3)
}
